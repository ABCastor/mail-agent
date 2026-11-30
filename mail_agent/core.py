"""Authenticated tool registry, policy re-check, approvals, and mail operations."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import time
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass
from datetime import date
from types import MappingProxyType
from typing import Any, Literal, TypeAlias

import jsonschema
from mcp.types import Tool

from mail_agent.actions import READ_ACTIONS, SEND_ACTIONS, Action, TOOL_SPECS, ToolSpec
from mail_agent.approvals import ApprovalDisplay, ApprovalError, ApprovalStore, PendingApproval
from mail_agent.grants import (
    CHAT_KEY,
    DEFAULT_MINUTES,
    GRANT_DESCRIPTION,
    GRANT_TOOL,
    REQUIRES_PERSON,
    GrantStore,
    grant_schema,
)
from mail_agent.gmail import (
    _resolve_attachments,
    DraftVersionMismatch,
    GmailAdapter,
    GmailAdapterFactory,
    prepare_message,
)
from mail_agent.outbound import OutboundPolicyError, ResolvedDraft, ResolvedMessage
from mail_agent.policy import DEFAULT_MODES, PermissionMode, PermissionStore
from mail_agent.providers import ProviderAdapterFactory, provider_supports
from mail_agent.repository import Account, MutationEvent, NotFoundError, Repository


class PermissionDenied(PermissionError):
    pass


class InvalidToolCall(ValueError):
    pass


class IrreversibleMutationError(ValueError):
    pass


class UncertainMutationError(RuntimeError):
    pass


ApprovalDecision = Literal["allow once", "always allow", "deny"]


@dataclass(frozen=True)
class ApprovalElicitationResult:
    action: Literal["accept", "decline", "cancel"]
    decision: ApprovalDecision | str | None = None


@dataclass(frozen=True)
class ApprovalClient:
    name: str
    version: str
    unsupported_reason: str | None = None


ApprovalAsker: TypeAlias = Callable[
    [PendingApproval, bool], Awaitable[ApprovalElicitationResult]
]
ELICITATION_TIMEOUT_SECONDS = 240


def _safe_log_value(value: str, *, limit: int = 80) -> str:
    return "".join(character if character.isprintable() else "?" for character in value)[:limit]


def _log_elicitation(
    client: ApprovalClient | None,
    action: Action,
    outcome: str,
    *,
    decision: str | None = None,
    reason: str | None = None,
) -> None:
    identity = client or ApprovalClient("unknown", "unknown")
    logging.getLogger("uvicorn.error").info(
        "mail approval elicitation client=%s version=%s action=%s outcome=%s decision=%s reason=%s",
        _safe_log_value(identity.name),
        _safe_log_value(identity.version),
        action.value,
        outcome,
        decision or "none",
        reason or "none",
    )


def _log_trusted_client_execution(
    client: ApprovalClient | None,
    action: Action,
    account_id: str,
) -> None:
    """An "Ask me" action the calling app already asked about itself."""
    identity = client or ApprovalClient("unknown", "unknown")
    logging.getLogger("uvicorn.error").info(
        "mail trusted-client execution client=%s version=%s action=%s account_id_prefix=%s",
        _safe_log_value(identity.name),
        _safe_log_value(identity.version),
        action.value,
        _safe_log_value(account_id[:12]),
    )


RESERVED_LABELS = frozenset({"TRASH", "SPAM", "INBOX", "STARRED", "UNREAD"})


def _validate_label_ids(
    add: Collection[str], remove: Collection[str], *, provider: str | None = None
) -> None:
    if len(add) > 20 or len(remove) > 20:
        raise InvalidToolCall("label lists must not exceed 20 ids each")
    if provider == "gmail" and any(len(value) > 64 for value in (*add, *remove)):
        raise InvalidToolCall("Gmail label ids must not exceed 64 characters")
    if set(add) & RESERVED_LABELS or set(remove) & RESERVED_LABELS:
        raise InvalidToolCall(
            "reserved label ids (TRASH, SPAM, INBOX, STARRED, UNREAD) cannot be modified with set_labels"
        )


def _validate_label_name(name: str) -> None:
    if not isinstance(name, str) or not (1 <= len(name) <= 100):
        raise InvalidToolCall("label name must be 1 to 100 characters")
    if any(ord(c) < 32 or (127 <= ord(c) <= 159) for c in name):
        raise InvalidToolCall("label name must not contain control characters")


def _receipt(event: MutationEvent) -> dict[str, Any]:
    if event.status != "complete":
        raise UncertainMutationError("mutation outcome is uncertain; do not retry automatically")
    result = {
        "receipt_id": event.receipt_id,
        "action": event.action,
        "resource_id": event.resource_id,
        "reversible": event.reversible,
    }
    for key in ("draft_id", "history_id", "message_id", "label_id", "thread_id"):
        if event.after.get(key):
            result[key] = event.after[key]
    return result


def attachment_display_summary(arguments: dict[str, Any]) -> str:
    """What the human sees for a draft's attachments: name, size and digest prefix, from the
    outbox files themselves. Raises before any HTTP call if a name is not an outbox file."""
    names = arguments.get("attachments")
    if not names:
        return ""
    resolved = _resolve_attachments(list(names))
    return "attachments: " + ", ".join(
        f"{item.filename} ({item.size} bytes, sha256:{item.sha256[:12]})" for item in resolved
    )


def approval_resource(action: Action, resource: str, arguments: dict[str, Any]) -> str:
    intent = {key: value for key, value in arguments.items() if key not in {"nonce", "about"}}
    canonical = json.dumps(intent, separators=(",", ":"), sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return f"{resource}:{digest}"


_LABEL_ADD_ACTIONS = {
    "INBOX": Action.MOVE_TO_INBOX_MESSAGE,
    "STARRED": Action.SET_FLAG,
    "UNREAD": Action.SET_READ_STATE,
}
_LABEL_REMOVE_ACTIONS = {
    "INBOX": Action.ARCHIVE_MESSAGE,
    "STARRED": Action.SET_FLAG,
    "UNREAD": Action.SET_READ_STATE,
}
_MESSAGE_LABEL_ACTIONS = frozenset(
    {*_LABEL_ADD_ACTIONS.values(), *_LABEL_REMOVE_ACTIONS.values()}
)

_FOLDER_INVERSE_ACTIONS = {
    Action.ARCHIVE_MESSAGE: Action.MOVE_TO_INBOX_MESSAGE,
    Action.MOVE_TO_INBOX_MESSAGE: Action.ARCHIVE_MESSAGE,
    Action.TRASH_MESSAGE: Action.RESTORE_MESSAGE,
    Action.RESTORE_MESSAGE: Action.TRASH_MESSAGE,
    Action.SET_SPAM: Action.SET_SPAM,
    Action.ARCHIVE_THREAD: Action.MOVE_TO_INBOX_THREAD,
    Action.MOVE_TO_INBOX_THREAD: Action.ARCHIVE_THREAD,
    Action.RESTORE_THREAD: Action.TRASH_THREAD,
}


def _folder_compensation(
    before: dict[str, Any], after: dict[str, Any], current: dict[str, Any]
) -> dict[str, Any] | None:
    """Restore only a receipt's folder change, preserving unrelated later labels."""
    target = before.get("parent_folder_id")
    previous = after.get("parent_folder_id")
    if not target or target == previous:
        return None
    if not previous or current.get("parent_folder_id") != previous:
        raise InvalidToolCall("message moved after the receipt was created")
    original_before = set(before.get("label_ids", []))
    original_after = set(after.get("label_ids", []))
    current_labels = set(current.get("label_ids", []))
    return {
        "parent_folder_id": target,
        "label_ids": sorted(
            (current_labels - (original_after - original_before))
            | (original_before - original_after)
        ),
    }


def _required_message_label_actions(
    current: set[str], desired: set[str]
) -> set[Action]:
    added = desired - current
    removed = current - desired
    unknown = (added - set(_LABEL_ADD_ACTIONS)) | (
        removed - set(_LABEL_REMOVE_ACTIONS)
    )
    if unknown:
        raise IrreversibleMutationError(
            "receipt label diff cannot be safely compensated"
        )
    return {
        *(_LABEL_ADD_ACTIONS[label] for label in added),
        *(_LABEL_REMOVE_ACTIONS[label] for label in removed),
    }


@dataclass(frozen=True)
class UndoPlan:
    resource_id: str
    current: dict[str, Any]
    required_actions: frozenset[Action]
    kind: str
    details: MappingProxyType[str, Any] = MappingProxyType({})

    @property
    def message_id(self) -> str:
        return self.resource_id

    @property
    def draft_receipt(self) -> bool:
        return self.kind == "draft"

    @property
    def desired_labels(self) -> frozenset[str]:
        return frozenset(self.details.get("desired_labels", ()))

    @property
    def binding(self) -> dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "kind": self.kind,
            "current": self.current,
            "required_actions": sorted(action.value for action in self.required_actions),
            "details": dict(self.details),
        }


class MailAgentCore:
    def __init__(
        self,
        repository: Repository,
        permissions: PermissionStore,
        approvals: ApprovalStore,
        gmail_factory: GmailAdapterFactory | ProviderAdapterFactory,
        trusted_hosts: Collection[str] = (),
        grants: GrantStore | None = None,
    ) -> None:
        self.repository = repository
        self.permissions = permissions
        self.approvals = approvals
        self.gmail_factory = gmail_factory
        self.trusted_hosts = frozenset(
            name.strip().casefold() for name in trusted_hosts if name.strip()
        )
        self.grants = grants or GrantStore(repository.database)
        self._mutation_locks = tuple(asyncio.Lock() for _ in range(64))

    @property
    def provider_factory(self) -> GmailAdapterFactory | ProviderAdapterFactory:
        # Existing integrations replace gmail_factory after construction.
        return self.gmail_factory

    def _mode_for_client(
        self,
        mode: PermissionMode,
        client: ApprovalClient | None,
        action: Action,
    ) -> PermissionMode:
        """An ask runs straight through for a client that asked the human itself.

        Send never takes the shortcut: its approval must show the resolved recipient on the
        page, so it always resolves to ask."""
        if mode != PermissionMode.ASK or action in SEND_ACTIONS:
            return mode
        if self._asks_itself(client):
            return PermissionMode.ALLOW
        return PermissionMode.ASK

    def _asks_itself(self, client: ApprovalClient | None) -> bool:
        """An app named in MAIL_AGENT_TRUSTED_HOSTS: it puts the owner's own prompt in front of each
        change. Self-declared, so it is a statement of trust, not a proof."""
        return client is not None and client.name.casefold() in self.trusted_hosts

    def _tool_schema(self, user_id: str, spec: ToolSpec) -> dict[str, Any]:
        eligible = [
            account
            for account in self.repository.list_accounts(user_id)
            if provider_supports(account.provider, spec.action)
            if self.permissions.effective(user_id, account.id, spec.action) != PermissionMode.DENY
        ]
        input_schema = copy.deepcopy(spec.input_schema)
        account_property = input_schema.get("properties", {}).get("account_id")
        if account_property is not None:
            account_property["enum"] = [account.id for account in eligible]
        return input_schema

    def tools_for(self, user_id: str, *, client: ApprovalClient | None = None) -> list[Tool]:
        accounts = self.repository.list_accounts(user_id)
        tools: list[Tool] = []
        for spec in TOOL_SPECS.values():
            eligible = [
                account
                for account in accounts
                if provider_supports(account.provider, spec.action)
                if self.permissions.effective(user_id, account.id, spec.action) != PermissionMode.DENY
            ]
            visible = (
                spec.action == Action.LIST_ACCOUNTS
                and not accounts
                and self.permissions.floors.permits(spec.action)
            ) or bool(eligible)
            if visible:
                tools.append(
                    Tool(
                        name=spec.action.value,
                        description=spec.description,
                        inputSchema=self._tool_schema(user_id, spec),
                    )
                )
        if accounts and self._asks_itself(client):
            # Only an app that asks the user itself sees this, and it must ask on every call.
            tools.append(
                Tool(
                    name=GRANT_TOOL,
                    title="Allow for this chat",
                    description=GRANT_DESCRIPTION,
                    inputSchema=grant_schema(account.id for account in accounts),
                    _meta=dict(REQUIRES_PERSON),
                )
            )
        return tools

    async def invoke_mcp(
        self,
        user_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        asker: ApprovalAsker | None = None,
        elicitation_client: ApprovalClient | None = None,
    ) -> dict[str, Any]:
        if tool_name == GRANT_TOOL:
            return self.allow_for_this_chat(user_id, arguments, elicitation_client)
        spec = TOOL_SPECS.get(tool_name)
        if spec is None:
            raise InvalidToolCall("unknown tool")
        try:
            jsonschema.validate(arguments, self._tool_schema(user_id, spec))
        except jsonschema.ValidationError as error:
            account_id = arguments.get("account_id")
            if isinstance(account_id, str):
                self.repository.account(user_id, account_id)
            raise InvalidToolCall(f"invalid arguments: {error.message}") from error
        return await self.invoke(
            user_id,
            tool_name,
            arguments,
            asker=asker,
            elicitation_client=elicitation_client,
        )

    def allow_for_this_chat(
        self,
        user_id: str,
        arguments: dict[str, Any],
        client: ApprovalClient | None,
    ) -> dict[str, Any]:
        """One yes for a job, instead of one prompt per item.

        The yes is the app's own permission prompt, which REQUIRES_PERSON forces on every call in
        every mode. So only an app trusted to ask the owner itself may use this, and the chat it
        binds to is the key that app's hook writes into the call, never one the agent picks.
        Nothing is widened: Blocked stays blocked, Always allow needs no grant, sends cannot be named."""
        if not self._asks_itself(client):
            raise InvalidToolCall(
                "allow_for_this_chat works only in an app that asks the owner itself; "
                "in this app each change waits on his approvals page"
            )
        accounts = {account.id: account for account in self.repository.list_accounts(user_id)}
        try:
            jsonschema.validate(arguments, grant_schema(accounts))
        except jsonschema.ValidationError as error:
            raise InvalidToolCall(f"invalid arguments: {error.message}") from error
        chat_key = str(arguments.get("chat") or "")
        if not CHAT_KEY.fullmatch(chat_key):
            raise PermissionDenied(
                "this chat could not be identified (the owner's approval hook adds that), "
                "so nothing was allowed"
            )
        sorted_out: dict[str, dict[str, list[str]]] = {
            "allowed": {}, "blocked": {}, "already_always_allowed": {}, "not_available": {},
        }
        pairs: list[tuple[str, Action]] = []
        for account_id in arguments["account_ids"]:
            account = accounts[account_id]
            for value in arguments["actions"]:
                action = Action(value)
                if not provider_supports(account.provider, action):
                    lane = "not_available"
                else:
                    mode = self.permissions.effective(user_id, account.id, action)
                    lane = {
                        PermissionMode.DENY: "blocked",
                        PermissionMode.ALLOW: "already_always_allowed",
                    }.get(mode, "allowed")
                sorted_out[lane].setdefault(account.address, []).append(value)
                if lane == "allowed":
                    pairs.append((account.id, action))
        result: dict[str, Any] = {key: value for key, value in sorted_out.items() if value}
        if not pairs:
            result["allowed_for_this_chat"] = False
            result["note"] = "Nothing needed allowing: every change named is Blocked, already Always allow, or unavailable."
            return result
        minutes = int(arguments.get("minutes", DEFAULT_MINUTES))
        grant_id, expires_at = self.grants.create(
            user_id, pairs, chat_key=chat_key, client=client.name, job=str(arguments["job"]), minutes=minutes,
        )
        logging.getLogger("uvicorn.error").info(
            "mail chat grant client=%s version=%s actions=%s mailboxes=%d minutes=%d",
            _safe_log_value(client.name),
            _safe_log_value(client.version),
            ",".join(sorted({action.value for _, action in pairs})),
            len({account_id for account_id, _ in pairs}),
            minutes,
        )
        result.update({
            "allowed_for_this_chat": True,
            "grant_id": grant_id,
            "expires_at": expires_at,
            "until": time.strftime("%H:%M", time.localtime(expires_at)),
            "note": "Only in this chat. Ends at that time, or earlier if the owner ends it on his approvals page.",
        })
        return result

    async def invoke(
        self,
        user_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        asker: ApprovalAsker | None = None,
        elicitation_client: ApprovalClient | None = None,
    ) -> dict[str, Any]:
        spec = TOOL_SPECS.get(tool_name)
        if spec is None:
            raise InvalidToolCall("unknown tool")
        if any("approval" in key.lower() or "permission" in key.lower() for key in arguments):
            raise InvalidToolCall("approval and permission values are never MCP arguments")
        try:
            jsonschema.validate(arguments, spec.input_schema)
        except jsonschema.ValidationError as error:
            raise InvalidToolCall(f"invalid arguments: {error.message}") from error

        if spec.action == Action.LIST_ACCOUNTS:
            return self._list_accounts(user_id, arguments, elicitation_client)

        event: MutationEvent | None = None
        if spec.action == Action.UNDO_MUTATION:
            event = self.repository.event(user_id, arguments["receipt_id"])
            account = self.repository.account(user_id, event.account_id)
            resource = event.receipt_id
        else:
            account = self.repository.account(user_id, arguments["account_id"])
            resource = self._resource(spec.action, arguments)

        if spec.action in READ_ACTIONS:
            return await self._execute(
                user_id,
                account,
                spec.action,
                resource,
                arguments,
                event,
                asker=asker,
                elicitation_client=elicitation_client,
            )
        lock = self._lock_for(user_id, account.id, spec.action, resource, arguments["nonce"])
        async with lock:
            return await self._execute(
                user_id,
                account,
                spec.action,
                resource,
                arguments,
                event,
                asker=asker,
                elicitation_client=elicitation_client,
            )

    async def _execute(
        self,
        user_id: str,
        account: Account,
        action: Action,
        resource: str,
        arguments: dict[str, Any],
        event: MutationEvent | None,
        *,
        asker: ApprovalAsker | None,
        elicitation_client: ApprovalClient | None,
    ) -> dict[str, Any]:
        if action == Action.UNDO_MUTATION:
            if event is None:
                raise InvalidToolCall("receipt is missing")
            if not event.reversible:
                raise IrreversibleMutationError(
                    "this receipt cannot be undone without storing mail content"
                )
            return await self._execute_undo(
                user_id,
                account,
                event,
                arguments,
                asker=asker,
                elicitation_client=elicitation_client,
            )

        if not provider_supports(account.provider, action):
            raise InvalidToolCall(
                f"{action.value} is unavailable for {account.provider} mailboxes"
            )

        stored_mode = self.permissions.effective(user_id, account.id, action)
        mode = self._mode_for_client(stored_mode, elicitation_client, action)
        if mode == PermissionMode.DENY:
            raise PermissionDenied(f"action is disabled: {action.value}")

        if action in {Action.SET_LABELS, Action.SET_THREAD_LABELS}:
            _validate_label_ids(
                list(arguments.get("add") or []),
                list(arguments.get("remove") or []),
                provider=account.provider,
            )
        if action in {Action.CREATE_LABEL, Action.RENAME_LABEL}:
            _validate_label_name(str(arguments.get("name", "")))
        if action == Action.RENAME_LABEL:
            _validate_label_ids(
                [str(arguments.get("label_id", ""))], [], provider=account.provider
            )

        if action in SEND_ACTIONS:
            return await self._execute_send(
                user_id,
                account,
                action,
                resource,
                arguments,
                mode,
                asker=asker,
                elicitation_client=elicitation_client,
            )

        prior = self._prior_event(user_id, account.id, action, resource, arguments)
        if prior is not None:
            return _receipt(prior)
        if mode == PermissionMode.ASK:
            binding_arguments = arguments
            display_resource = resource
            if arguments.get("attachments"):
                # Bind the files' identities into the approval so a file swapped in the outbox
                # after approval cannot ride on it, and show the human exactly what is attached.
                summary = attachment_display_summary(arguments)
                binding_arguments = {**arguments, "attachment_identities": summary}
                display_resource = f"{resource} | {summary}"
            await self._consume_or_request_approval(
                user_id,
                account.id,
                action,
                approval_resource(action, resource, binding_arguments),
                arguments.get("nonce"),
                display_resource=display_resource,
                asker=asker,
                elicitation_client=elicitation_client,
            )

        if action == Action.SEARCH_MESSAGES:
            self._search_query(arguments)
        if stored_mode == PermissionMode.ASK and mode == PermissionMode.ALLOW:
            _log_trusted_client_execution(elicitation_client, action, account.id)
        adapter = self.provider_factory.create(account, {action})
        try:
            return await self._dispatch(user_id, account, action, resource, arguments, adapter, event)
        finally:
            await adapter.close()

    async def _execute_undo(
        self,
        user_id: str,
        account: Account,
        event: MutationEvent,
        arguments: dict[str, Any],
        *,
        asker: ApprovalAsker | None,
        elicitation_client: ApprovalClient | None,
    ) -> dict[str, Any]:
        undo_mode = self.permissions.effective(
            user_id, account.id, Action.UNDO_MUTATION
        )
        if undo_mode == PermissionMode.DENY:
            raise PermissionDenied(
                f"action is disabled: {Action.UNDO_MUTATION.value}"
            )
        prior = self.repository.prior_event(
            user_id,
            account.id,
            Action.UNDO_MUTATION.value,
            event.receipt_id,
            arguments["nonce"],
        )
        if prior is not None:
            return _receipt(prior)
        if event.status != "complete":
            raise UncertainMutationError(
                "mutation outcome is uncertain; do not attempt compensation"
            )
        if self.repository.has_compensation(user_id, event.receipt_id):
            raise InvalidToolCall("receipt has already been compensated")

        inspection_adapter = self.provider_factory.create(
            account, {Action.UNDO_MUTATION}
        )
        try:
            plan = await self._undo_plan(event, inspection_adapter)
        finally:
            await inspection_adapter.close()

        required_actions = {Action.UNDO_MUTATION, *plan.required_actions}
        stored_modes = {
            required: self.permissions.effective(user_id, account.id, required)
            for required in required_actions
        }
        modes = {
            required: self._mode_for_client(required_mode, elicitation_client, required)
            for required, required_mode in stored_modes.items()
        }
        if PermissionMode.DENY in modes.values():
            disabled = ", ".join(
                sorted(
                    required.value
                    for required, mode in modes.items()
                    if mode == PermissionMode.DENY
                )
            )
            raise PermissionDenied(f"action is disabled: {disabled}")
        mode = (
            PermissionMode.ASK
            if PermissionMode.ASK in modes.values()
            else PermissionMode.ALLOW
        )
        if mode == PermissionMode.ASK:
            binding_arguments = {**arguments, "undo_plan": plan.binding}
            await self._consume_or_request_approval(
                user_id,
                account.id,
                Action.UNDO_MUTATION,
                approval_resource(
                    Action.UNDO_MUTATION, event.receipt_id, binding_arguments
                ),
                arguments["nonce"],
                display_resource=f"{event.action}:{event.resource_id}",
                asker=asker,
                elicitation_client=elicitation_client,
            )

        if any(
            stored_modes[required] == PermissionMode.ASK and modes[required] == PermissionMode.ALLOW
            for required in stored_modes
        ):
            _log_trusted_client_execution(
                elicitation_client,
                Action.UNDO_MUTATION,
                account.id,
            )
        adapter = self.provider_factory.create(account, required_actions)
        try:
            return await self._undo(
                user_id, account, event, arguments["nonce"], adapter, plan
            )
        finally:
            await adapter.close()

    @staticmethod
    async def _thread_label_undo_plan(
        event: MutationEvent,
        adapter: GmailAdapter,
        thread_id: str,
        *,
        add_action: Action,
        remove_action: Action,
        allowed_labels: frozenset[str] | None = None,
    ) -> UndoPlan:
        current = await adapter.thread_state(
            thread_id, action=Action.UNDO_MUTATION
        )
        before_by_id = {
            str(item.get("message_id", "")): set(item.get("label_ids", []))
            for item in event.before.get("messages", [])
            if isinstance(item, dict) and item.get("message_id")
        }
        after_by_id = {
            str(item.get("message_id", "")): set(item.get("label_ids", []))
            for item in event.after.get("messages", [])
            if isinstance(item, dict) and item.get("message_id")
        }
        current_by_id = {
            str(item.get("message_id", "")): set(item.get("label_ids", []))
            for item in current.get("messages", [])
            if isinstance(item, dict) and item.get("message_id")
        }
        if set(before_by_id) != set(after_by_id) or not set(before_by_id) <= set(
            current_by_id
        ):
            raise IrreversibleMutationError(
                "thread receipt messages cannot be safely compensated"
            )

        required: set[Action] = set()
        operations: list[dict[str, Any]] = []
        for message_id, original_before in before_by_id.items():
            original_after = after_by_id[message_id]
            current_labels = current_by_id[message_id]
            desired = (
                current_labels - (original_after - original_before)
            ) | (original_before - original_after)
            changed = current_labels ^ desired
            if allowed_labels is not None and not changed <= allowed_labels:
                raise IrreversibleMutationError(
                    "thread receipt label diff cannot be safely compensated"
                )
            operation_actions: set[Action] = set()
            if desired - current_labels:
                operation_actions.add(add_action)
            if current_labels - desired:
                operation_actions.add(remove_action)
            if not operation_actions:
                continue
            required.update(operation_actions)
            operations.append(
                {
                    "message_id": message_id,
                    "current_labels": sorted(current_labels),
                    "desired_labels": sorted(desired),
                    "required_actions": sorted(
                        action.value for action in operation_actions
                    ),
                }
            )

        return UndoPlan(
            thread_id,
            current,
            frozenset(required),
            "thread_labels",
            MappingProxyType({"operations": operations}),
        )

    @staticmethod
    async def _restore_thread_undo_plan(
        event: MutationEvent,
        adapter: GmailAdapter,
        thread_id: str,
    ) -> UndoPlan:
        current = await adapter.thread_state(
            thread_id, action=Action.UNDO_MUTATION
        )
        before_by_id = {
            str(item.get("message_id", "")): set(item.get("label_ids", []))
            for item in event.before.get("messages", [])
            if isinstance(item, dict) and item.get("message_id")
        }
        after_by_id = {
            str(item.get("message_id", "")): set(item.get("label_ids", []))
            for item in event.after.get("messages", [])
            if isinstance(item, dict) and item.get("message_id")
        }
        current_by_id = {
            str(item.get("message_id", "")): set(item.get("label_ids", []))
            for item in current.get("messages", [])
            if isinstance(item, dict) and item.get("message_id")
        }
        if set(before_by_id) != set(after_by_id) or not set(before_by_id) <= set(
            current_by_id
        ):
            raise IrreversibleMutationError(
                "thread receipt messages cannot be safely compensated"
            )

        required: set[Action] = set()
        operations: list[dict[str, Any]] = []
        for message_id, original_before in before_by_id.items():
            original_after = after_by_id[message_id]
            if not (original_before ^ original_after) <= {"TRASH", "INBOX"}:
                raise IrreversibleMutationError(
                    "restore-thread receipt changed labels outside Bin and inbox"
                )
            current_labels = current_by_id[message_id]
            desired = (
                current_labels - (original_after - original_before)
            ) | (original_before - original_after)
            trash = "TRASH" in desired and "TRASH" not in current_labels
            after_trash = (
                (current_labels - {"INBOX"}) | {"TRASH"}
                if trash
                else current_labels
            )
            if "TRASH" not in desired and "TRASH" in current_labels:
                raise IrreversibleMutationError(
                    "restore-thread receipt cannot safely untrash a later change"
                )
            label_current = after_trash - {"TRASH"}
            label_desired = desired - {"TRASH"}
            label_actions = _required_message_label_actions(
                label_current, label_desired
            )
            if not label_actions <= {
                Action.ARCHIVE_MESSAGE,
                Action.MOVE_TO_INBOX_MESSAGE,
            }:
                raise IrreversibleMutationError(
                    "restore-thread receipt label diff cannot be safely compensated"
                )
            thread_label_actions = {
                Action.MOVE_TO_INBOX_THREAD
                if action == Action.MOVE_TO_INBOX_MESSAGE
                else Action.ARCHIVE_THREAD
                if action == Action.ARCHIVE_MESSAGE
                else action
                for action in label_actions
            }
            operation_actions = set(thread_label_actions)
            if trash:
                operation_actions.add(Action.TRASH_THREAD)
            if not operation_actions:
                continue
            required.update(operation_actions)
            operations.append(
                {
                    "message_id": message_id,
                    "trash": trash,
                    "label_current": sorted(label_current),
                    "label_desired": sorted(label_desired),
                    "label_actions": sorted(
                        action.value for action in thread_label_actions
                    ),
                }
            )

        return UndoPlan(
            thread_id,
            current,
            frozenset(required),
            "restore_thread",
            MappingProxyType({"operations": operations}),
        )

    @staticmethod
    async def _undo_plan(
        event: MutationEvent, adapter: GmailAdapter
    ) -> UndoPlan:
        try:
            original_action = Action(event.action)
        except ValueError as error:
            raise IrreversibleMutationError(
                "receipt action cannot be safely compensated"
            ) from error
        if original_action == Action.UNDO_MUTATION:
            raise IrreversibleMutationError("a compensation receipt cannot be undone")
        if original_action == Action.CREATE_LABEL:
            raise IrreversibleMutationError("deleting a label is deliberately not a capability")

        if original_action in _FOLDER_INVERSE_ACTIONS:
            # Gmail receipts have no parent folder and retain their label-diff path.
            if event.before.get("parent_folder_id"):
                message_id = str(event.before.get("message_id", event.resource_id))
                current = {
                    **await adapter.message_state(message_id, action=Action.UNDO_MUTATION),
                    "message_id": message_id,
                }
                target_state = _folder_compensation(event.before, event.after, current)
                if target_state is not None:
                    inverse = _FOLDER_INVERSE_ACTIONS[original_action]
                    return UndoPlan(
                        message_id, current, frozenset({inverse}), "folder_states",
                        MappingProxyType({"operations": [{
                            "message_id": message_id,
                            "target_state": target_state,
                            "required_actions": [inverse.value],
                        }]}),
                    )
            elif any(
                isinstance(item, dict) and item.get("parent_folder_id")
                for item in event.before.get("messages", [])
            ):
                thread_id = str(event.before.get("thread_id", event.resource_id))
                current = await adapter.thread_state(thread_id, action=Action.UNDO_MUTATION)
                after_by_id = {item["message_id"]: item for item in event.after.get("messages", [])}
                current_by_id = {item["message_id"]: item for item in current.get("messages", [])}
                operations = []
                inverse = _FOLDER_INVERSE_ACTIONS[original_action]
                for before_item in event.before["messages"]:
                    message_id = before_item["message_id"]
                    if message_id not in after_by_id or message_id not in current_by_id:
                        raise IrreversibleMutationError("thread receipt messages cannot be safely compensated")
                    target_state = _folder_compensation(
                        before_item, after_by_id[message_id], current_by_id[message_id]
                    )
                    if target_state is not None:
                        operations.append({
                            "message_id": message_id,
                            "target_state": target_state,
                            "required_actions": [inverse.value],
                        })
                if operations:
                    return UndoPlan(
                        thread_id, current, frozenset({inverse}), "folder_states",
                        MappingProxyType({"operations": operations, "thread_id": thread_id}),
                    )

        if original_action in {
            Action.CREATE_DRAFT,
            Action.REPLY_DRAFT,
            Action.FORWARD_DRAFT,
        }:
            message_id = str(event.after.get("message_id", ""))
            if not message_id:
                raise IrreversibleMutationError("receipt has no provider message id")
            current = {
                **(
                    await adapter.message_state(
                        message_id, action=Action.UNDO_MUTATION
                    )
                ),
                "message_id": message_id,
            }
            if current.get("history_id") != event.after.get("history_id"):
                raise InvalidToolCall("draft changed after the receipt was created")
            current_labels = set(current.get("label_ids", []))
            return UndoPlan(
                message_id,
                current,
                (
                    frozenset({Action.TRASH_MESSAGE})
                    if "TRASH" not in current_labels
                    else frozenset()
                ),
                "draft",
                MappingProxyType({
                    "desired_labels": sorted({*current_labels, "TRASH"}),
                }),
            )

        if original_action == Action.DISCARD_DRAFT:
            message_id = str(event.after.get("message_id", ""))
            if not message_id:
                raise IrreversibleMutationError(
                    "receipt has no provider draft message id"
                )
            current = {
                **(
                    await adapter.message_state(
                        message_id, action=Action.UNDO_MUTATION
                    )
                ),
                "message_id": message_id,
            }
            if current.get("history_id") != event.after.get("history_id"):
                raise InvalidToolCall("draft changed after the receipt was created")
            return UndoPlan(
                message_id,
                current,
                frozenset({Action.RESTORE_MESSAGE}),
                "discard_draft",
            )

        if original_action in {
            Action.ARCHIVE_MESSAGE,
            Action.MOVE_TO_INBOX_MESSAGE,
            Action.TRASH_MESSAGE,
            Action.RESTORE_MESSAGE,
            Action.SET_FLAG,
            Action.SET_READ_STATE,
        }:
            message_id = str(event.before.get("message_id", event.resource_id))
            if not message_id:
                raise IrreversibleMutationError("receipt has no provider message id")
            current = {
                **(
                    await adapter.message_state(
                        message_id, action=Action.UNDO_MUTATION
                    )
                ),
                "message_id": message_id,
            }
            current_labels = set(current.get("label_ids", []))
            original_before = set(event.before.get("label_ids", []))
            original_after = set(event.after.get("label_ids", []))
            desired = (current_labels - (original_after - original_before)) | (
                original_before - original_after
            )
            required: set[Action] = set()
            if "TRASH" in desired and "TRASH" not in current_labels:
                required.add(Action.TRASH_MESSAGE)
            elif "TRASH" not in desired and "TRASH" in current_labels:
                required.add(Action.RESTORE_MESSAGE)
            required.update(
                _required_message_label_actions(
                    current_labels - {"TRASH"}, desired - {"TRASH"}
                )
            )
            return UndoPlan(
                message_id,
                current,
                frozenset(required),
                "message_labels",
                MappingProxyType({
                    "desired_labels": sorted(desired),
                }),
            )

        if original_action == Action.SET_SPAM:
            message_id = str(event.before.get("message_id", event.resource_id))
            if not message_id:
                raise IrreversibleMutationError("receipt has no provider message id")
            current = {
                **(
                    await adapter.message_state(
                        message_id, action=Action.UNDO_MUTATION
                    )
                ),
                "message_id": message_id,
            }
            current_labels = set(current.get("label_ids", []))
            original_before = set(event.before.get("label_ids", []))
            original_after = set(event.after.get("label_ids", []))
            desired = (current_labels - (original_after - original_before)) | (
                original_before - original_after
            )
            return UndoPlan(
                message_id,
                current,
                (
                    frozenset({Action.SET_SPAM})
                    if desired != current_labels
                    else frozenset()
                ),
                "set_spam",
                MappingProxyType({
                    "desired_labels": sorted(desired),
                }),
            )

        if original_action == Action.SET_LABELS:
            message_id = str(event.before.get("message_id", event.resource_id))
            if not message_id:
                raise IrreversibleMutationError("receipt has no provider message id")
            current = {
                **(
                    await adapter.message_state(
                        message_id, action=Action.UNDO_MUTATION
                    )
                ),
                "message_id": message_id,
            }
            current_labels = set(current.get("label_ids", []))
            original_before = set(event.before.get("label_ids", []))
            original_after = set(event.after.get("label_ids", []))
            desired = (current_labels - (original_after - original_before)) | (
                original_before - original_after
            )
            return UndoPlan(
                message_id,
                current,
                (
                    frozenset({Action.SET_LABELS})
                    if desired != current_labels
                    else frozenset()
                ),
                "set_labels",
                MappingProxyType({
                    "desired_labels": sorted(desired),
                }),
            )

        if original_action == Action.SET_THREAD_LABELS:
            thread_id = str(event.before.get("thread_id", event.resource_id))
            if not thread_id:
                raise IrreversibleMutationError("receipt has no provider thread id")
            return await MailAgentCore._thread_label_undo_plan(
                event,
                adapter,
                thread_id,
                add_action=Action.SET_THREAD_LABELS,
                remove_action=Action.SET_THREAD_LABELS,
            )

        if original_action in {
            Action.ARCHIVE_THREAD,
            Action.MOVE_TO_INBOX_THREAD,
        }:
            thread_id = str(event.before.get("thread_id", event.resource_id))
            if not thread_id:
                raise IrreversibleMutationError("receipt has no provider thread id")
            return await MailAgentCore._thread_label_undo_plan(
                event,
                adapter,
                thread_id,
                add_action=Action.MOVE_TO_INBOX_THREAD,
                remove_action=Action.ARCHIVE_THREAD,
                allowed_labels=frozenset({"INBOX"}),
            )

        if original_action == Action.TRASH_THREAD:
            thread_id = str(event.before.get("thread_id", event.resource_id))
            folder_ids = {
                str(item["message_id"]): str(item["parent_folder_id"])
                for item in event.before.get("messages", [])
                if isinstance(item, dict)
                and item.get("message_id")
                and item.get("parent_folder_id")
                and "TRASH" not in item.get("label_ids", [])
            }
            if any(
                isinstance(item, dict) and item.get("parent_folder_id")
                for item in event.before.get("messages", [])
            ):
                current = await adapter.thread_state(
                    thread_id, action=Action.UNDO_MUTATION
                )
                current_by_id = {
                    item["message_id"]: item
                    for item in current.get("messages", [])
                    if isinstance(item, dict) and item.get("message_id")
                }
                if any(
                    message_id not in current_by_id
                    or "TRASH" not in current_by_id[message_id].get("label_ids", [])
                    for message_id in folder_ids
                ):
                    raise InvalidToolCall("conversation moved after the receipt was created")
                return UndoPlan(
                    thread_id,
                    current,
                    frozenset({Action.RESTORE_THREAD}) if folder_ids else frozenset(),
                    "trash_thread",
                    MappingProxyType({"target_folder_ids": folder_ids}),
                )
            return UndoPlan(
                thread_id,
                {"thread_id": thread_id},
                frozenset({Action.RESTORE_THREAD}),
                "trash_thread",
            )

        if original_action == Action.RESTORE_THREAD:
            thread_id = str(event.before.get("thread_id", event.resource_id))
            if not thread_id:
                raise IrreversibleMutationError("receipt has no provider thread id")
            return await MailAgentCore._restore_thread_undo_plan(
                event,
                adapter,
                thread_id,
            )

        if original_action == Action.RENAME_LABEL:
            label_id = str(event.before.get("label_id", event.resource_id))
            old_name = str(event.before.get("name", ""))
            if not old_name:
                raise IrreversibleMutationError("receipt has no before label name")
            return UndoPlan(
                label_id,
                {"label_id": label_id},
                frozenset({Action.RENAME_LABEL}),
                "rename_label",
                MappingProxyType({
                    "old_name": old_name,
                }),
            )

        raise IrreversibleMutationError(f"unsupported undo for action: {original_action.value}")

    async def _consume_or_request_approval(
        self,
        user_id: str,
        account_id: str,
        action: Action,
        resource: str,
        nonce: str | None,
        *,
        display_resource: str,
        resolved_recipients: tuple[str, ...] = (),
        display: ApprovalDisplay | None = None,
        asker: ApprovalAsker | None = None,
        elicitation_client: ApprovalClient | None = None,
    ) -> None:
        if nonce is None:
            raise PermissionDenied("nonce is required for human confirmation")
        try:
            self.approvals.consume_server_side(
                user_id,
                account_id,
                action,
                resource,
                nonce,
                display_digest=display.digest if display is not None else None,
            )
            return
        except ApprovalError as error:
            fast_path_asker = None if action in SEND_ACTIONS else asker
            try:
                pending = self.approvals.request(
                    user_id,
                    account_id,
                    action,
                    resource,
                    nonce,
                    display_resource=display_resource,
                    resolved_recipients=resolved_recipients,
                    display=display,
                    notify=fast_path_asker is None,
                )
            except ApprovalError as request_error:
                raise PermissionDenied(str(request_error)) from request_error
            if fast_path_asker is None:
                reason = (
                    "send-requires-page"
                    if action in SEND_ACTIONS
                    else (elicitation_client.unsupported_reason if elicitation_client else None)
                    or "asker-unavailable"
                )
                _log_elicitation(
                    elicitation_client,
                    action,
                    "unsupported",
                    reason=reason,
                )
                raise PermissionDenied(str(error)) from error
            if not pending.can_decide:
                _log_elicitation(
                    elicitation_client,
                    action,
                    "ignored",
                    reason="approval-already-decided",
                )
                raise PermissionDenied(str(error)) from error

            allow_always = (
                self.permissions.floors.permits(action)
                and DEFAULT_MODES[action] != PermissionMode.DENY
            )
            try:
                elicited = await asyncio.wait_for(
                    fast_path_asker(pending, allow_always),
                    timeout=ELICITATION_TIMEOUT_SECONDS,
                )
            except TimeoutError:
                _log_elicitation(elicitation_client, action, "timeout")
                self.approvals.notify(pending, user_id)
                raise PermissionDenied(str(error)) from error
            except Exception:
                _log_elicitation(elicitation_client, action, "error")
                self.approvals.notify(pending, user_id)
                raise PermissionDenied(str(error)) from error

            if not isinstance(elicited, ApprovalElicitationResult):
                _log_elicitation(
                    elicitation_client,
                    action,
                    "error",
                    reason="invalid-response",
                )
                self.approvals.notify(pending, user_id)
                raise PermissionDenied(str(error)) from error
            if elicited.action in {"decline", "cancel"}:
                _log_elicitation(elicitation_client, action, elicited.action)
                self.approvals.notify(pending, user_id)
                raise PermissionDenied(str(error)) from error
            allowed_decisions = {"allow once", "deny"}
            if allow_always:
                allowed_decisions.add("always allow")
            if (
                elicited.action != "accept"
                or not isinstance(elicited.decision, str)
                or elicited.decision not in allowed_decisions
            ):
                _log_elicitation(
                    elicitation_client,
                    action,
                    "error",
                    reason="invalid-response",
                )
                self.approvals.notify(pending, user_id)
                raise PermissionDenied(str(error)) from error

            decision = elicited.decision
            _log_elicitation(
                elicitation_client,
                action,
                "accept",
                decision=decision,
            )
            decided = False
            try:
                self.approvals.decide(
                    pending.approval_id,
                    user_id,
                    "reject" if decision == "deny" else "approve",
                )
                decided = True
            except ApprovalError as decision_error:
                if "already decided" not in str(decision_error):
                    _log_elicitation(
                        elicitation_client,
                        action,
                        "error",
                        decision=decision,
                        reason="decision-store-refused",
                    )
                    self.approvals.notify(pending, user_id)
                    raise PermissionDenied(str(error)) from decision_error
                _log_elicitation(
                    elicitation_client,
                    action,
                    "ignored",
                    decision=decision,
                    reason="approval-already-decided",
                )

            if decided and decision == "deny":
                raise PermissionDenied("declined in the conversation")
            if decided and decision == "always allow":
                self.permissions.set_mode(
                    user_id,
                    account_id,
                    action,
                    PermissionMode.ALLOW,
                )
            try:
                self.approvals.consume_server_side(
                    user_id,
                    account_id,
                    action,
                    resource,
                    nonce,
                    display_digest=display.digest if display is not None else None,
                )
            except ApprovalError as consume_error:
                raise PermissionDenied(str(consume_error)) from consume_error

    async def _execute_send(
        self,
        user_id: str,
        account: Account,
        action: Action,
        resource: str,
        arguments: dict[str, Any],
        base_mode: PermissionMode,
        *,
        asker: ApprovalAsker | None = None,
        elicitation_client: ApprovalClient | None = None,
    ) -> dict[str, Any]:
        if base_mode != PermissionMode.ASK:
            raise PermissionDenied("send permissions are capped at ask")
        adapter: GmailAdapter | None = None
        draft_snapshot: ResolvedDraft | None = None
        message_snapshot: ResolvedMessage | None = None
        try:
            if action == Action.SEND_MESSAGE:
                try:
                    message_snapshot = prepare_message(arguments)
                except OutboundPolicyError as error:
                    raise InvalidToolCall(str(error)) from error
                recipients = message_snapshot.recipients
                resolved_intent_digest = message_snapshot.intent_digest
                subject = message_snapshot.subject
                body = message_snapshot.body
            else:
                adapter = self.provider_factory.create(
                    account, {Action.SEND_DRAFT}, delivery_enabled=False
                )
                try:
                    draft_snapshot = await adapter.inspect_draft(
                        arguments["draft_id"], arguments["draft_version"]
                    )
                except (OutboundPolicyError, DraftVersionMismatch) as error:
                    raise InvalidToolCall(str(error)) from error
                recipients = draft_snapshot.recipients
                resolved_intent_digest = draft_snapshot.intent_digest
                subject = draft_snapshot.subject
                body = draft_snapshot.body

            prior = self.repository.event_for_nonce(
                user_id, account.id, action.value, arguments["nonce"]
            )
            if prior is not None:
                if prior.before.get("intent_digest") != resolved_intent_digest:
                    raise InvalidToolCall("nonce is already bound to another outbound intent")
                return _receipt(prior)
            if action == Action.SEND_DRAFT:
                prior_draft_send = self.repository.event_for_resource(
                    user_id, account.id, action.value, resource
                )
                if prior_draft_send is not None:
                    raise InvalidToolCall("draft already has a send receipt")

            snapshot_for_display = message_snapshot or draft_snapshot
            display = ApprovalDisplay(
                recipients,
                subject,
                body,
                not self.repository.recipient_seen_before(
                    user_id, account.id, recipients[0]
                ),
                attachments=tuple(snapshot_for_display.attachments) if snapshot_for_display else (),
            )
            approval_intent = {
                "resolved_recipients": recipients,
                "subject": subject,
                "body": body,
                "resolved_intent_digest": resolved_intent_digest,
                "display_digest": display.digest,
            }
            approval_binding = approval_resource(
                action,
                resource,
                approval_intent,
            )
            display_resource = resource
            if action == Action.SEND_MESSAGE:
                display_resource = (
                    "new-message:"
                    + hashlib.sha256(approval_binding.encode("utf-8")).hexdigest()[:16]
                )
            await self._consume_or_request_approval(
                user_id,
                account.id,
                action,
                approval_binding,
                arguments.get("nonce"),
                display_resource=display_resource,
                resolved_recipients=recipients,
                display=display,
                asker=asker,
                elicitation_client=elicitation_client,
            )

            if adapter is not None:
                await adapter.close()
            adapter = self.provider_factory.create(account, {action})
            reservation, created = self.repository.reserve_send_event(
                user_id,
                account.id,
                action.value,
                resource,
                arguments["nonce"],
                {
                    "state": "not-delivered",
                    "intent_digest": resolved_intent_digest,
                    "resolved_recipients": recipients,
                    "content_digest": (
                        message_snapshot.content_digest
                        if message_snapshot is not None
                        else draft_snapshot.content_digest
                    ),
                    **(
                        {
                            "draft_id": draft_snapshot.draft_id,
                            "history_id": draft_snapshot.version,
                        }
                        if draft_snapshot is not None
                        else {}
                    ),
                },
                recipients,
            )
            if reservation is None:
                raise PermissionDenied("outbound reservation failed closed")
            if not created:
                if reservation.before.get("intent_digest") != resolved_intent_digest:
                    raise InvalidToolCall("nonce is already bound to another outbound intent")
                return _receipt(reservation)
            try:
                if action == Action.SEND_MESSAGE:
                    if message_snapshot is None:
                        raise InvalidToolCall("resolved message is missing")
                    result = await adapter.send_message(
                        arguments,
                        resolved=message_snapshot,
                    )
                else:
                    if draft_snapshot is None:
                        raise InvalidToolCall("resolved draft is missing")
                    result = await adapter.send_draft(
                        arguments["draft_id"],
                        arguments["draft_version"],
                        resolved=draft_snapshot,
                    )
                recorded = self.repository.complete_send_event(
                    reservation.receipt_id,
                    {
                        "message_id": str(result.get("id", "")),
                        "state": "delivered",
                        "intent_digest": resolved_intent_digest,
                    },
                )
            except Exception:
                self.repository.mark_send_uncertain(reservation.receipt_id)
                raise
            return _receipt(recorded)
        finally:
            if adapter is not None:
                await adapter.close()

    def _list_accounts(
        self,
        user_id: str,
        arguments: dict[str, Any],
        elicitation_client: ApprovalClient | None,
    ) -> dict[str, Any]:
        accounts: list[Account] = []
        for account in self.repository.list_accounts(user_id):
            stored_mode = self.permissions.effective(
                user_id, account.id, Action.LIST_ACCOUNTS
            )
            mode = self._mode_for_client(
                stored_mode, elicitation_client, Action.LIST_ACCOUNTS
            )
            if mode == PermissionMode.DENY:
                continue
            if mode == PermissionMode.ASK:
                nonce = arguments.get("nonce")
                if nonce is None:
                    continue
                try:
                    self.approvals.consume_server_side(
                        user_id,
                        account.id,
                        Action.LIST_ACCOUNTS,
                        approval_resource(Action.LIST_ACCOUNTS, account.id, arguments),
                        nonce,
                    )
                except ApprovalError:
                    continue
            if stored_mode == PermissionMode.ASK and mode == PermissionMode.ALLOW:
                _log_trusted_client_execution(
                    elicitation_client,
                    Action.LIST_ACCOUNTS,
                    account.id,
                )
            accounts.append(account)
        return {
            "accounts": [
                {
                    "account_id": account.id,
                    "provider": account.provider,
                    "address": account.address,
                    "display_name": account.display_name,
                    "label": account.label,
                }
                for account in accounts
            ]
        }

    def _lock_for(
        self, user_id: str, account_id: str, action: Action, resource: str, nonce: str
    ) -> asyncio.Lock:
        lock_nonce = "" if action == Action.UNDO_MUTATION else nonce
        value = f"{user_id}\0{account_id}\0{action.value}\0{resource}\0{lock_nonce}".encode()
        index = int.from_bytes(hashlib.sha256(value).digest()[:2], "big") % len(
            self._mutation_locks
        )
        return self._mutation_locks[index]

    @staticmethod
    def _resource(action: Action, arguments: dict[str, Any]) -> str:
        if "message_id" in arguments:
            return str(arguments["message_id"])
        if "thread_id" in arguments:
            return str(arguments["thread_id"])
        if "draft_id" in arguments:
            return str(arguments["draft_id"])
        if "label_id" in arguments:
            return str(arguments["label_id"])
        if action in {Action.CREATE_DRAFT, Action.SEND_MESSAGE}:
            return f"new:{arguments['nonce']}"
        if action == Action.CREATE_LABEL:
            return f"new-label:{arguments['nonce']}"
        if action in {Action.LIST_LABELS, Action.LIST_DRAFTS}:
            return action.value
        if action == Action.SEARCH_MESSAGES:
            return "search"
        raise InvalidToolCall("resource is missing")

    def _prior_event(
        self,
        user_id: str,
        account_id: str,
        action: Action,
        resource: str,
        arguments: dict[str, Any],
    ) -> MutationEvent | None:
        if "nonce" not in arguments or action in {
            Action.SEARCH_MESSAGES,
            Action.GET_MESSAGE,
            Action.GET_THREAD,
            Action.GET_ATTACHMENT,
            Action.LIST_LABELS,
            Action.LIST_DRAFTS,
            Action.GET_DRAFT,
        }:
            return None
        return self.repository.prior_event(
            user_id, account_id, action.value, resource, arguments["nonce"]
        )

    @staticmethod
    def _search_query(arguments: dict[str, Any]) -> str:
        try:
            after = date.fromisoformat(arguments["after"])
            before = date.fromisoformat(arguments["before"])
        except ValueError as error:
            raise InvalidToolCall("search dates must be valid ISO dates") from error
        if before <= after or (before - after).days > 366:
            raise InvalidToolCall("search date window must be 1 to 366 days")
        terms = [
            f"after:{after.isoformat().replace('-', '/')}",
            f"before:{before.isoformat().replace('-', '/')}",
        ]
        if arguments.get("query"):
            terms.append(arguments["query"])
        return " ".join(terms)

    async def _dispatch(
        self,
        user_id: str,
        account: Account,
        action: Action,
        resource: str,
        arguments: dict[str, Any],
        adapter: GmailAdapter,
        event: MutationEvent | None,
    ) -> dict[str, Any]:
        if action == Action.SEARCH_MESSAGES:
            return await adapter.search_messages(
                self._search_query(arguments), arguments.get("max_results", 25)
            )
        if action == Action.GET_MESSAGE:
            return await adapter.get_message(arguments["message_id"])
        if action == Action.GET_THREAD:
            return await adapter.get_thread(arguments["thread_id"])
        if action == Action.GET_ATTACHMENT:
            return await adapter.get_attachment(
                account.id, arguments["message_id"], arguments["part_id"]
            )
        if action in {
            Action.ARCHIVE_MESSAGE,
            Action.MOVE_TO_INBOX_MESSAGE,
            Action.TRASH_MESSAGE,
            Action.RESTORE_MESSAGE,
            Action.SET_FLAG,
            Action.SET_READ_STATE,
        }:
            return await self._state_mutation(user_id, account, action, arguments, adapter)
        if action == Action.DISCARD_DRAFT:
            return await self._discard_draft_mutation(
                user_id, account, arguments, adapter
            )
        if action in {Action.CREATE_DRAFT, Action.REPLY_DRAFT, Action.FORWARD_DRAFT}:
            return await self._create_draft_mutation(user_id, account, action, resource, arguments, adapter)
        if action == Action.REPLACE_DRAFT:
            reservation, created = self.repository.reserve_event(
                user_id,
                account.id,
                action.value,
                resource,
                arguments["nonce"],
                {"draft_id": resource, "state": "previous-content-not-stored"},
                reversible=False,
            )
            if not created:
                return _receipt(reservation)
            result = await adapter.replace_draft(arguments["draft_id"], arguments)
            message = result.get("message") or {}
            recorded = self.repository.complete_event(
                reservation.receipt_id,
                {
                    "draft_id": str(result.get("id", resource)),
                    "history_id": str(message.get("historyId", "")),
                    "state": "replaced",
                },
                reversible=False,
            )
            return _receipt(recorded)
        if action == Action.LIST_LABELS:
            return await adapter.list_labels()
        if action == Action.LIST_DRAFTS:
            return await adapter.list_drafts(arguments.get("max_results", 25))
        if action == Action.GET_DRAFT:
            return await adapter.get_draft(arguments["draft_id"])
        if action in {Action.SET_LABELS, Action.SET_SPAM}:
            return await self._label_mutation(user_id, account, action, arguments, adapter)
        if action in {
            Action.SET_THREAD_LABELS,
            Action.ARCHIVE_THREAD,
            Action.MOVE_TO_INBOX_THREAD,
        }:
            return await self._thread_label_mutation(
                user_id, account, action, arguments, adapter
            )
        if action in {Action.TRASH_THREAD, Action.RESTORE_THREAD}:
            return await self._thread_bin_mutation(user_id, account, action, arguments, adapter)
        if action == Action.CREATE_LABEL:
            return await self._create_label_mutation(user_id, account, arguments, adapter)
        if action == Action.RENAME_LABEL:
            return await self._rename_label_mutation(user_id, account, arguments, adapter)
        raise InvalidToolCall("tool has no implementation")

    async def _label_mutation(
        self, user_id: str, account: Account, action: Action, arguments: dict[str, Any], adapter: GmailAdapter
    ) -> dict[str, Any]:
        """set_labels and set_spam: one message, labels added and removed, receipt carries the request
        so undo can invert it exactly."""
        message_id = arguments["message_id"]
        state = await adapter.message_state(message_id, action=action)
        labels = set(state.get("label_ids", []))
        if action == Action.SET_SPAM:
            spam = bool(arguments["spam"])
            add, remove = ({"SPAM"}, {"INBOX"}) if spam else ({"INBOX"}, {"SPAM"})
            before = {**state, "message_id": message_id, "spam": "SPAM" in labels}
        else:
            add = set(arguments.get("add") or []); remove = set(arguments.get("remove") or [])
            before = {**state, "message_id": message_id, "add": sorted(add), "remove": sorted(remove)}
        reservation, created = self.repository.reserve_event(
            user_id, account.id, action.value, message_id, arguments["nonce"], before
        )
        if not created:
            return _receipt(reservation)
        effective_add = add - labels
        effective_remove = remove & labels
        if not effective_add and not effective_remove:
            return _receipt(
                self.repository.complete_event(reservation.receipt_id, before)
            )
        await adapter.modify_labels(
            message_id, effective_add, effective_remove, action=action
        )
        after = {**(await adapter.message_state(message_id, action=action)), "message_id": message_id}
        return _receipt(self.repository.complete_event(reservation.receipt_id, after))

    async def _thread_label_mutation(
        self,
        user_id: str,
        account: Account,
        action: Action,
        arguments: dict[str, Any],
        adapter: GmailAdapter,
    ) -> dict[str, Any]:
        thread_id = arguments["thread_id"]
        if action == Action.ARCHIVE_THREAD:
            add, remove = set(), {"INBOX"}
        elif action == Action.MOVE_TO_INBOX_THREAD:
            add, remove = {"INBOX"}, set()
        else:
            add = set(arguments.get("add") or [])
            remove = set(arguments.get("remove") or [])
        state = await adapter.thread_state(thread_id, action=action)
        before = state
        if action == Action.SET_THREAD_LABELS:
            before = {
                **state,
                "add": sorted(add),
                "remove": sorted(remove),
            }
        reservation, created = self.repository.reserve_event(
            user_id,
            account.id,
            action.value,
            thread_id,
            arguments["nonce"],
            before,
        )
        if not created:
            return _receipt(reservation)
        changes_any_message = any(
            (add - set(item.get("label_ids", [])))
            or (remove & set(item.get("label_ids", [])))
            for item in state.get("messages", [])
            if isinstance(item, dict)
        )
        if not changes_any_message:
            return _receipt(
                self.repository.complete_event(reservation.receipt_id, before)
            )
        await adapter.modify_thread_labels(
            thread_id, add, remove, action=action
        )
        after = await adapter.thread_state(thread_id, action=action)
        return _receipt(self.repository.complete_event(reservation.receipt_id, after))

    async def _thread_bin_mutation(
        self, user_id: str, account: Account, action: Action, arguments: dict[str, Any], adapter: GmailAdapter
    ) -> dict[str, Any]:
        thread_id = arguments["thread_id"]
        before = (
            await adapter.thread_state(thread_id, action=action)
            if action == Action.RESTORE_THREAD or account.provider == "microsoft"
            else {"thread_id": thread_id}
        )
        if action == Action.RESTORE_THREAD and not any(
            "TRASH" in set(item.get("label_ids", []))
            for item in before.get("messages", [])
            if isinstance(item, dict)
        ):
            raise InvalidToolCall(
                "conversation is not in the Bin; use move_to_inbox_thread to move it to the inbox"
            )
        reservation, created = self.repository.reserve_event(
            user_id,
            account.id,
            action.value,
            thread_id,
            arguments["nonce"],
            before,
        )
        if not created:
            return _receipt(reservation)
        if action == Action.TRASH_THREAD:
            await adapter.trash_thread(thread_id)
            after = (
                await adapter.thread_state(thread_id, action=action)
                if account.provider == "microsoft"
                else {"thread_id": thread_id, "state": "trashed"}
            )
        else:
            if account.provider == "microsoft":
                destination = arguments.get("to", "inbox")
                await adapter.restore_thread(
                    thread_id,
                    target_folder_ids={
                        item["message_id"]: destination
                        for item in before.get("messages", [])
                        if "TRASH" in item.get("label_ids", [])
                    },
                )
            else:
                await adapter.restore_thread(thread_id)
            after = await adapter.thread_state(thread_id, action=action)
            if account.provider != "microsoft" and arguments.get("to", "inbox") == "inbox" and any(
                "INBOX" not in set(item.get("label_ids", []))
                for item in after.get("messages", [])
                if isinstance(item, dict)
            ):
                await adapter.modify_thread_labels(
                    thread_id, {"INBOX"}, set(), action=action
                )
                after = await adapter.thread_state(thread_id, action=action)
        return _receipt(self.repository.complete_event(reservation.receipt_id, after))

    async def _create_label_mutation(
        self, user_id: str, account: Account, arguments: dict[str, Any], adapter: GmailAdapter
    ) -> dict[str, Any]:
        name = str(arguments["name"])
        reservation, created = self.repository.reserve_event(
            user_id, account.id, Action.CREATE_LABEL.value, f"new-label:{arguments['nonce']}",
            arguments["nonce"], {"name": name}, reversible=False,
        )
        if not created:
            return _receipt(reservation)
        result = await adapter.create_label(name)
        after = {"label_id": str(result.get("id", "")), "name": str(result.get("name", name))}
        return _receipt(self.repository.complete_event(reservation.receipt_id, after, reversible=False))

    async def _rename_label_mutation(
        self, user_id: str, account: Account, arguments: dict[str, Any], adapter: GmailAdapter
    ) -> dict[str, Any]:
        label_id = arguments["label_id"]; name = str(arguments["name"])
        current = await adapter.get_label(label_id, action=Action.RENAME_LABEL)
        before = {"label_id": label_id, "name": str(current.get("name", ""))}
        reservation, created = self.repository.reserve_event(
            user_id, account.id, Action.RENAME_LABEL.value, label_id, arguments["nonce"], before
        )
        if not created:
            return _receipt(reservation)
        result = await adapter.patch_label(label_id, name)
        after = {"label_id": label_id, "name": str(result.get("name", name))}
        return _receipt(self.repository.complete_event(reservation.receipt_id, after))

    async def _state_mutation(
        self,
        user_id: str,
        account: Account,
        action: Action,
        arguments: dict[str, Any],
        adapter: GmailAdapter,
    ) -> dict[str, Any]:
        message_id = arguments["message_id"]
        before = {
            **(await adapter.message_state(message_id, action=action)),
            "message_id": message_id,
        }
        if action == Action.RESTORE_MESSAGE and "TRASH" not in set(before["label_ids"]):
            raise InvalidToolCall(
                "message is not in the Bin; use move_to_inbox_message to move it to the inbox"
            )
        reservation, created = self.repository.reserve_event(
            user_id,
            account.id,
            action.value,
            message_id,
            arguments["nonce"],
            before,
        )
        if not created:
            return _receipt(reservation)
        labels = set(before["label_ids"])
        if action == Action.ARCHIVE_MESSAGE:
            labels.discard("INBOX")
        elif action == Action.MOVE_TO_INBOX_MESSAGE:
            labels.add("INBOX")
        elif action == Action.TRASH_MESSAGE:
            await adapter.trash_message(message_id)
        elif action == Action.RESTORE_MESSAGE:
            if account.provider == "microsoft" and arguments.get("to") == "archive":
                await adapter.restore_message(message_id, target_folder_id="archive")
            else:
                await adapter.restore_message(message_id)
            restored = {
                **(await adapter.message_state(message_id, action=action)),
                "message_id": message_id,
            }
            restored_labels = set(restored["label_ids"])
            if arguments.get("to", "inbox") == "inbox":
                labels = restored_labels | {"INBOX"}
                if labels != restored_labels:
                    await adapter.set_labels(
                        message_id, restored_labels, labels, action=action
                    )
        elif action == Action.SET_FLAG:
            (labels.add if arguments["flagged"] else labels.discard)("STARRED")
        elif action == Action.SET_READ_STATE:
            (labels.discard if arguments["read"] else labels.add)("UNREAD")
        if action in {
            Action.ARCHIVE_MESSAGE,
            Action.MOVE_TO_INBOX_MESSAGE,
            Action.SET_FLAG,
            Action.SET_READ_STATE,
        }:
            original_labels = set(before["label_ids"])
            if labels == original_labels and not (
                account.provider == "microsoft" and action == Action.ARCHIVE_MESSAGE
            ):
                return _receipt(
                    self.repository.complete_event(reservation.receipt_id, before)
                )
            await adapter.set_labels(
                message_id, original_labels, labels, action=action
            )
        after = {
            **(await adapter.message_state(message_id, action=action)),
            "message_id": message_id,
        }
        recorded = self.repository.complete_event(reservation.receipt_id, after)
        return _receipt(recorded)

    async def _create_draft_mutation(
        self,
        user_id: str,
        account: Account,
        action: Action,
        resource: str,
        arguments: dict[str, Any],
        adapter: GmailAdapter,
    ) -> dict[str, Any]:
        reservation, created = self.repository.reserve_event(
            user_id,
            account.id,
            action.value,
            resource,
            arguments["nonce"],
            {"state": "absent"},
        )
        if not created:
            return _receipt(reservation)
        if action == Action.CREATE_DRAFT:
            result = await adapter.create_draft(arguments)
        elif action == Action.REPLY_DRAFT:
            result = await adapter.reply_draft(arguments["message_id"], arguments)
        else:
            result = await adapter.forward_draft(arguments["message_id"], arguments)
        message = result.get("message") or {}
        after = {
            "draft_id": str(result.get("id", "")),
            "message_id": str(message.get("id", "")),
            "history_id": str(message.get("historyId", "")),
            "state": "draft",
        }
        reversible = bool(after["message_id"] and after["history_id"])
        recorded = self.repository.complete_event(
            reservation.receipt_id,
            after,
            reversible=reversible,
        )
        return _receipt(recorded)

    async def _discard_draft_mutation(
        self,
        user_id: str,
        account: Account,
        arguments: dict[str, Any],
        adapter: GmailAdapter,
    ) -> dict[str, Any]:
        draft_id = arguments["draft_id"]
        before = await adapter.draft_state(
            draft_id, action=Action.DISCARD_DRAFT
        )
        message_id = str(before.get("message_id", ""))
        label_ids = sorted(str(value) for value in before.get("label_ids", []))
        if not message_id or "DRAFT" not in set(label_ids):
            raise InvalidToolCall("draft does not exist")
        history_id = str(before.get("history_id", ""))
        if not history_id:
            raise InvalidToolCall("draft state is incomplete")
        before = {
            **({"parent_folder_id": before["parent_folder_id"]} if before.get("parent_folder_id") else {}),
            "draft_id": draft_id,
            "message_id": message_id,
            "history_id": history_id,
            "label_ids": label_ids,
        }
        if "TRASH" in set(before["label_ids"]):
            raise InvalidToolCall("draft is already in the Bin")
        reservation, created = self.repository.reserve_event(
            user_id,
            account.id,
            Action.DISCARD_DRAFT.value,
            draft_id,
            arguments["nonce"],
            before,
        )
        if not created:
            return _receipt(reservation)
        await adapter.trash_message(message_id, action=Action.DISCARD_DRAFT)
        # The trash response may omit labels or a history ID. Read the resulting state.
        state = await adapter.message_state(message_id, action=Action.DISCARD_DRAFT)
        after = {
            **({"parent_folder_id": state["parent_folder_id"]} if state.get("parent_folder_id") else {}),
            "draft_id": draft_id,
            "message_id": message_id,
            "history_id": str(state.get("history_id", "")),
            "label_ids": sorted(str(value) for value in state.get("label_ids", [])),
        }
        if not after["history_id"] or not {"DRAFT", "TRASH"} <= set(after["label_ids"]):
            raise UncertainMutationError(
                "draft state after the trash cannot support a reversible receipt"
            )
        recorded = self.repository.complete_event(reservation.receipt_id, after)
        return _receipt(recorded)

    async def _undo(
        self,
        user_id: str,
        account: Account,
        original: MutationEvent,
        nonce: str,
        adapter: GmailAdapter,
        plan: UndoPlan,
    ) -> dict[str, Any]:
        message_id = plan.message_id
        before = plan.current
        if plan.kind in {
            "set_labels",
            "set_spam",
            "thread_labels",
            "trash_thread",
            "restore_thread",
            "rename_label",
            "discard_draft",
            "folder_states",
        }:
            reservation, created = self.repository.reserve_event(
                user_id, account.id, Action.UNDO_MUTATION.value, original.receipt_id, nonce, before,
                reversible=False, compensates_receipt_id=original.receipt_id,
            )
            if not created:
                return _receipt(reservation)
            details = plan.details
            if plan.kind == "folder_states":
                for item in details["operations"]:
                    await adapter.restore_state(
                        item["message_id"], item["target_state"],
                        required_actions={Action(value) for value in item["required_actions"]},
                    )
                after = (
                    await adapter.thread_state(plan.resource_id, action=Action.UNDO_MUTATION)
                    if details.get("thread_id")
                    else {
                        **await adapter.message_state(message_id, action=Action.UNDO_MUTATION),
                        "message_id": message_id,
                    }
                )
            elif plan.kind == "set_labels":
                current_labels = set(before.get("label_ids", []))
                desired = set(details.get("desired_labels", ()))
                if current_labels != desired:
                    await adapter.modify_labels(
                        message_id,
                        desired - current_labels,
                        current_labels - desired,
                        action=Action.SET_LABELS,
                    )
                    after = {
                        **(
                            await adapter.message_state(
                                message_id, action=Action.UNDO_MUTATION
                            )
                        ),
                        "message_id": message_id,
                    }
                else:
                    after = before
            elif plan.kind == "set_spam":
                current_labels = set(before.get("label_ids", [])); desired = set(details.get("desired_labels", ()))
                if current_labels != desired:
                    await adapter.modify_labels(message_id, desired - current_labels, current_labels - desired, action=Action.SET_SPAM)
                    after = {**(await adapter.message_state(message_id, action=Action.UNDO_MUTATION)), "message_id": message_id}
                else:
                    after = before
            elif plan.kind == "thread_labels":
                for item in details.get("operations", ()):
                    await adapter.set_labels_for_undo(
                        str(item["message_id"]),
                        item.get("current_labels", ()),
                        item.get("desired_labels", ()),
                        required_actions={
                            Action(value)
                            for value in item.get("required_actions", ())
                        },
                    )
                after = (
                    await adapter.thread_state(
                        plan.resource_id, action=Action.UNDO_MUTATION
                    )
                    if details.get("operations")
                    else before
                )
            elif plan.kind == "trash_thread":
                if details.get("target_folder_ids") is not None:
                    if details["target_folder_ids"]:
                        await adapter.restore_thread(
                            plan.resource_id, target_folder_ids=details["target_folder_ids"]
                        )
                    after = await adapter.thread_state(
                        plan.resource_id, action=Action.UNDO_MUTATION
                    )
                else:
                    await adapter.restore_thread(plan.resource_id)
                    after = {"thread_id": plan.resource_id, "state": "restored"}
            elif plan.kind == "restore_thread":
                for item in details.get("operations", ()):
                    item_message_id = str(item["message_id"])
                    if item.get("trash"):
                        await adapter.trash_message(
                            item_message_id, action=Action.TRASH_THREAD
                        )
                    label_actions = {
                        Action(value) for value in item.get("label_actions", ())
                    }
                    if label_actions:
                        await adapter.set_labels_for_undo(
                            item_message_id,
                            item.get("label_current", ()),
                            item.get("label_desired", ()),
                            required_actions=label_actions,
                        )
                after = (
                    await adapter.thread_state(
                        plan.resource_id, action=Action.UNDO_MUTATION
                    )
                    if details.get("operations")
                    else before
                )
            elif plan.kind == "discard_draft":
                if original.before.get("parent_folder_id"):
                    await adapter.restore_message(
                        message_id, target_folder_id=original.before["parent_folder_id"]
                    )
                else:
                    await adapter.restore_message(message_id)
                after = {
                    **(
                        await adapter.message_state(
                            message_id, action=Action.UNDO_MUTATION
                        )
                    ),
                    "message_id": message_id,
                }
            else:
                result = await adapter.patch_label(plan.resource_id, str(details["old_name"]))
                after = {"label_id": plan.resource_id, "name": str(result.get("name", details["old_name"]))}
            recorded = self.repository.complete_event(reservation.receipt_id, after, reversible=False)
            return _receipt(recorded)
        if plan.draft_receipt:
            reservation, created = self.repository.reserve_event(
                user_id,
                account.id,
                Action.UNDO_MUTATION.value,
                original.receipt_id,
                nonce,
                before,
                reversible=False,
                compensates_receipt_id=original.receipt_id,
            )
            if not created:
                return _receipt(reservation)
            if Action.TRASH_MESSAGE in plan.required_actions:
                await adapter.trash_message(message_id)
            after = {
                **(
                    await adapter.message_state(
                        message_id, action=Action.UNDO_MUTATION
                    )
                ),
                "message_id": message_id,
            }
        else:
            current = set(before.get("label_ids", []))
            desired = set(plan.desired_labels)
            reservation, created = self.repository.reserve_event(
                user_id,
                account.id,
                Action.UNDO_MUTATION.value,
                original.receipt_id,
                nonce,
                before,
                reversible=False,
                compensates_receipt_id=original.receipt_id,
            )
            if not created:
                return _receipt(reservation)
            if "TRASH" in desired and "TRASH" not in current:
                await adapter.trash_message(message_id)
            elif "TRASH" not in desired and "TRASH" in current:
                if original.before.get("parent_folder_id"):
                    await adapter.restore_message(
                        message_id, target_folder_id=original.before["parent_folder_id"]
                    )
                else:
                    await adapter.restore_message(message_id)
            current_without_trash = current - {"TRASH"}
            desired_without_trash = desired - {"TRASH"}
            if current_without_trash != desired_without_trash:
                label_actions = plan.required_actions & frozenset(
                    _MESSAGE_LABEL_ACTIONS
                )
                await adapter.set_labels_for_undo(
                    message_id,
                    current_without_trash,
                    desired_without_trash,
                    required_actions=label_actions,
                )
            after = {
                **(
                    await adapter.message_state(
                        message_id, action=Action.UNDO_MUTATION
                    )
                ),
                "message_id": message_id,
            }
        recorded = self.repository.complete_event(
            reservation.receipt_id,
            after,
            reversible=False,
        )
        return _receipt(recorded)
