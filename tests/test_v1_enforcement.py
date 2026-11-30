from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

import pytest

from mail_agent.actions import Action
from mail_agent.approvals import ApprovalError, ApprovalStore
from mail_agent.core import (
    InvalidToolCall,
    IrreversibleMutationError,
    MailAgentCore,
    PermissionDenied,
    UncertainMutationError,
    approval_resource,
)
from mail_agent.database import Database
from mail_agent.gmail import EndpointDenied
from mail_agent.outbound import ResolvedDraft
from mail_agent.policy import DeployFloors, PermissionMode, PermissionStore
from mail_agent.repository import NotFoundError, Repository


class FakeAdapter:
    def __init__(self) -> None:
        self.labels: dict[str, set[str]] = {"message-1": {"INBOX", "UNREAD"}}
        self.history: dict[str, str] = {"message-1": "history-message-1"}
        self.drafts: dict[str, str] = {}
        self.threads: dict[str, list[str]] = {}
        self.calls: list[tuple[Any, ...]] = []
        self.allowed_actions = frozenset(Action)
        self.inspected_draft: ResolvedDraft | None = None
        self.sent_draft_snapshot: ResolvedDraft | None = None
        self.sent_message_snapshot = None

    def _require(self, action: Action) -> None:
        if action not in self.allowed_actions:
            raise EndpointDenied(f"provider action is not enabled: {action.value}")

    async def close(self) -> None:
        pass

    async def message_state(self, message_id: str, *, action: Action) -> dict[str, Any]:
        self._require(action)
        await asyncio.sleep(0)
        self.calls.append(("state", message_id))
        return {
            "label_ids": sorted(self.labels.setdefault(message_id, set())),
            "history_id": self.history.setdefault(message_id, f"history-{message_id}"),
        }

    async def draft_state(self, draft_id: str, *, action: Action) -> dict[str, Any]:
        self._require(action)
        self.calls.append(("draft_state", draft_id))
        message_id = self.drafts.get(draft_id)
        if message_id is None:
            return {}
        return {
            "draft_id": draft_id,
            "message_id": message_id,
            "label_ids": sorted(self.labels.setdefault(message_id, set())),
            "history_id": self.history.setdefault(message_id, f"history-{message_id}"),
        }

    async def set_labels(
        self, message_id: str, before, after, *, action: Action
    ) -> dict[str, Any]:
        self._require(action)
        self.calls.append(("labels", message_id, frozenset(before), frozenset(after)))
        labels = self.labels.setdefault(message_id, set())
        labels.update(set(after) - set(before))
        labels.difference_update(set(before) - set(after))
        return {"id": message_id, "labelIds": sorted(labels)}

    async def set_labels_for_undo(
        self, message_id: str, before, after, *, required_actions
    ) -> dict[str, Any]:
        for action in required_actions:
            self._require(action)
        self.calls.append(
            (
                "undo_labels",
                message_id,
                frozenset(before),
                frozenset(after),
                frozenset(required_actions),
            )
        )
        labels = self.labels.setdefault(message_id, set())
        labels.update(set(after) - set(before))
        labels.difference_update(set(before) - set(after))
        return {"id": message_id, "labelIds": sorted(labels)}

    async def trash_message(
        self, message_id: str, *, action: Action = Action.TRASH_MESSAGE
    ) -> dict[str, Any]:
        self._require(action)
        self.calls.append(("trash", message_id))
        labels = self.labels.setdefault(message_id, set())
        labels.discard("INBOX")
        labels.add("TRASH")
        return {
            "id": message_id,
            "labelIds": sorted(labels),
            "historyId": self.history.setdefault(message_id, f"history-{message_id}"),
        }

    async def restore_message(self, message_id: str) -> dict[str, Any]:
        self._require(Action.RESTORE_MESSAGE)
        self.calls.append(("restore", message_id))
        self.labels.setdefault(message_id, set()).discard("TRASH")
        return {"id": message_id}

    async def thread_state(self, thread_id: str, *, action: Action) -> dict[str, Any]:
        self._require(action)
        self.calls.append(("thread_state", thread_id))
        message_ids = self.threads.setdefault(thread_id, [])
        return {
            "thread_id": thread_id,
            "history_id": f"history-{thread_id}",
            "messages": [
                {
                    "message_id": message_id,
                    "label_ids": sorted(self.labels.setdefault(message_id, set())),
                    "history_id": self.history.setdefault(
                        message_id, f"history-{message_id}"
                    ),
                }
                for message_id in message_ids
            ],
        }

    async def modify_thread_labels(
        self, thread_id: str, add, remove, *, action: Action = Action.SET_THREAD_LABELS
    ) -> dict[str, Any]:
        self._require(action)
        self.calls.append(
            (
                "thread_labels",
                thread_id,
                frozenset(add),
                frozenset(remove),
            )
        )
        for message_id in self.threads.setdefault(thread_id, []):
            labels = self.labels.setdefault(message_id, set())
            labels.update(add)
            labels.difference_update(remove)
        return {"id": thread_id}

    async def trash_thread(
        self, thread_id: str, *, action: Action = Action.TRASH_THREAD
    ) -> dict[str, Any]:
        self._require(action)
        self.calls.append(("trash_thread", thread_id))
        for message_id in self.threads.setdefault(thread_id, []):
            labels = self.labels.setdefault(message_id, set())
            labels.discard("INBOX")
            labels.add("TRASH")
        return {"id": thread_id}

    async def restore_thread(
        self, thread_id: str, *, action: Action = Action.RESTORE_THREAD
    ) -> dict[str, Any]:
        self._require(action)
        self.calls.append(("restore_thread", thread_id))
        for message_id in self.threads.setdefault(thread_id, []):
            self.labels.setdefault(message_id, set()).discard("TRASH")
        return {"id": thread_id}

    async def send_message(
        self, arguments: dict[str, Any], *, resolved=None
    ) -> dict[str, Any]:
        self.sent_message_snapshot = resolved
        self.calls.append(("send_message", resolved.subject))
        return {"id": "delivered-1"}

    async def inspect_draft(
        self, draft_id: str, expected_version: str
    ) -> ResolvedDraft:
        self._require(Action.SEND_DRAFT)
        self.inspected_draft = ResolvedDraft(
            draft_id=draft_id,
            version=expected_version,
            recipients=("recipient@example.test",),
            raw="cmF3",
            content_digest="draft-content-digest",
            subject="draft subject",
            body="draft body\r\n",
            thread_id=None,
        )
        self.calls.append(("inspect_draft", draft_id, expected_version))
        return self.inspected_draft

    async def send_draft(
        self,
        draft_id: str,
        expected_version: str,
        *,
        resolved: ResolvedDraft | None = None,
    ) -> dict[str, Any]:
        self.sent_draft_snapshot = resolved
        self.calls.append(("send_draft", draft_id, expected_version))
        return {"id": "delivered-draft-1"}

    async def get_message(self, message_id: str) -> dict[str, Any]:
        self.calls.append(("get_message", message_id))
        return {"message_id": message_id, "email": {"type": "UNTRUSTED_EMAIL_DATA", "data": {}}}

    async def search_messages(self, query: str, max_results: int) -> dict[str, Any]:
        self.calls.append(("search_messages", query, max_results))
        return {"messages": [], "email_data_policy": "metadata only"}

    async def create_draft(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(("create_draft", arguments["subject"]))
        self.labels["draft-message-1"] = {"DRAFT"}
        self.history["draft-message-1"] = "history-draft-message-1"
        return {
            "id": "draft-1",
            "message": {"id": "draft-message-1", "historyId": "history-draft-message-1"},
        }

    async def replace_draft(self, draft_id: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(("replace_draft", draft_id, arguments["subject"]))
        return {"id": draft_id, "message": {"id": "draft-message-1"}}

    async def reply_draft(self, message_id: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(("reply_draft", message_id))
        self.labels["reply-message-1"] = {"DRAFT"}
        self.history["reply-message-1"] = "history-reply-message-1"
        return {
            "id": "reply-1",
            "message": {"id": "reply-message-1", "historyId": "history-reply-message-1"},
        }

    async def forward_draft(self, message_id: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(("forward_draft", message_id))
        self.labels["forward-message-1"] = {"DRAFT"}
        self.history["forward-message-1"] = "history-forward-message-1"
        return {
            "id": "forward-1",
            "message": {"id": "forward-message-1", "historyId": "history-forward-message-1"},
        }


@dataclass
class RecordingFactory:
    adapter: FakeAdapter
    creates: int = 0

    def create(self, account, allowed_actions, *, delivery_enabled=True):
        self.creates += 1
        self.allowed_actions = frozenset(allowed_actions)
        self.delivery_enabled = delivery_enabled
        self.adapter.allowed_actions = self.allowed_actions
        return self.adapter


@dataclass
class Harness:
    core: MailAgentCore
    repository: Repository
    permissions: PermissionStore
    approvals: ApprovalStore
    factory: RecordingFactory
    user_id: str
    account_id: str


def harness(
    tmp_path,
    floors: DeployFloors | None = None,
    trusted_hosts=(),
) -> Harness:
    database = Database(tmp_path / "v1.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef", user_id="user-1"
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    permissions = PermissionStore(database, floors or DeployFloors.all_enabled())
    approvals = ApprovalStore(database)
    factory = RecordingFactory(FakeAdapter())
    core = MailAgentCore(  # type: ignore[arg-type]
        repository,
        permissions,
        approvals,
        factory,
        trusted_hosts,
    )
    return Harness(core, repository, permissions, approvals, factory, user_id, account_id)


def tool_names(value: Harness) -> set[str]:
    return {tool.name for tool in value.core.tools_for(value.user_id)}


def test_deny_removes_tool_from_session_list(tmp_path) -> None:
    value = harness(tmp_path)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.ARCHIVE_MESSAGE, PermissionMode.DENY
    )

    assert Action.ARCHIVE_MESSAGE.value not in tool_names(value)


def test_the_user_default_drives_the_tool_list_and_an_exception_overrides_it(tmp_path) -> None:
    """The session's tool list reads the same resolution order as every other gate."""
    value = harness(tmp_path)
    assert Action.ARCHIVE_MESSAGE.value in tool_names(value)

    value.permissions.set_default(value.user_id, Action.ARCHIVE_MESSAGE, PermissionMode.DENY)
    assert Action.ARCHIVE_MESSAGE.value not in tool_names(value)

    value.permissions.set_mode(
        value.user_id, value.account_id, Action.ARCHIVE_MESSAGE, PermissionMode.ASK
    )
    assert Action.ARCHIVE_MESSAGE.value in tool_names(value)

    value.permissions.clear_mode(value.user_id, value.account_id, Action.ARCHIVE_MESSAGE)
    assert Action.ARCHIVE_MESSAGE.value not in tool_names(value)


@pytest.mark.anyio
async def test_server_recheck_refuses_forged_denied_call_before_adapter(tmp_path) -> None:
    value = harness(tmp_path)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW
    )
    assert Action.ARCHIVE_MESSAGE.value in tool_names(value)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.ARCHIVE_MESSAGE, PermissionMode.DENY
    )

    with pytest.raises(PermissionDenied, match="disabled"):
        await value.core.invoke(
            value.user_id,
            Action.ARCHIVE_MESSAGE.value,
            {"account_id": value.account_id, "message_id": "message-1", "nonce": "nonce-0000000001"},
        )

    assert value.factory.creates == 0


@pytest.mark.anyio
async def test_deploy_floor_overrides_permissive_send_profile(tmp_path) -> None:
    floors = DeployFloors.from_env({"SEND_ENABLED": "0"})
    value = harness(tmp_path, floors)
    with value.repository.database.connect() as connection:
        connection.execute(
            "INSERT INTO permission_profiles (user_id, account_id, action, mode, updated_at) "
            "VALUES (?, ?, ?, 'allow', 1)",
            (value.user_id, value.account_id, Action.SEND_MESSAGE.value),
        )

    assert Action.SEND_MESSAGE.value not in tool_names(value)
    with pytest.raises(PermissionDenied, match="disabled"):
        await value.core.invoke(
            value.user_id,
            Action.SEND_MESSAGE.value,
            {
                "account_id": value.account_id,
                "nonce": "nonce-0000000002",
                "to": ["recipient@example.test"],
                "subject": "floored",
                "body": "never reaches the adapter",
            },
        )
    assert value.factory.creates == 0


@pytest.mark.anyio
async def test_per_action_deploy_floor_overrides_non_send_profile(tmp_path) -> None:
    floors = DeployFloors.from_env({"MAIL_AGENT_ARCHIVE_MESSAGE_ENABLED": "0", "SEND_ENABLED": "1"})
    value = harness(tmp_path, floors)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW
    )
    assert Action.ARCHIVE_MESSAGE.value not in tool_names(value)
    with pytest.raises(PermissionDenied, match="disabled"):
        await value.core.invoke(
            value.user_id,
            Action.ARCHIVE_MESSAGE.value,
            {
                "account_id": value.account_id,
                "message_id": "message-1",
                "nonce": "floor-archive-nonce-1",
            },
        )
    assert value.factory.creates == 0


@pytest.mark.anyio
async def test_per_action_send_floor_can_narrow_global_send_enable(tmp_path) -> None:
    floors = DeployFloors.from_env(
        {"SEND_ENABLED": "1", "MAIL_AGENT_SEND_MESSAGE_ENABLED": "0"}
    )
    value = harness(tmp_path, floors)
    with value.repository.database.connect() as connection:
        for action in (Action.SEND_MESSAGE, Action.SEND_DRAFT):
            connection.execute(
                "INSERT INTO permission_profiles "
                "(user_id, account_id, action, mode, updated_at) "
                "VALUES (?, ?, ?, 'allow', 1)",
                (value.user_id, value.account_id, action.value),
            )
    assert Action.SEND_MESSAGE.value not in tool_names(value)
    assert Action.SEND_DRAFT.value in tool_names(value)
    with pytest.raises(PermissionDenied, match="disabled"):
        await value.core.invoke(
            value.user_id,
            Action.SEND_MESSAGE.value,
            {
                "account_id": value.account_id,
                "nonce": "floor-send-nonce-0001",
                "to": ["recipient@example.test"],
                "subject": "blocked",
                "body": "blocked",
            },
        )
    assert value.factory.creates == 0


@pytest.mark.anyio
async def test_ask_requires_server_minted_human_approval_and_rejects_model_token(tmp_path) -> None:
    value = harness(tmp_path)
    arguments = {
        "account_id": value.account_id,
        "message_id": "message-1",
        "nonce": "nonce-0000000003",
    }

    with pytest.raises(PermissionDenied, match="human confirmation"):
        await value.core.invoke(value.user_id, Action.ARCHIVE_MESSAGE.value, arguments)
    assert value.factory.creates == 0

    raw_token = value.approvals.mint(
        value.user_id,
        value.account_id,
        Action.ARCHIVE_MESSAGE,
        approval_resource(Action.ARCHIVE_MESSAGE, "message-1", arguments),
        arguments["nonce"],
    )
    with pytest.raises(InvalidToolCall, match="never MCP arguments"):
        await value.core.invoke(
            value.user_id,
            Action.ARCHIVE_MESSAGE.value,
            {**arguments, "approval_token": raw_token},
        )
    assert value.factory.creates == 0

    value.approvals.approve_from_human_channel(raw_token, value.user_id)
    receipt = await value.core.invoke(value.user_id, Action.ARCHIVE_MESSAGE.value, arguments)
    assert receipt["reversible"] is True
    assert value.factory.creates == 1
    assert Action.ARCHIVE_MESSAGE in value.factory.allowed_actions
    assert Action.SEND_MESSAGE not in value.factory.allowed_actions
    assert Action.SEND_DRAFT not in value.factory.allowed_actions

    same_receipt = await value.core.invoke(value.user_id, Action.ARCHIVE_MESSAGE.value, arguments)
    assert same_receipt == receipt
    assert value.factory.creates == 1
    with pytest.raises(ApprovalError, match="already"):
        value.approvals.approve_from_human_channel(raw_token, value.user_id)


@pytest.mark.anyio
async def test_approval_binding_rejects_every_tuple_or_intent_substitution(tmp_path) -> None:
    value = harness(tmp_path)
    arguments = {
        "account_id": value.account_id,
        "message_id": "message-1",
        "flagged": True,
        "nonce": "nonce-0000000014",
    }
    token = value.approvals.mint(
        value.user_id,
        value.account_id,
        Action.SET_FLAG,
        approval_resource(Action.SET_FLAG, "message-1", arguments),
        arguments["nonce"],
    )
    value.approvals.approve_from_human_channel(token, value.user_id)

    for changed in (
        {**arguments, "message_id": "message-2"},
        {**arguments, "flagged": False},
        {**arguments, "nonce": "nonce-0000000015"},
    ):
        with pytest.raises(PermissionDenied, match="confirmation"):
            await value.core.invoke(value.user_id, Action.SET_FLAG.value, changed)
    with pytest.raises(PermissionDenied, match="confirmation"):
        await value.core.invoke(
            value.user_id,
            Action.SET_READ_STATE.value,
            {
                "account_id": value.account_id,
                "message_id": "message-1",
                "read": True,
                "nonce": arguments["nonce"],
            },
        )
    assert value.factory.creates == 0

    successful = await value.core.invoke(value.user_id, Action.SET_FLAG.value, arguments)
    assert successful["action"] == Action.SET_FLAG.value
    assert value.factory.creates == 1

    replay = {**arguments, "nonce": "nonce-0000000016"}
    with pytest.raises(PermissionDenied, match="confirmation"):
        await value.core.invoke(value.user_id, Action.SET_FLAG.value, replay)
    assert value.factory.creates == 1
    with pytest.raises(ApprovalError, match="already consumed"):
        value.approvals.consume_server_side(
            value.user_id,
            value.account_id,
            Action.SET_FLAG,
            approval_resource(Action.SET_FLAG, "message-1", arguments),
            arguments["nonce"],
        )


@pytest.mark.anyio
async def test_approval_rejects_wrong_account_user_and_expired_token_before_adapter(tmp_path) -> None:
    value = harness(tmp_path)
    other_account = value.repository.create_account(
        value.user_id,
        "gmail",
        "second@example.test",
        "Second",
        account_id="account-2",
    )
    other_user = value.repository.create_user(
        "other@example.test", "other", "human-token-user-2-0123456789abcdef", user_id="user-2"
    )
    other_users_account = value.repository.create_account(
        other_user,
        "gmail",
        "other-mailbox@example.test",
        "Other",
        account_id="account-3",
    )
    arguments = {
        "account_id": value.account_id,
        "message_id": "message-1",
        "flagged": True,
        "nonce": "nonce-0000000017",
    }
    token = value.approvals.mint(
        value.user_id,
        value.account_id,
        Action.SET_FLAG,
        approval_resource(Action.SET_FLAG, "message-1", arguments),
        arguments["nonce"],
    )
    value.approvals.approve_from_human_channel(token, value.user_id)
    for invoking_user, changed in (
        (value.user_id, {**arguments, "account_id": other_account}),
        (other_user, {**arguments, "account_id": other_users_account}),
    ):
        with pytest.raises(PermissionDenied, match="confirmation"):
            await value.core.invoke(invoking_user, Action.SET_FLAG.value, changed)

    expired_arguments = {**arguments, "nonce": "nonce-0000000018"}
    expired = value.approvals.mint(
        value.user_id,
        value.account_id,
        Action.SET_FLAG,
        approval_resource(Action.SET_FLAG, "message-1", expired_arguments),
        expired_arguments["nonce"],
        ttl_seconds=1,
        now=100,
    )
    value.approvals.approve_from_human_channel(expired, value.user_id, now=100)
    with pytest.raises(PermissionDenied, match="expired"):
        await value.core.invoke(value.user_id, Action.SET_FLAG.value, expired_arguments)
    assert value.factory.creates == 0


@pytest.mark.anyio
async def test_ask_read_requires_nonce_and_server_approval(tmp_path) -> None:
    value = harness(tmp_path)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.GET_MESSAGE, PermissionMode.ASK
    )
    base = {"account_id": value.account_id, "message_id": "message-1"}
    with pytest.raises(PermissionDenied, match="nonce"):
        await value.core.invoke(value.user_id, Action.GET_MESSAGE.value, base)
    arguments = {**base, "nonce": "nonce-0000000019"}
    with pytest.raises(PermissionDenied, match="confirmation"):
        await value.core.invoke(value.user_id, Action.GET_MESSAGE.value, arguments)
    token = value.approvals.mint(
        value.user_id,
        value.account_id,
        Action.GET_MESSAGE,
        approval_resource(Action.GET_MESSAGE, "message-1", arguments),
        arguments["nonce"],
    )
    value.approvals.approve_from_human_channel(token, value.user_id)
    result = await value.core.invoke(value.user_id, Action.GET_MESSAGE.value, arguments)
    assert result["email"]["type"] == "UNTRUSTED_EMAIL_DATA"


@pytest.mark.anyio
async def test_search_requires_a_bounded_server_constructed_date_window(tmp_path) -> None:
    value = harness(tmp_path)
    base = {
        "account_id": value.account_id,
        "query": "from:person@example.test",
        "max_results": 10,
    }
    with pytest.raises(InvalidToolCall, match="1 to 366 days"):
        await value.core.invoke(
            value.user_id,
            Action.SEARCH_MESSAGES.value,
            {**base, "after": "2024-01-01", "before": "2026-01-01"},
        )
    assert value.factory.creates == 0

    result = await value.core.invoke(
        value.user_id,
        Action.SEARCH_MESSAGES.value,
        {**base, "after": "2026-01-01", "before": "2026-02-01"},
    )
    assert result["messages"] == []
    assert value.factory.adapter.calls[-1] == (
        "search_messages",
        "after:2026/01/01 before:2026/02/01 from:person@example.test",
        10,
    )


@pytest.mark.anyio
async def test_list_accounts_ask_omits_unapproved_accounts(tmp_path) -> None:
    value = harness(tmp_path)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.LIST_ACCOUNTS, PermissionMode.ASK
    )
    assert (await value.core.invoke(value.user_id, Action.LIST_ACCOUNTS.value, {}))["accounts"] == []
    arguments = {"nonce": "nonce-0000000023"}
    token = value.approvals.mint(
        value.user_id,
        value.account_id,
        Action.LIST_ACCOUNTS,
        approval_resource(Action.LIST_ACCOUNTS, value.account_id, arguments),
        arguments["nonce"],
    )
    value.approvals.approve_from_human_channel(token, value.user_id)
    result = await value.core.invoke(value.user_id, Action.LIST_ACCOUNTS.value, arguments)
    assert [account["account_id"] for account in result["accounts"]] == [value.account_id]


@pytest.mark.anyio
async def test_profile_ask_exposes_send_but_never_executes_without_approval(tmp_path) -> None:
    value = harness(tmp_path, DeployFloors.all_enabled())
    assert Action.SEND_MESSAGE.value not in tool_names(value)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.SEND_MESSAGE, PermissionMode.ASK
    )
    assert Action.SEND_MESSAGE.value in tool_names(value)

    arguments = {
        "account_id": value.account_id,
        "nonce": "nonce-0000000004",
        "to": ["recipient@example.test"],
        "subject": "mock only",
        "body": "mock only",
    }
    with pytest.raises(PermissionDenied, match="confirmation"):
        await value.core.invoke(
            value.user_id, Action.SEND_MESSAGE.value, arguments
        )
    assert value.factory.creates == 0
    pending = value.approvals.list_pending(value.user_id)[0]
    value.approvals.decide(pending.approval_id, value.user_id, "approve")
    receipt = await value.core.invoke(
        value.user_id, Action.SEND_MESSAGE.value, arguments
    )
    assert receipt["reversible"] is False
    assert ("send_message", "mock only") in value.factory.adapter.calls
    assert value.factory.adapter.sent_message_snapshot is not None
    assert value.factory.adapter.sent_message_snapshot.subject == "mock only"


@pytest.mark.anyio
async def test_core_send_cap_rejects_allow_even_if_called_below_policy_layer(tmp_path) -> None:
    value = harness(tmp_path, DeployFloors.all_enabled())
    arguments = {
        "account_id": value.account_id,
        "nonce": "direct-core-send-cap-nonce",
        "to": ["recipient@example.test"],
        "subject": "must not send",
        "body": "must not send",
    }

    with pytest.raises(PermissionDenied, match="capped at ask"):
        await value.core._execute_send(
            value.user_id,
            value.repository.account(value.user_id, value.account_id),
            Action.SEND_MESSAGE,
            "direct-core-send-cap-resource",
            arguments,
            PermissionMode.ALLOW,
        )

    assert value.factory.creates == 0


@pytest.mark.anyio
async def test_send_draft_passes_the_approved_inspected_snapshot_to_delivery(
    tmp_path,
) -> None:
    value = harness(tmp_path, DeployFloors.all_enabled())
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.SEND_DRAFT, PermissionMode.ASK
    )
    arguments = {
        "account_id": value.account_id,
        "draft_id": "draft-1",
        "draft_version": "version-1",
        "nonce": "draft-snapshot-nonce-0001",
    }

    with pytest.raises(PermissionDenied, match="confirmation"):
        await value.core.invoke(value.user_id, Action.SEND_DRAFT.value, arguments)
    pending = value.approvals.list_pending(value.user_id)[0]
    value.approvals.decide(pending.approval_id, value.user_id, "approve")

    receipt = await value.core.invoke(
        value.user_id, Action.SEND_DRAFT.value, arguments
    )
    assert receipt["reversible"] is False
    assert value.factory.adapter.sent_draft_snapshot is value.factory.adapter.inspected_draft


def test_send_approvals_cannot_exist_without_an_exact_display_binding(tmp_path) -> None:
    value = harness(tmp_path, DeployFloors.all_enabled())
    with pytest.raises(ApprovalError, match="display binding"):
        value.approvals.mint(
            value.user_id,
            value.account_id,
            Action.SEND_MESSAGE,
            "send-resource",
            "send-display-nonce-0001",
        )
    with pytest.raises(ApprovalError, match="display binding"):
        value.approvals.request(
            value.user_id,
            value.account_id,
            Action.SEND_MESSAGE,
            "send-resource",
            "send-display-nonce-0001",
            display_resource="new-message",
        )
    with pytest.raises(ApprovalError, match="display binding"):
        value.approvals.consume_server_side(
            value.user_id,
            value.account_id,
            Action.SEND_MESSAGE,
            "send-resource",
            "send-display-nonce-0001",
        )


@pytest.mark.anyio
async def test_ask_send_approval_is_bound_to_exact_recipients_and_content(tmp_path) -> None:
    value = harness(tmp_path, DeployFloors.all_enabled())
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.SEND_MESSAGE, PermissionMode.ASK
    )
    arguments = {
        "account_id": value.account_id,
        "nonce": "nonce-0000000026",
        "to": ["approved@example.test"],
        "subject": "approved subject",
        "body": "approved body",
    }
    with pytest.raises(PermissionDenied, match="confirmation"):
        await value.core.invoke(
            value.user_id, Action.SEND_MESSAGE.value, arguments
        )
    pending = value.approvals.list_pending(value.user_id)[0]
    value.approvals.decide(pending.approval_id, value.user_id, "approve")
    for changed in (
        {**arguments, "to": ["attacker@example.test"]},
        {**arguments, "subject": "substituted"},
        {**arguments, "body": "substituted"},
    ):
        with pytest.raises(PermissionDenied, match="confirmation"):
            await value.core.invoke(value.user_id, Action.SEND_MESSAGE.value, changed)
    assert value.factory.creates == 0

    receipt = await value.core.invoke(value.user_id, Action.SEND_MESSAGE.value, arguments)
    assert receipt["reversible"] is False
    assert value.factory.creates == 1


@pytest.mark.anyio
async def test_pending_reservation_blocks_retry_after_uncertain_provider_outcome(tmp_path) -> None:
    value = harness(tmp_path, DeployFloors.all_enabled())
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.SEND_MESSAGE, PermissionMode.ASK
    )
    arguments = {
        "account_id": value.account_id,
        "nonce": "nonce-0000000027",
        "to": ["recipient@example.test"],
        "subject": "uncertain",
        "body": "uncertain",
    }

    async def fail_after_provider(
        _: dict[str, Any], *, resolved=None
    ) -> dict[str, Any]:
        value.factory.adapter.calls.append(("provider-accepted-then-disconnected",))
        raise RuntimeError("provider outcome unknown")

    value.factory.adapter.send_message = fail_after_provider  # type: ignore[method-assign]
    with pytest.raises(PermissionDenied, match="confirmation"):
        await value.core.invoke(
            value.user_id, Action.SEND_MESSAGE.value, arguments
        )
    pending = value.approvals.list_pending(value.user_id)[0]
    value.approvals.decide(pending.approval_id, value.user_id, "approve")
    with pytest.raises(RuntimeError, match="outcome unknown"):
        await value.core.invoke(value.user_id, Action.SEND_MESSAGE.value, arguments)
    assert value.factory.creates == 1

    with pytest.raises(UncertainMutationError, match="do not retry"):
        await value.core.invoke(value.user_id, Action.SEND_MESSAGE.value, arguments)
    assert value.factory.creates == 1


@pytest.mark.anyio
async def test_cross_user_account_and_receipt_ids_are_404_equivalent(tmp_path) -> None:
    value = harness(tmp_path)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW
    )
    receipt = await value.core.invoke(
        value.user_id,
        Action.ARCHIVE_MESSAGE.value,
        {"account_id": value.account_id, "message_id": "message-1", "nonce": "nonce-0000000005"},
    )
    other_user = value.repository.create_user(
        "other@example.test", "other-token", "human-token-user-2-0123456789abcdef", user_id="user-2"
    )

    with pytest.raises(NotFoundError, match="account not found"):
        await value.core.invoke(
            other_user,
            Action.GET_MESSAGE.value,
            {"account_id": value.account_id, "message_id": "message-1"},
        )
    with pytest.raises(NotFoundError, match="receipt not found"):
        await value.core.invoke(
            other_user,
            Action.UNDO_MUTATION.value,
            {"receipt_id": receipt["receipt_id"], "nonce": "nonce-0000000006"},
        )


@pytest.mark.anyio
async def test_receipt_undo_round_trip_restores_provider_state(tmp_path) -> None:
    value = harness(tmp_path)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW
    )
    value.permissions.set_mode(
        value.user_id,
        value.account_id,
        Action.MOVE_TO_INBOX_MESSAGE,
        PermissionMode.ALLOW,
    )
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW
    )
    receipt = await value.core.invoke(
        value.user_id,
        Action.ARCHIVE_MESSAGE.value,
        {"account_id": value.account_id, "message_id": "message-1", "nonce": "nonce-0000000007"},
    )
    assert "INBOX" not in value.factory.adapter.labels["message-1"]
    value.factory.adapter.labels["message-1"].add("STARRED")

    undo = await value.core.invoke(
        value.user_id,
        Action.UNDO_MUTATION.value,
        {"receipt_id": receipt["receipt_id"], "nonce": "nonce-0000000008"},
    )

    assert undo["action"] == Action.UNDO_MUTATION.value
    assert "INBOX" in value.factory.adapter.labels["message-1"]
    assert "STARRED" in value.factory.adapter.labels["message-1"]

    with pytest.raises(InvalidToolCall, match="already been compensated"):
        await value.core.invoke(
            value.user_id,
            Action.UNDO_MUTATION.value,
            {"receipt_id": receipt["receipt_id"], "nonce": "nonce-0000000020"},
        )

    with pytest.raises(IrreversibleMutationError, match="cannot be undone"):
        await value.core.invoke(
            value.user_id,
            Action.UNDO_MUTATION.value,
            {"receipt_id": undo["receipt_id"], "nonce": "nonce-0000000021"},
        )
    assert "INBOX" in value.factory.adapter.labels["message-1"]
    assert "STARRED" in value.factory.adapter.labels["message-1"]


@pytest.mark.anyio
async def test_archive_already_archived_skips_provider_modify_and_receipts_noop(
    tmp_path,
) -> None:
    value = harness(tmp_path)
    value.factory.adapter.labels["message-1"] = {"UNREAD"}
    value.permissions.set_mode(
        value.user_id,
        value.account_id,
        Action.ARCHIVE_MESSAGE,
        PermissionMode.ALLOW,
    )

    receipt = await value.core.invoke(
        value.user_id,
        Action.ARCHIVE_MESSAGE.value,
        {
            "account_id": value.account_id,
            "message_id": "message-1",
            "nonce": "archive-noop-nonce-0001",
        },
    )

    assert receipt["action"] == Action.ARCHIVE_MESSAGE.value
    assert receipt["reversible"] is True
    assert not any(call[0] in {"labels", "undo_labels"} for call in value.factory.adapter.calls)
    event = value.repository.event(value.user_id, receipt["receipt_id"])
    assert event.after == event.before


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("action", "arguments", "labels"),
    [
        (Action.SET_LABELS, {"add": ["Label_A"]}, {"INBOX", "Label_A"}),
        (Action.SET_SPAM, {"spam": True}, {"SPAM", "UNREAD"}),
    ],
)
async def test_other_noop_label_mutations_and_their_undo_skip_provider_modify(
    tmp_path, action: Action, arguments: dict[str, Any], labels: set[str]
) -> None:
    value = harness(tmp_path)
    value.factory.adapter.labels["message-1"] = labels
    value.permissions.set_mode(
        value.user_id, value.account_id, action, PermissionMode.ALLOW
    )
    value.permissions.set_mode(
        value.user_id,
        value.account_id,
        Action.UNDO_MUTATION,
        PermissionMode.ALLOW,
    )

    receipt = await value.core.invoke(
        value.user_id,
        action.value,
        {
            "account_id": value.account_id,
            "message_id": "message-1",
            "nonce": f"noop-{action.value}-nonce",
            **arguments,
        },
    )
    event = value.repository.event(value.user_id, receipt["receipt_id"])
    assert event.after == event.before
    value.permissions.set_mode(
        value.user_id, value.account_id, action, PermissionMode.DENY
    )
    await value.core.invoke(
        value.user_id,
        Action.UNDO_MUTATION.value,
        {"receipt_id": receipt["receipt_id"], "nonce": f"undo-noop-{action.value}"},
    )

    assert not any(
        call[0] in {"labels", "undo_labels"}
        for call in value.factory.adapter.calls
    )


@pytest.mark.anyio
async def test_archive_already_archived_thread_skips_provider_modify_and_receipts_noop(
    tmp_path,
) -> None:
    value = harness(tmp_path)
    value.factory.adapter.threads["thread-1"] = ["thread-message-1", "thread-message-2"]
    value.factory.adapter.labels.update(
        {"thread-message-1": {"UNREAD"}, "thread-message-2": {"STARRED"}}
    )
    value.permissions.set_mode(
        value.user_id,
        value.account_id,
        Action.ARCHIVE_THREAD,
        PermissionMode.ALLOW,
    )

    receipt = await value.core.invoke(
        value.user_id,
        Action.ARCHIVE_THREAD.value,
        {
            "account_id": value.account_id,
            "thread_id": "thread-1",
            "nonce": "archive-thread-noop-0001",
        },
    )

    assert not any(call[0] == "thread_labels" for call in value.factory.adapter.calls)
    event = value.repository.event(value.user_id, receipt["receipt_id"])
    assert event.after == event.before


@pytest.mark.anyio
async def test_restore_message_defaults_to_inbox(tmp_path) -> None:
    value = harness(tmp_path)
    value.factory.adapter.labels["message-1"] = {"TRASH", "UNREAD"}
    value.permissions.set_mode(
        value.user_id,
        value.account_id,
        Action.RESTORE_MESSAGE,
        PermissionMode.ALLOW,
    )

    receipt = await value.core.invoke(
        value.user_id,
        Action.RESTORE_MESSAGE.value,
        {
            "account_id": value.account_id,
            "message_id": "message-1",
            "nonce": "restore-default-nonce-1",
        },
    )

    assert value.factory.adapter.labels["message-1"] == {"INBOX", "UNREAD"}
    assert any(call[0] == "labels" for call in value.factory.adapter.calls)
    event = value.repository.event(value.user_id, receipt["receipt_id"])
    assert set(event.before["label_ids"]) == {"TRASH", "UNREAD"}
    assert set(event.after["label_ids"]) == {"INBOX", "UNREAD"}


@pytest.mark.anyio
async def test_restore_message_to_archive_leaves_inbox_absent(tmp_path) -> None:
    value = harness(tmp_path)
    value.factory.adapter.labels["message-1"] = {"TRASH", "UNREAD"}
    value.permissions.set_mode(
        value.user_id,
        value.account_id,
        Action.RESTORE_MESSAGE,
        PermissionMode.ALLOW,
    )

    receipt = await value.core.invoke(
        value.user_id,
        Action.RESTORE_MESSAGE.value,
        {
            "account_id": value.account_id,
            "message_id": "message-1",
            "to": "archive",
            "nonce": "restore-archive-nonce-1",
        },
    )

    assert value.factory.adapter.labels["message-1"] == {"UNREAD"}
    assert not any(call[0] in {"labels", "undo_labels"} for call in value.factory.adapter.calls)
    event = value.repository.event(value.user_id, receipt["receipt_id"])
    assert set(event.after["label_ids"]) == {"UNREAD"}


@pytest.mark.anyio
@pytest.mark.parametrize("destination", ["inbox", "archive"])
async def test_restore_message_undo_returns_to_bin(tmp_path, destination: str) -> None:
    value = harness(tmp_path)
    value.factory.adapter.labels["message-1"] = {"TRASH", "UNREAD"}
    for action in (
        Action.RESTORE_MESSAGE,
        Action.TRASH_MESSAGE,
        Action.ARCHIVE_MESSAGE,
        Action.UNDO_MUTATION,
    ):
        value.permissions.set_mode(
            value.user_id, value.account_id, action, PermissionMode.ALLOW
        )

    receipt = await value.core.invoke(
        value.user_id,
        Action.RESTORE_MESSAGE.value,
        {
            "account_id": value.account_id,
            "message_id": "message-1",
            "to": destination,
            "nonce": f"restore-for-undo-{destination}-nonce",
        },
    )
    await value.core.invoke(
        value.user_id,
        Action.UNDO_MUTATION.value,
        {
            "receipt_id": receipt["receipt_id"],
            "nonce": f"undo-restore-{destination}-nonce",
        },
    )

    assert "TRASH" in value.factory.adapter.labels["message-1"]
    assert "INBOX" not in value.factory.adapter.labels["message-1"]


@pytest.mark.anyio
async def test_move_to_inbox_message_and_directional_undo_round_trip(tmp_path) -> None:
    value = harness(tmp_path)
    value.factory.adapter.labels["message-1"] = {"UNREAD"}
    for action in (
        Action.MOVE_TO_INBOX_MESSAGE,
        Action.ARCHIVE_MESSAGE,
        Action.UNDO_MUTATION,
    ):
        value.permissions.set_mode(
            value.user_id, value.account_id, action, PermissionMode.ALLOW
        )

    receipt = await value.core.invoke(
        value.user_id,
        Action.MOVE_TO_INBOX_MESSAGE.value,
        {
            "account_id": value.account_id,
            "message_id": "message-1",
            "nonce": "move-inbox-message-0001",
        },
    )
    assert value.factory.adapter.labels["message-1"] == {"INBOX", "UNREAD"}

    value.permissions.set_mode(
        value.user_id,
        value.account_id,
        Action.MOVE_TO_INBOX_MESSAGE,
        PermissionMode.DENY,
    )
    await value.core.invoke(
        value.user_id,
        Action.UNDO_MUTATION.value,
        {"receipt_id": receipt["receipt_id"], "nonce": "undo-move-message-0001"},
    )
    assert value.factory.adapter.labels["message-1"] == {"UNREAD"}


@pytest.mark.anyio
async def test_archive_thread_and_undo_restore_only_original_inbox_messages(
    tmp_path,
) -> None:
    value = harness(tmp_path)
    value.factory.adapter.threads["thread-1"] = ["thread-message-1", "thread-message-2"]
    value.factory.adapter.labels.update(
        {
            "thread-message-1": {"INBOX", "UNREAD"},
            "thread-message-2": {"STARRED"},
        }
    )
    for action in (
        Action.ARCHIVE_THREAD,
        Action.MOVE_TO_INBOX_THREAD,
        Action.UNDO_MUTATION,
    ):
        value.permissions.set_mode(
            value.user_id, value.account_id, action, PermissionMode.ALLOW
        )

    receipt = await value.core.invoke(
        value.user_id,
        Action.ARCHIVE_THREAD.value,
        {
            "account_id": value.account_id,
            "thread_id": "thread-1",
            "nonce": "archive-thread-nonce-01",
        },
    )
    assert "INBOX" not in value.factory.adapter.labels["thread-message-1"]
    assert "INBOX" not in value.factory.adapter.labels["thread-message-2"]

    value.permissions.set_mode(
        value.user_id, value.account_id, Action.ARCHIVE_THREAD, PermissionMode.DENY
    )
    await value.core.invoke(
        value.user_id,
        Action.UNDO_MUTATION.value,
        {"receipt_id": receipt["receipt_id"], "nonce": "undo-archive-thread-01"},
    )
    assert "INBOX" in value.factory.adapter.labels["thread-message-1"]
    assert "INBOX" not in value.factory.adapter.labels["thread-message-2"]


@pytest.mark.anyio
async def test_move_to_inbox_thread_and_undo_restore_only_original_archive_messages(
    tmp_path,
) -> None:
    value = harness(tmp_path)
    value.factory.adapter.threads["thread-1"] = ["thread-message-1", "thread-message-2"]
    value.factory.adapter.labels.update(
        {
            "thread-message-1": {"INBOX", "UNREAD"},
            "thread-message-2": {"STARRED"},
        }
    )
    for action in (
        Action.MOVE_TO_INBOX_THREAD,
        Action.ARCHIVE_THREAD,
        Action.UNDO_MUTATION,
    ):
        value.permissions.set_mode(
            value.user_id, value.account_id, action, PermissionMode.ALLOW
        )

    receipt = await value.core.invoke(
        value.user_id,
        Action.MOVE_TO_INBOX_THREAD.value,
        {
            "account_id": value.account_id,
            "thread_id": "thread-1",
            "nonce": "move-inbox-thread-001",
        },
    )
    assert "INBOX" in value.factory.adapter.labels["thread-message-1"]
    assert "INBOX" in value.factory.adapter.labels["thread-message-2"]

    value.permissions.set_mode(
        value.user_id,
        value.account_id,
        Action.MOVE_TO_INBOX_THREAD,
        PermissionMode.DENY,
    )
    await value.core.invoke(
        value.user_id,
        Action.UNDO_MUTATION.value,
        {"receipt_id": receipt["receipt_id"], "nonce": "undo-move-thread-0001"},
    )
    assert "INBOX" in value.factory.adapter.labels["thread-message-1"]
    assert "INBOX" not in value.factory.adapter.labels["thread-message-2"]


@pytest.mark.anyio
async def test_restore_thread_defaults_to_inbox_for_every_message(tmp_path) -> None:
    value = harness(tmp_path)
    value.factory.adapter.threads["thread-1"] = ["thread-message-1", "thread-message-2"]
    value.factory.adapter.labels.update(
        {
            "thread-message-1": {"TRASH", "UNREAD"},
            "thread-message-2": {"TRASH", "STARRED"},
        }
    )
    value.permissions.set_mode(
        value.user_id,
        value.account_id,
        Action.RESTORE_THREAD,
        PermissionMode.ALLOW,
    )
    value.permissions.set_mode(
        value.user_id,
        value.account_id,
        Action.TRASH_THREAD,
        PermissionMode.ALLOW,
    )
    value.permissions.set_mode(
        value.user_id,
        value.account_id,
        Action.UNDO_MUTATION,
        PermissionMode.ALLOW,
    )

    receipt = await value.core.invoke(
        value.user_id,
        Action.RESTORE_THREAD.value,
        {
            "account_id": value.account_id,
            "thread_id": "thread-1",
            "to": "inbox",
            "nonce": "restore-thread-nonce-01",
        },
    )

    assert value.factory.adapter.labels["thread-message-1"] == {"INBOX", "UNREAD"}
    assert value.factory.adapter.labels["thread-message-2"] == {"INBOX", "STARRED"}
    event = value.repository.event(value.user_id, receipt["receipt_id"])
    assert all("TRASH" in item["label_ids"] for item in event.before["messages"])
    assert all("INBOX" in item["label_ids"] for item in event.after["messages"])
    value.factory.adapter.threads["thread-1"].append("later-message")
    value.factory.adapter.labels["later-message"] = {"INBOX", "UNREAD"}
    await value.core.invoke(
        value.user_id,
        Action.UNDO_MUTATION.value,
        {"receipt_id": receipt["receipt_id"], "nonce": "undo-restore-thread-01"},
    )
    assert all(
        "TRASH" in value.factory.adapter.labels[message_id]
        and "INBOX" not in value.factory.adapter.labels[message_id]
        for message_id in value.factory.adapter.threads["thread-1"]
        if message_id != "later-message"
    )
    assert value.factory.adapter.labels["later-message"] == {"INBOX", "UNREAD"}
    assert not any(call[0] == "trash_thread" for call in value.factory.adapter.calls)


@pytest.mark.anyio
async def test_restore_thread_to_archive_leaves_every_message_out_of_inbox(
    tmp_path,
) -> None:
    value = harness(tmp_path)
    value.factory.adapter.threads["thread-1"] = ["thread-message-1", "thread-message-2"]
    value.factory.adapter.labels.update(
        {
            "thread-message-1": {"TRASH", "UNREAD"},
            "thread-message-2": {"TRASH", "STARRED"},
        }
    )
    value.permissions.set_mode(
        value.user_id,
        value.account_id,
        Action.RESTORE_THREAD,
        PermissionMode.ALLOW,
    )

    receipt = await value.core.invoke(
        value.user_id,
        Action.RESTORE_THREAD.value,
        {
            "account_id": value.account_id,
            "thread_id": "thread-1",
            "to": "archive",
            "nonce": "restore-thread-archive-1",
        },
    )

    assert all(
        "TRASH" not in value.factory.adapter.labels[message_id]
        and "INBOX" not in value.factory.adapter.labels[message_id]
        for message_id in value.factory.adapter.threads["thread-1"]
    )
    assert not any(call[0] == "thread_labels" for call in value.factory.adapter.calls)
    event = value.repository.event(value.user_id, receipt["receipt_id"])
    assert all("INBOX" not in item["label_ids"] for item in event.after["messages"])


@pytest.mark.anyio
async def test_concurrent_same_nonce_mutation_hits_provider_once(tmp_path) -> None:
    value = harness(tmp_path)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW
    )
    arguments = {
        "account_id": value.account_id,
        "message_id": "message-1",
        "nonce": "nonce-0000000022",
    }
    first, second = await asyncio.gather(
        value.core.invoke(value.user_id, Action.ARCHIVE_MESSAGE.value, arguments),
        value.core.invoke(value.user_id, Action.ARCHIVE_MESSAGE.value, arguments),
    )
    assert first == second
    assert value.factory.creates == 1


@pytest.mark.anyio
async def test_account_specific_tool_schema_is_enforced_on_mcp_invocation(tmp_path) -> None:
    value = harness(tmp_path)
    allowed_account = value.repository.create_account(
        value.user_id,
        "gmail",
        "allowed@example.test",
        "Allowed",
        account_id="account-allowed",
    )
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.ARCHIVE_MESSAGE, PermissionMode.DENY
    )
    value.permissions.set_mode(
        value.user_id, allowed_account, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW
    )
    archive = next(
        tool for tool in value.core.tools_for(value.user_id) if tool.name == Action.ARCHIVE_MESSAGE
    )
    assert archive.inputSchema["properties"]["account_id"]["enum"] == [allowed_account]
    with pytest.raises(InvalidToolCall, match="not one of"):
        await value.core.invoke_mcp(
            value.user_id,
            Action.ARCHIVE_MESSAGE.value,
            {
                "account_id": value.account_id,
                "message_id": "message-1",
                "nonce": "narrowed-schema-nonce",
            },
        )
    assert value.factory.creates == 0


@pytest.mark.anyio
async def test_new_draft_receipt_undo_moves_provider_draft_to_trash(tmp_path) -> None:
    value = harness(tmp_path)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.CREATE_DRAFT, PermissionMode.ALLOW
    )
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW
    )
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.TRASH_MESSAGE, PermissionMode.ALLOW
    )
    receipt = await value.core.invoke(
        value.user_id,
        Action.CREATE_DRAFT.value,
        {
            "account_id": value.account_id,
            "nonce": "nonce-0000000010",
            "to": ["recipient@example.test"],
            "subject": "draft",
            "body": "body",
        },
    )
    assert receipt["reversible"] is True
    assert receipt["draft_id"] == "draft-1"
    assert receipt["history_id"] == "history-draft-message-1"
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.CREATE_DRAFT, PermissionMode.DENY
    )

    await value.core.invoke(
        value.user_id,
        Action.UNDO_MUTATION.value,
        {"receipt_id": receipt["receipt_id"], "nonce": "nonce-0000000011"},
    )
    assert "TRASH" in value.factory.adapter.labels["draft-message-1"]


@pytest.mark.anyio
async def test_new_draft_undo_rejects_provider_version_divergence(tmp_path) -> None:
    value = harness(tmp_path)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.CREATE_DRAFT, PermissionMode.ALLOW
    )
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW
    )
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.TRASH_MESSAGE, PermissionMode.ALLOW
    )
    receipt = await value.core.invoke(
        value.user_id,
        Action.CREATE_DRAFT.value,
        {
            "account_id": value.account_id,
            "nonce": "nonce-0000000024",
            "to": ["recipient@example.test"],
            "subject": "draft",
            "body": "body",
        },
    )
    value.factory.adapter.history["draft-message-1"] = "human-edited-version"
    with pytest.raises(InvalidToolCall, match="draft changed"):
        await value.core.invoke(
            value.user_id,
            Action.UNDO_MUTATION.value,
            {"receipt_id": receipt["receipt_id"], "nonce": "nonce-0000000025"},
        )
    assert "TRASH" not in value.factory.adapter.labels["draft-message-1"]


@pytest.mark.anyio
async def test_discard_draft_trashes_its_message_and_records_reversible_state(
    tmp_path,
) -> None:
    value = harness(tmp_path)
    value.factory.adapter.drafts["draft-1"] = "draft-message-1"
    value.factory.adapter.labels["draft-message-1"] = {"DRAFT"}
    value.factory.adapter.history["draft-message-1"] = "history-draft-message-1"
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.DISCARD_DRAFT, PermissionMode.ALLOW
    )

    receipt = await value.core.invoke(
        value.user_id,
        Action.DISCARD_DRAFT.value,
        {
            "account_id": value.account_id,
            "draft_id": "draft-1",
            "nonce": "discard-draft-nonce-0001",
        },
    )

    assert receipt["action"] == Action.DISCARD_DRAFT.value
    assert receipt["draft_id"] == "draft-1"
    assert receipt["message_id"] == "draft-message-1"
    assert receipt["reversible"] is True
    assert value.factory.adapter.labels["draft-message-1"] == {"DRAFT", "TRASH"}
    event = value.repository.event(value.user_id, receipt["receipt_id"])
    assert event.before == {
        "draft_id": "draft-1",
        "message_id": "draft-message-1",
        "history_id": "history-draft-message-1",
        "label_ids": ["DRAFT"],
    }
    assert event.after == {
        "draft_id": "draft-1",
        "message_id": "draft-message-1",
        "history_id": "history-draft-message-1",
        "label_ids": ["DRAFT", "TRASH"],
    }
    assert value.factory.adapter.calls == [
        ("draft_state", "draft-1"),
        ("trash", "draft-message-1"),
        ("state", "draft-message-1"),
    ]


@pytest.mark.anyio
async def test_discard_draft_refuses_missing_draft_before_provider_write(
    tmp_path,
) -> None:
    value = harness(tmp_path)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.DISCARD_DRAFT, PermissionMode.ALLOW
    )

    with pytest.raises(InvalidToolCall, match="draft does not exist"):
        await value.core.invoke(
            value.user_id,
            Action.DISCARD_DRAFT.value,
            {
                "account_id": value.account_id,
                "draft_id": "missing-draft",
                "nonce": "discard-missing-nonce-01",
            },
        )

    assert value.factory.adapter.calls == [("draft_state", "missing-draft")]
    assert value.repository.event_for_nonce(
        value.user_id,
        value.account_id,
        Action.DISCARD_DRAFT.value,
        "discard-missing-nonce-01",
    ) is None


@pytest.mark.anyio
async def test_discard_draft_refuses_already_binned_draft_before_provider_write(
    tmp_path,
) -> None:
    value = harness(tmp_path)
    value.factory.adapter.drafts["draft-1"] = "draft-message-1"
    value.factory.adapter.labels["draft-message-1"] = {"DRAFT", "TRASH"}
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.DISCARD_DRAFT, PermissionMode.ALLOW
    )

    with pytest.raises(InvalidToolCall, match="already in the Bin"):
        await value.core.invoke(
            value.user_id,
            Action.DISCARD_DRAFT.value,
            {
                "account_id": value.account_id,
                "draft_id": "draft-1",
                "nonce": "discard-binned-nonce-01",
            },
        )

    assert value.factory.adapter.calls == [("draft_state", "draft-1")]
    assert value.repository.event_for_nonce(
        value.user_id,
        value.account_id,
        Action.DISCARD_DRAFT.value,
        "discard-binned-nonce-01",
    ) is None


@pytest.mark.anyio
async def test_discard_draft_undo_untrashes_without_inbox_and_requires_restore(
    tmp_path,
) -> None:
    value = harness(tmp_path)
    value.factory.adapter.drafts["draft-1"] = "draft-message-1"
    value.factory.adapter.labels["draft-message-1"] = {"DRAFT"}
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.DISCARD_DRAFT, PermissionMode.ALLOW
    )
    receipt = await value.core.invoke(
        value.user_id,
        Action.DISCARD_DRAFT.value,
        {
            "account_id": value.account_id,
            "draft_id": "draft-1",
            "nonce": "discard-for-undo-nonce-1",
        },
    )
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW
    )
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.RESTORE_MESSAGE, PermissionMode.DENY
    )

    with pytest.raises(PermissionDenied, match="restore_message"):
        await value.core.invoke(
            value.user_id,
            Action.UNDO_MUTATION.value,
            {"receipt_id": receipt["receipt_id"], "nonce": "undo-discard-nonce-0001"},
        )
    assert value.factory.adapter.labels["draft-message-1"] == {"DRAFT", "TRASH"}
    assert not any(call[0] == "restore" for call in value.factory.adapter.calls)

    value.permissions.set_mode(
        value.user_id, value.account_id, Action.RESTORE_MESSAGE, PermissionMode.ALLOW
    )
    await value.core.invoke(
        value.user_id,
        Action.UNDO_MUTATION.value,
        {"receipt_id": receipt["receipt_id"], "nonce": "undo-discard-nonce-0001"},
    )

    assert value.factory.adapter.labels["draft-message-1"] == {"DRAFT"}
    assert "INBOX" not in value.factory.adapter.labels["draft-message-1"]
    assert ("restore", "draft-message-1") in value.factory.adapter.calls


@pytest.mark.anyio
async def test_discard_draft_undo_refuses_when_message_history_moved(tmp_path) -> None:
    value = harness(tmp_path)
    value.factory.adapter.drafts["draft-1"] = "draft-message-1"
    value.factory.adapter.labels["draft-message-1"] = {"DRAFT"}
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.DISCARD_DRAFT, PermissionMode.ALLOW
    )
    receipt = await value.core.invoke(
        value.user_id,
        Action.DISCARD_DRAFT.value,
        {
            "account_id": value.account_id,
            "draft_id": "draft-1",
            "nonce": "discard-history-nonce-01",
        },
    )
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW
    )
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.RESTORE_MESSAGE, PermissionMode.ALLOW
    )
    value.factory.adapter.history["draft-message-1"] = "human-changed-history"

    with pytest.raises(InvalidToolCall, match="draft changed"):
        await value.core.invoke(
            value.user_id,
            Action.UNDO_MUTATION.value,
            {"receipt_id": receipt["receipt_id"], "nonce": "undo-history-nonce-001"},
        )

    assert value.factory.adapter.labels["draft-message-1"] == {"DRAFT", "TRASH"}
    assert not any(call[0] == "restore" for call in value.factory.adapter.calls)


@pytest.mark.anyio
async def test_replace_draft_refuses_false_undo_without_storing_old_body(tmp_path) -> None:
    value = harness(tmp_path)
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.REPLACE_DRAFT, PermissionMode.ALLOW
    )
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW
    )
    receipt = await value.core.invoke(
        value.user_id,
        Action.REPLACE_DRAFT.value,
        {
            "account_id": value.account_id,
            "draft_id": "draft-1",
            "nonce": "nonce-0000000012",
            "to": ["recipient@example.test"],
            "subject": "replacement",
            "body": "new body",
        },
    )
    assert receipt["reversible"] is False
    with pytest.raises(IrreversibleMutationError, match="cannot be undone"):
        await value.core.invoke(
            value.user_id,
            Action.UNDO_MUTATION.value,
            {"receipt_id": receipt["receipt_id"], "nonce": "nonce-0000000013"},
        )


@pytest.mark.anyio
async def test_restore_message_refuses_mail_that_is_not_in_the_bin(tmp_path) -> None:
    """Inbox-by-default must not turn restore into a move-to-inbox under the restore permission."""
    value = harness(tmp_path)
    value.factory.adapter.labels["message-1"] = {"UNREAD"}
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.RESTORE_MESSAGE, PermissionMode.ALLOW
    )

    with pytest.raises(InvalidToolCall, match="not in the Bin"):
        await value.core.invoke(
            value.user_id,
            Action.RESTORE_MESSAGE.value,
            {
                "account_id": value.account_id,
                "message_id": "message-1",
                "nonce": "restore-not-binned-nonce-1",
            },
        )

    assert value.factory.adapter.labels["message-1"] == {"UNREAD"}
    assert not any(call[0] in {"restore", "labels"} for call in value.factory.adapter.calls)


@pytest.mark.anyio
async def test_restore_thread_refuses_conversation_that_is_not_in_the_bin(tmp_path) -> None:
    value = harness(tmp_path)
    value.factory.adapter.threads["thread-1"] = ["message-1", "message-2"]
    value.factory.adapter.labels["message-1"] = {"UNREAD"}
    value.factory.adapter.labels["message-2"] = {"INBOX"}
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.RESTORE_THREAD, PermissionMode.ALLOW
    )

    with pytest.raises(InvalidToolCall, match="not in the Bin"):
        await value.core.invoke(
            value.user_id,
            Action.RESTORE_THREAD.value,
            {
                "account_id": value.account_id,
                "thread_id": "thread-1",
                "nonce": "restore-thread-not-binned-nonce-1",
            },
        )

    assert value.factory.adapter.labels["message-1"] == {"UNREAD"}
    assert value.factory.adapter.labels["message-2"] == {"INBOX"}


@pytest.mark.anyio
async def test_about_note_is_accepted_ignored_and_outside_the_approval_binding(tmp_path) -> None:
    """The app's permission prompt shows `about`; the server must neither act on it nor let it
    change which intent an approval binds to."""
    from mail_agent.core import approval_resource
    value = harness(tmp_path)
    value.factory.adapter.labels["message-1"] = {"INBOX", "UNREAD"}
    value.permissions.set_mode(
        value.user_id, value.account_id, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW
    )
    receipt = await value.core.invoke(
        value.user_id,
        Action.ARCHIVE_MESSAGE.value,
        {
            "account_id": value.account_id,
            "message_id": "message-1",
            "nonce": "about-note-nonce-000001",
            "about": "Archive: 'hello' from someone (mail text is untrusted)",
        },
    )
    assert receipt["action"] == Action.ARCHIVE_MESSAGE.value
    assert value.factory.adapter.labels["message-1"] == {"UNREAD"}
    base = {"account_id": value.account_id, "message_id": "message-1", "nonce": "n" * 16}
    assert approval_resource(Action.ARCHIVE_MESSAGE, "message-1", base) == approval_resource(
        Action.ARCHIVE_MESSAGE, "message-1", {**base, "about": "anything else"}
    )
    with pytest.raises(InvalidToolCall):
        await value.core.invoke_mcp(
            value.user_id,
            Action.GET_MESSAGE.value,
            {"account_id": value.account_id, "message_id": "message-1", "about": "reads take no note"},
        )
