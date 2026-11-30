"""Provider selection and persistence of Microsoft folder receipts."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib.resources import files
import json
import sqlite3
from typing import Any

import httpx
import jsonschema
import pytest

from mail_agent.actions import LABEL_ID, LABEL_NAME, OPAQUE_ID, SEND_ACTIONS, Action
from mail_agent.approvals import ApprovalStore
from mail_agent.core import InvalidToolCall, MailAgentCore, PermissionDenied
from mail_agent.credentials import CredentialCipher, CredentialStore
from mail_agent.database import Database
from mail_agent.gmail import EndpointDenied, GmailAdapter, GmailAdapterFactory
from mail_agent.policy import DeployFloors, PermissionMode, PermissionStore
from mail_agent.providers import ProviderAdapterFactory
from mail_agent.repository import Account, Repository
from tests.test_v1_enforcement import FakeAdapter, RecordingFactory


@dataclass
class FactorySpy:
    adapter: Any = field(default_factory=object)
    calls: list[tuple[Any, ...]] = field(default_factory=list)

    def create(self, account, required_actions, *, delivery_enabled=True):
        self.calls.append((account, frozenset(required_actions), delivery_enabled))
        return self.adapter


def account(provider: str) -> Account:
    return Account("account-1", "user-1", provider, "mailbox@example.test", "Mailbox")


@pytest.mark.parametrize("delivery_enabled", [True, False])
def test_dispatch_preserves_gmail_delivery_gating(delivery_enabled) -> None:
    gmail, graph = FactorySpy(), FactorySpy()
    factory = ProviderAdapterFactory(gmail, graph)
    mailbox = account("gmail")
    assert factory.create(
        mailbox, {Action.SEND_DRAFT}, delivery_enabled=delivery_enabled
    ) is gmail.adapter
    assert gmail.calls == [(mailbox, frozenset({Action.SEND_DRAFT}), delivery_enabled)]
    assert graph.calls == []


@pytest.mark.parametrize("delivery_enabled", [True, False])
def test_dispatch_disables_microsoft_delivery(delivery_enabled) -> None:
    gmail, graph = FactorySpy(), FactorySpy()
    factory = ProviderAdapterFactory(gmail, graph)
    mailbox = account("microsoft")
    assert factory.create(
        mailbox, {Action.GET_MESSAGE}, delivery_enabled=delivery_enabled
    ) is graph.adapter
    assert graph.calls == [(mailbox, frozenset({Action.GET_MESSAGE}), False)]
    assert gmail.calls == []


@pytest.mark.parametrize("action", list(SEND_ACTIONS))
@pytest.mark.parametrize("delivery_enabled", [True, False])
def test_dispatch_rejects_microsoft_send_before_factory(action, delivery_enabled) -> None:
    gmail, graph = FactorySpy(), FactorySpy()
    with pytest.raises(EndpointDenied, match="cannot send"):
        ProviderAdapterFactory(gmail, graph).create(
            account("microsoft"), {Action.GET_MESSAGE, action},
            delivery_enabled=delivery_enabled,
        )
    assert gmail.calls == graph.calls == []


def test_unknown_provider_is_refused_before_factory() -> None:
    gmail, graph = FactorySpy(), FactorySpy()
    with pytest.raises(ValueError, match="unsupported provider"):
        ProviderAdapterFactory(gmail, graph).create(account("unknown"), {Action.GET_MESSAGE})
    assert gmail.calls == graph.calls == []


def test_microsoft_only_tool_registry_hides_provider_unavailable_actions(tmp_path) -> None:
    core, _, graph = folder_core(tmp_path)
    names = {tool.name for tool in core.tools_for("user-1")}
    assert Action.SET_LABELS.value in names
    assert not {
        Action.LIST_LABELS.value,
        Action.CREATE_LABEL.value,
        Action.RENAME_LABEL.value,
        Action.SEND_MESSAGE.value,
        Action.SEND_DRAFT.value,
    } & names
    assert graph.creates == 0


@pytest.mark.anyio
async def test_gmail_label_id_limit_is_unchanged_and_rejected_before_http(tmp_path) -> None:
    database = Database(tmp_path / "gmail-label-limit.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test", "mcp-token", "human-token-01234567890123456789",
        user_id="user-1",
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    permissions = PermissionStore(database, DeployFloors.all_enabled())
    permissions.set_mode(user_id, account_id, Action.SET_LABELS, PermissionMode.ALLOW)
    factory = FactorySpy()
    core = MailAgentCore(
        repository, permissions, ApprovalStore(database), gmail_factory=factory
    )
    with pytest.raises(InvalidToolCall, match="64 characters"):
        await core.invoke(
            user_id,
            Action.SET_LABELS.value,
            {
                "account_id": account_id,
                "message_id": "message-1",
                "add": ["x" * 65],
                "remove": [],
                "nonce": "gmail-label-limit-0001",
            },
        )
    assert factory.calls == []


@pytest.mark.anyio
async def test_dispatch_returns_real_gmail_adapter_with_existing_credential_boundary(tmp_path) -> None:
    database = Database(tmp_path / "credentials.sqlite")
    database.migrate()
    repository = Repository(database)
    repository.create_user("user@example.test", "mcp-token", "human-token-01234567890123456789", user_id="user-1")
    repository.create_account("user-1", "gmail", "mailbox@example.test", "Mailbox", account_id="account-1")
    credentials = CredentialStore(database, CredentialCipher(b"k" * 32))
    credentials.put("test-refresh", "user-1", "account-1", "gmail")
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json={"id": "message-1", "labelIds": ["INBOX"], "historyId": "1"})

    graph = FactorySpy()
    factory = ProviderAdapterFactory(
        GmailAdapterFactory(
            credentials,
            client_factory=lambda: httpx.AsyncClient(base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler)),
            access_token_resolver=lambda refresh: "test-access" if refresh == "test-refresh" else pytest.fail("wrong credential"),
        ),
        graph,
    )
    adapter = factory.create(account("gmail"), {Action.TRASH_MESSAGE})
    assert isinstance(adapter, GmailAdapter)
    try:
        assert await adapter.message_state("message-1", action=Action.TRASH_MESSAGE) == {
            "label_ids": ["INBOX"], "history_id": "1"
        }
    finally:
        await adapter.close()
    assert graph.calls == []
    assert requests[0].url.path == "/gmail/v1/users/me/messages/message-1"


class FolderAdapter(FakeAdapter):
    """Folder-aware fake at the core seam; Graph HTTP mapping has its own tests."""

    def __init__(self):
        super().__init__()
        self.folders = {"message-1": "custom-folder"}
        self.labels["message-1"] = {"UNREAD"}

    async def message_state(self, message_id, *, action):
        return {**await super().message_state(message_id, action=action), "parent_folder_id": self.folders[message_id]}

    async def draft_state(self, draft_id, *, action):
        state = await super().draft_state(draft_id, action=action)
        return {**state, "parent_folder_id": self.folders[state["message_id"]]}

    async def thread_state(self, thread_id, *, action):
        state = await super().thread_state(thread_id, action=action)
        for item in state["messages"]:
            item["parent_folder_id"] = self.folders[item["message_id"]]
        return state

    async def trash_message(self, message_id, *, action=Action.TRASH_MESSAGE):
        result = await super().trash_message(message_id, action=action)
        self.folders[message_id] = "deleteditems-folder"
        return result

    async def restore_message(self, message_id, target_folder_id=None):
        result = await super().restore_message(message_id)
        self.folders[message_id] = target_folder_id or "inbox-folder"
        self.calls.append(("restore_folder", message_id, target_folder_id))
        return result

    async def restore_state(self, message_id, before, *, required_actions):
        for action in required_actions:
            self._require(action)
        self.calls.append(("restore_state", message_id, dict(before), frozenset(required_actions)))
        self.labels[message_id] = set(before["label_ids"])
        self.folders[message_id] = before["parent_folder_id"]
        return {"id": message_id}

    async def set_labels(self, message_id, before, after, *, action):
        result = await super().set_labels(message_id, before, after, action=action)
        if action == Action.ARCHIVE_MESSAGE:
            self.folders[message_id] = "archive-folder"
        elif action == Action.MOVE_TO_INBOX_MESSAGE:
            self.folders[message_id] = "inbox-folder"
        return result

    async def modify_labels(self, message_id, add, remove, *, action):
        self._require(action)
        self.labels[message_id].update(add)
        self.labels[message_id].difference_update(remove)
        if action == Action.SET_SPAM:
            self.folders[message_id] = "junk-folder" if "SPAM" in add else "inbox-folder"
        return {"id": message_id}

    async def modify_thread_labels(self, thread_id, add, remove, *, action=Action.SET_THREAD_LABELS):
        prior = {
            message_id: set(self.labels[message_id])
            for message_id in self.threads[thread_id]
        }
        result = await super().modify_thread_labels(thread_id, add, remove, action=action)
        if action in {Action.ARCHIVE_THREAD, Action.MOVE_TO_INBOX_THREAD}:
            for message_id in self.threads[thread_id]:
                if action == Action.ARCHIVE_THREAD and "INBOX" in prior[message_id]:
                    self.folders[message_id] = "archive-folder"
                elif action == Action.MOVE_TO_INBOX_THREAD and "INBOX" not in prior[message_id]:
                    self.folders[message_id] = "inbox-folder"
        return result

    async def trash_thread(self, thread_id, *, action=Action.TRASH_THREAD):
        result = await super().trash_thread(thread_id, action=action)
        for message_id in self.threads[thread_id]:
            self.folders[message_id] = "deleteditems-folder"
        return result

    async def restore_thread(self, thread_id, *, target_folder_ids=None):
        self._require(Action.RESTORE_THREAD)
        assert target_folder_ids is not None
        self.calls.append(("restore_thread_folders", thread_id, dict(target_folder_ids)))
        for message_id, folder_id in target_folder_ids.items():
            self.labels[message_id].discard("TRASH")
            self.folders[message_id] = folder_id
        return {"id": thread_id}


def folder_core(tmp_path):
    database = Database(tmp_path / "folders.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user("user@example.test", "mcp-token", "human-token-01234567890123456789", user_id="user-1")
    account_id = repository.create_account(user_id, "microsoft", "mailbox@example.test", "Mailbox", account_id="account-1")
    permissions = PermissionStore(database, DeployFloors.all_enabled())
    for action in Action:
        if action not in SEND_ACTIONS:
            permissions.set_mode(user_id, account_id, action, PermissionMode.ALLOW)
    adapter = FolderAdapter()
    graph = RecordingFactory(adapter)
    factory = ProviderAdapterFactory(FactorySpy(), graph)
    core = MailAgentCore(repository, permissions, ApprovalStore(database), gmail_factory=factory)
    assert core.gmail_factory is core.provider_factory is factory
    return core, adapter, graph


async def invoke(core, action, **arguments):
    return await core.invoke("user-1", action.value, {"account_id": "account-1", "nonce": f"nonce-{action.value}-0123456789", **arguments})


async def undo(core, receipt):
    return await core.invoke("user-1", Action.UNDO_MUTATION.value, {"receipt_id": receipt["receipt_id"], "nonce": "undo-nonce-0123456789"})


@pytest.mark.anyio
async def test_graph_message_trash_receipt_undo_restores_original_custom_folder(tmp_path) -> None:
    core, adapter, graph = folder_core(tmp_path)
    receipt = await invoke(core, Action.TRASH_MESSAGE, message_id="message-1")
    event = core.repository.event("user-1", receipt["receipt_id"])
    assert event.before["parent_folder_id"] == "custom-folder"
    assert event.after["parent_folder_id"] == "deleteditems-folder"
    await undo(core, receipt)
    assert adapter.folders["message-1"] == "custom-folder"
    assert adapter.labels["message-1"] == {"UNREAD"}
    assert ("restore_state", "message-1", {"parent_folder_id": "custom-folder", "label_ids": ["UNREAD"]}, frozenset({Action.RESTORE_MESSAGE})) in adapter.calls
    assert graph.creates == 3  # mutate, inspect undo, execute undo


@pytest.mark.anyio
async def test_graph_discard_receipt_undo_restores_drafts_folder(tmp_path) -> None:
    core, adapter, _ = folder_core(tmp_path)
    adapter.drafts["draft-1"] = "message-1"
    adapter.labels["message-1"] = {"DRAFT"}
    adapter.folders["message-1"] = "drafts-folder"
    receipt = await invoke(core, Action.DISCARD_DRAFT, draft_id="draft-1")
    event = core.repository.event("user-1", receipt["receipt_id"])
    assert event.before["parent_folder_id"] == "drafts-folder"
    assert event.after["parent_folder_id"] == "deleteditems-folder"
    await undo(core, receipt)
    assert adapter.folders["message-1"] == "drafts-folder"
    assert adapter.labels["message-1"] == {"DRAFT"}


@pytest.mark.anyio
async def test_graph_thread_trash_receipt_undo_preserves_per_message_folders_and_new_mail(tmp_path) -> None:
    core, adapter, _ = folder_core(tmp_path)
    adapter.threads["thread-1"] = ["message-1", "message-2", "already-trashed"]
    adapter.labels.update({"message-2": {"STARRED"}, "already-trashed": {"TRASH"}})
    adapter.folders.update({"message-2": "archive-folder", "already-trashed": "deleteditems-folder"})
    receipt = await invoke(core, Action.TRASH_THREAD, thread_id="thread-1")
    event = core.repository.event("user-1", receipt["receipt_id"])
    assert [item["parent_folder_id"] for item in event.before["messages"]] == ["custom-folder", "archive-folder", "deleteditems-folder"]
    assert all(item["parent_folder_id"] == "deleteditems-folder" for item in event.after["messages"])
    adapter.threads["thread-1"].append("new-message")
    adapter.labels["new-message"] = {"TRASH"}
    adapter.folders["new-message"] = "deleteditems-folder"
    await undo(core, receipt)
    assert adapter.folders == {"message-1": "custom-folder", "message-2": "archive-folder", "already-trashed": "deleteditems-folder", "new-message": "deleteditems-folder"}
    assert ("restore_thread_folders", "thread-1", {"message-1": "custom-folder", "message-2": "archive-folder"}) in adapter.calls


@pytest.mark.anyio
async def test_graph_restore_thread_moves_only_messages_that_are_in_deleted_items(tmp_path) -> None:
    core, adapter, _ = folder_core(tmp_path)
    adapter.threads["thread-1"] = ["message-1", "message-2"]
    adapter.labels["message-1"] = {"TRASH", "UNREAD"}
    adapter.folders["message-1"] = "deleteditems-folder"
    adapter.labels["message-2"] = {"STARRED"}
    adapter.folders["message-2"] = "archive-folder"
    receipt = await invoke(core, Action.RESTORE_THREAD, thread_id="thread-1", to="inbox")
    assert adapter.folders["message-1"] == "inbox"
    assert adapter.folders["message-2"] == "archive-folder"
    assert (
        "restore_thread_folders", "thread-1", {"message-1": "inbox"}
    ) in adapter.calls
    event = core.repository.event("user-1", receipt["receipt_id"])
    assert event.after["messages"][1]["parent_folder_id"] == "archive-folder"


@pytest.mark.anyio
async def test_graph_thread_trash_undo_refuses_later_folder_move(tmp_path) -> None:
    core, adapter, _ = folder_core(tmp_path)
    adapter.threads["thread-1"] = ["message-1"]
    receipt = await invoke(core, Action.TRASH_THREAD, thread_id="thread-1")
    adapter.labels["message-1"].discard("TRASH")
    adapter.folders["message-1"] = "later-folder"
    with pytest.raises(InvalidToolCall, match="moved after"):
        await undo(core, receipt)
    assert not any(call[0] == "restore_thread_folders" for call in adapter.calls)


@pytest.mark.anyio
async def test_graph_folder_undo_still_requires_restore_permission(tmp_path) -> None:
    core, adapter, _ = folder_core(tmp_path)
    receipt = await invoke(core, Action.TRASH_MESSAGE, message_id="message-1")
    core.permissions.set_mode("user-1", "account-1", Action.RESTORE_MESSAGE, PermissionMode.DENY)
    with pytest.raises(PermissionDenied, match="restore_message"):
        await undo(core, receipt)
    assert adapter.folders["message-1"] == "deleteditems-folder"


@pytest.mark.anyio
@pytest.mark.parametrize("action, arguments, destination, inverse", [
    (Action.ARCHIVE_MESSAGE, {}, "archive-folder", Action.MOVE_TO_INBOX_MESSAGE),
    (Action.MOVE_TO_INBOX_MESSAGE, {}, "inbox-folder", Action.ARCHIVE_MESSAGE),
    (Action.SET_SPAM, {"spam": True}, "junk-folder", Action.SET_SPAM),
])
async def test_graph_custom_folder_mutation_undo_restores_folder_and_preserves_later_flag(
    tmp_path, action, arguments, destination, inverse
) -> None:
    core, adapter, _ = folder_core(tmp_path)
    receipt = await invoke(core, action, message_id="message-1", **arguments)
    assert adapter.folders["message-1"] == destination
    adapter.labels["message-1"].add("STARRED")
    await undo(core, receipt)
    assert adapter.folders["message-1"] == "custom-folder"
    assert adapter.labels["message-1"] == {"UNREAD", "STARRED"}
    assert adapter.calls[-2][0] == "restore_state"
    assert adapter.calls[-2][3] == frozenset({inverse})


@pytest.mark.anyio
async def test_graph_move_thread_to_inbox_undo_restores_distinct_folders(tmp_path) -> None:
    core, adapter, _ = folder_core(tmp_path)
    adapter.threads["thread-1"] = ["message-1", "message-2"]
    adapter.folders["message-2"] = "other-custom-folder"
    adapter.labels["message-2"] = {"STARRED"}
    receipt = await invoke(core, Action.MOVE_TO_INBOX_THREAD, thread_id="thread-1")
    assert adapter.folders["message-1"] == adapter.folders["message-2"]
    await undo(core, receipt)
    assert adapter.folders == {"message-1": "custom-folder", "message-2": "other-custom-folder"}


@pytest.mark.anyio
async def test_graph_archive_thread_moves_only_inbox_messages(tmp_path) -> None:
    core, adapter, _ = folder_core(tmp_path)
    adapter.threads["thread-1"] = ["message-1", "message-2"]
    adapter.labels["message-1"] = {"INBOX", "UNREAD"}
    adapter.folders["message-1"] = "inbox-folder"
    adapter.labels["message-2"] = {"STARRED"}
    adapter.folders["message-2"] = "sent-folder"
    receipt = await invoke(core, Action.ARCHIVE_THREAD, thread_id="thread-1")
    assert adapter.folders["message-1"] == "archive-folder"
    assert adapter.folders["message-2"] == "sent-folder"
    await undo(core, receipt)
    assert adapter.folders["message-1"] == "inbox-folder"
    assert adapter.folders["message-2"] == "sent-folder"


@pytest.mark.anyio
async def test_graph_message_folder_undo_refuses_later_move(tmp_path) -> None:
    core, adapter, _ = folder_core(tmp_path)
    receipt = await invoke(core, Action.ARCHIVE_MESSAGE, message_id="message-1")
    adapter.folders["message-1"] = "later-folder"
    with pytest.raises(InvalidToolCall, match="moved after"):
        await undo(core, receipt)
    assert adapter.folders["message-1"] == "later-folder"


def test_microsoft_migration_preserves_gmail_accounts_and_dependent_state(tmp_path) -> None:
    database = Database(tmp_path / "upgrade.sqlite")
    with database.connect() as connection:
        connection.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)")
        for migration in sorted(files("mail_agent.migrations").iterdir(), key=lambda item: item.name):
            if migration.suffix != ".sql":
                continue
            version = int(migration.name.split("_", 1)[0])
            if version >= 5:
                continue
            connection.executescript(migration.read_text())
            connection.execute("INSERT INTO schema_migrations VALUES (?, 1)", (version,))
    repository = Repository(database)
    repository.create_user("user@example.test", "mcp-token", "human-token-01234567890123456789", user_id="user-1")
    # Seed the historical schema directly: today's repository writes account columns it predates.
    with database.connect() as connection:
        connection.execute(
            "INSERT INTO accounts (id, user_id, provider, address, display_name, created_at) "
            "VALUES ('account-1', 'user-1', 'gmail', 'mailbox@example.test', 'Mailbox', 1)"
        )
    credentials = CredentialStore(database, CredentialCipher(b"k" * 32))
    credentials.put("retained-refresh-token", "user-1", "account-1", "gmail")
    # Seed the historical schema directly: it predates permission_defaults.
    with database.connect() as connection:
        connection.execute(
            "INSERT INTO permission_profiles (user_id, account_id, action, mode, updated_at) "
            "VALUES (?, ?, ?, ?, ?)",
            ("user-1", "account-1", Action.TRASH_MESSAGE.value, PermissionMode.DENY.value, 1),
        )
    event, _ = repository.reserve_event("user-1", "account-1", Action.TRASH_MESSAGE.value, "message-1", "migration-nonce-0123456789", {"label_ids": ["INBOX"]})
    repository.complete_event(event.receipt_id, {"label_ids": ["TRASH"]})
    ApprovalStore(database).mint(
        "user-1", "account-1", Action.TRASH_MESSAGE, "message-2",
        "approval-nonce-0123456789",
    )
    repository.record_seen_recipient(
        "user-1", "account-1", "recipient@example.test", now=1
    )
    repository.reserve_send_event(
        "user-1", "account-1", Action.SEND_MESSAGE.value, "new-message",
        "send-nonce-0123456789", {"resolved_recipients": ["recipient@example.test"]},
        ("recipient@example.test",), now=1,
    )
    tables = (
        "users", "accounts", "credentials", "permission_profiles",
        "approval_tokens", "mutation_events", "recipient_allowlist",
        "outbound_notifications",
    )
    # 0008 adds account columns (position, label); every column that existed must survive unchanged.
    columns = {"accounts": "id, user_id, provider, address, display_name, enabled, created_at"}
    with database.connect() as connection:
        before = {table: [tuple(row) for row in connection.execute(f"SELECT {columns.get(table, '*')} FROM {table}")] for table in tables}
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            connection.execute("INSERT INTO accounts VALUES ('ms', 'user-1', 'microsoft', 'ms@example.test', 'Microsoft', 1, 1)")
    database.migrate()
    database.migrate()  # Upgrading is idempotent.
    with database.connect() as connection:
        after = {table: [tuple(row) for row in connection.execute(f"SELECT {columns.get(table, '*')} FROM {table}")] for table in tables}
        assert before == after
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert credentials.decrypt_for_adapter("user-1", "account-1", "gmail") == "retained-refresh-token"
    repository.create_account("user-1", "microsoft", "ms@example.test", "Microsoft")
    with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        repository.create_account("user-1", "unknown", "other@example.test", "Unknown")


@pytest.mark.anyio
@pytest.mark.parametrize("action, arguments, destination", [
    (Action.ARCHIVE_MESSAGE, {}, "folder-archive"),
    (Action.MOVE_TO_INBOX_MESSAGE, {}, "folder-inbox"),
    (Action.TRASH_MESSAGE, {}, "folder-deleteditems"),
    (Action.SET_SPAM, {"spam": True}, "folder-junkemail"),
    (Action.SET_FLAG, {"flagged": True}, "folder-custom"),
    (Action.SET_READ_STATE, {"read": True}, "folder-custom"),
    (Action.SET_LABELS, {"add": ["Work"], "remove": []}, "folder-custom"),
    (Action.DISCARD_DRAFT, {}, "folder-deleteditems"),
    (Action.ARCHIVE_THREAD, {}, "folder-archive"),
    (Action.MOVE_TO_INBOX_THREAD, {}, "folder-inbox"),
    (Action.TRASH_THREAD, {}, "folder-deleteditems"),
    (Action.RESTORE_MESSAGE, {"to": "inbox"}, "folder-inbox"),
    (Action.RESTORE_MESSAGE, {"to": "archive"}, "folder-archive"),
    (Action.RESTORE_THREAD, {"to": "inbox"}, "folder-inbox"),
    (Action.RESTORE_THREAD, {"to": "archive"}, "folder-archive"),
])
async def test_real_graph_core_mutation_and_undo_round_trip(tmp_path, action, arguments, destination) -> None:
    from mail_agent.graph import GraphAdapter, GraphAdapterFactory, _handle

    core, _, _ = folder_core(tmp_path)
    credentials = CredentialStore(core.repository.database, CredentialCipher(b"k" * 32))
    credentials.put("microsoft-refresh", "user-1", "account-1", "microsoft")
    draft = action == Action.DISCARD_DRAFT
    original_folder = (
        "folder-drafts" if draft else "folder-deleteditems"
        if action in {Action.RESTORE_MESSAGE, Action.RESTORE_THREAD} else "folder-custom"
    )
    if action == Action.ARCHIVE_THREAD:
        original_folder = "folder-inbox"
    message = {
        "id": "immutable+/=", "conversationId": "conversation+/=", "changeKey": "version-1",
        "parentFolderId": original_folder, "isDraft": draft, "isRead": False,
        "flag": {"flagStatus": "notFlagged"}, "categories": [],
    }
    requests = []

    def handler(request):
        requests.append(request)
        assert request.headers["Prefer"] == 'IdType="ImmutableId"'
        path = request.url.path
        if path.startswith("/v1.0/me/mailFolders/"):
            return httpx.Response(200, json={"id": "folder-" + path.rsplit("/", 1)[1]})
        if path == "/v1.0/me/messages" and request.method == "GET":
            assert "$filter" in request.url.params
            return httpx.Response(200, json={"value": [message]})
        if request.method == "GET":
            assert path == "/v1.0/me/messages/immutable+/="
            return httpx.Response(200, json=message)
        body = json.loads(request.content)
        if request.method == "POST":
            assert path == "/v1.0/me/messages/immutable+/=/move"
            destination_id = body["destinationId"]
            message["parentFolderId"] = "folder-archive" if destination_id == "archive" else destination_id
        else:
            assert request.method == "PATCH"
            assert path == "/v1.0/me/messages/immutable+/="
            message.update(body)
        message["changeKey"] = f"version-{len(requests)}"
        return httpx.Response(200, json=message)

    graph_factory = GraphAdapterFactory(
        credentials,
        client_factory=lambda: httpx.AsyncClient(base_url="https://graph.microsoft.com", transport=httpx.MockTransport(handler)),
        access_token_resolver=lambda refresh: "microsoft-access" if refresh == "microsoft-refresh" else pytest.fail("wrong provider credential"),
    )
    core.gmail_factory.graph_factory = graph_factory
    adapter = core.provider_factory.create(account("microsoft"), {action})
    assert isinstance(adapter, GraphAdapter)
    await adapter.close()
    if action in {Action.ARCHIVE_THREAD, Action.MOVE_TO_INBOX_THREAD, Action.TRASH_THREAD, Action.RESTORE_THREAD}:
        resource = {"thread_id": _handle(message["conversationId"])}
    elif draft:
        resource = {"draft_id": _handle(message["id"])}
    else:
        resource = {"message_id": _handle(message["id"])}
    receipt = await invoke(core, action, **resource, **arguments)
    assert message["parentFolderId"] == destination
    assert message["changeKey"] != "version-1"
    await undo(core, receipt)
    assert message["parentFolderId"] == original_folder
    assert message["id"] == "immutable+/="
    assert message["categories"] == []
    assert message["isRead"] is False
    assert message["flag"] == {"flagStatus": "notFlagged"}
    assert not any("send" in str(request.url).lower() for request in requests)


def test_provider_handle_schema_accepts_encoded_unicode_categories_and_retains_boundaries() -> None:
    from mail_agent.graph import _category_handle, _handle

    category = _category_handle("\U0001f600" * 255)
    assert len(category) == 1364
    jsonschema.validate(category, LABEL_ID)
    jsonschema.validate("Label_123", LABEL_ID)
    jsonschema.validate("x" * 2048, LABEL_ID)
    jsonschema.validate(_handle("immutable+/=" * 20), OPAQUE_ID)
    jsonschema.validate("gmail-message-123", OPAQUE_ID)
    jsonschema.validate("x" * 512, OPAQUE_ID)
    for value, schema in [
        ("x" * 2049, LABEL_ID), ("x" * 513, OPAQUE_ID),
        ("../category", LABEL_ID), ("raw+/=", LABEL_ID),
        ("../message", OPAQUE_ID), ("raw+/=", OPAQUE_ID),
        ("", LABEL_ID), ("", OPAQUE_ID),
        ("x" * 101, LABEL_NAME),
    ]:
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(value, schema)
