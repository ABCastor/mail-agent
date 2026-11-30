"""Connector-parity actions test suite."""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx
import pytest
from starlette.testclient import TestClient

from mail_agent.actions import TOOL_SPECS, Action
from mail_agent.app import create_app
from mail_agent.approvals import ApprovalStore
from mail_agent.core import (
    InvalidToolCall,
    IrreversibleMutationError,
    MailAgentCore,
    PermissionDenied,
)
from mail_agent.credentials import CredentialCipher, CredentialStore
from mail_agent.database import Database
from mail_agent.gmail import ENDPOINTS, GmailAdapter, GmailAdapterFactory
from mail_agent.policy import DEFAULT_MODES, DeployFloors, PermissionMode, PermissionStore
from mail_agent.pages import ACTION_COPY, GROUPS
from mail_agent.repository import Repository
from tests.test_v1_mcp import _initialize


@pytest.mark.anyio
async def test_new_endpoints_have_exact_method_and_path() -> None:
    # Assert compile-time endpoint dictionary matches brief
    assert ENDPOINTS["threads.modify"].method == "POST"
    assert ENDPOINTS["threads.modify"].path == "/gmail/v1/users/me/threads/{thread_id}/modify"
    assert ENDPOINTS["threads.trash"].method == "POST"
    assert ENDPOINTS["threads.trash"].path == "/gmail/v1/users/me/threads/{thread_id}/trash"
    assert ENDPOINTS["threads.untrash"].method == "POST"
    assert ENDPOINTS["threads.untrash"].path == "/gmail/v1/users/me/threads/{thread_id}/untrash"
    assert ENDPOINTS["labels.create"].method == "POST"
    assert ENDPOINTS["labels.create"].path == "/gmail/v1/users/me/labels"
    assert ENDPOINTS["labels.patch"].method == "PATCH"
    assert ENDPOINTS["labels.patch"].path == "/gmail/v1/users/me/labels/{label_id}"

    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path == "/gmail/v1/users/me/threads/t1/modify":
            return httpx.Response(200, json={"id": "t1"})
        if request.url.path == "/gmail/v1/users/me/threads/t1/trash":
            return httpx.Response(200, json={"id": "t1"})
        if request.url.path == "/gmail/v1/users/me/threads/t1/untrash":
            return httpx.Response(200, json={"id": "t1"})
        if request.url.path == "/gmail/v1/users/me/labels" and request.method == "POST":
            return httpx.Response(200, json={"id": "Label_new", "name": "Work"})
        if request.url.path == "/gmail/v1/users/me/labels/Label_1" and request.method == "PATCH":
            return httpx.Response(200, json={"id": "Label_1", "name": "WorkRenamed"})
        return httpx.Response(404)

    client = httpx.AsyncClient(
        base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler)
    )
    adapter = GmailAdapter(
        "sentinel",
        {
            Action.SET_THREAD_LABELS,
            Action.TRASH_THREAD,
            Action.RESTORE_THREAD,
            Action.CREATE_LABEL,
            Action.RENAME_LABEL,
        },
        client,
    )

    await adapter.modify_thread_labels("t1", add=["L1"], remove=["L2"])
    assert requests[-1].method == "POST"
    assert requests[-1].url.path == "/gmail/v1/users/me/threads/t1/modify"
    assert json.loads(requests[-1].content) == {"addLabelIds": ["L1"], "removeLabelIds": ["L2"]}

    await adapter.trash_thread("t1")
    assert requests[-1].method == "POST"
    assert requests[-1].url.path == "/gmail/v1/users/me/threads/t1/trash"

    await adapter.restore_thread("t1")
    assert requests[-1].method == "POST"
    assert requests[-1].url.path == "/gmail/v1/users/me/threads/t1/untrash"

    await adapter.create_label("Work")
    assert requests[-1].method == "POST"
    assert requests[-1].url.path == "/gmail/v1/users/me/labels"
    assert json.loads(requests[-1].content) == {
        "name": "Work",
        "labelListVisibility": "labelShow",
        "messageListVisibility": "show",
    }

    await adapter.patch_label("Label_1", "WorkRenamed")
    assert requests[-1].method == "PATCH"
    assert requests[-1].url.path == "/gmail/v1/users/me/labels/Label_1"
    assert json.loads(requests[-1].content) == {"name": "WorkRenamed"}

    await client.aclose()


def test_inbox_archive_actions_have_plain_copy_and_are_in_change_group() -> None:
    assert ACTION_COPY[Action.MOVE_TO_INBOX_MESSAGE.value] == (
        "Move to inbox",
        "Back into the inbox. Reversible.",
    )
    assert ACTION_COPY[Action.ARCHIVE_THREAD.value] == (
        "Archive a conversation",
        "Every message in one thread leaves the inbox. Reversible.",
    )
    assert ACTION_COPY[Action.MOVE_TO_INBOX_THREAD.value] == (
        "Move a conversation to the inbox",
        "Every message in one thread goes back into the inbox. Reversible.",
    )
    change_actions = next(actions for name, actions in GROUPS if name == "Change")
    assert {
        Action.MOVE_TO_INBOX_MESSAGE.value,
        Action.ARCHIVE_THREAD.value,
        Action.MOVE_TO_INBOX_THREAD.value,
    } <= set(change_actions)


def test_discard_draft_has_plain_copy_schema_and_is_in_change_group() -> None:
    assert ACTION_COPY[Action.DISCARD_DRAFT.value] == (
        "Discard a draft",
        "Moves a draft to the Bin, where it stays recoverable for 30 days. Reversible.",
    )
    assert Action.DISCARD_DRAFT.value in next(
        actions for name, actions in GROUPS if name == "Change"
    )
    spec = TOOL_SPECS[Action.DISCARD_DRAFT.value]
    assert spec.description == (
        "Discard one draft: moves it to the Bin, where it stays recoverable for "
        "30 days, and returns an undo receipt."
    )
    assert spec.input_schema["required"] == ["account_id", "draft_id", "nonce"]


@pytest.mark.anyio
async def test_discard_draft_uses_get_then_message_trash_and_never_drafts_delete(
    tmp_path,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.method == "GET" and request.url.path == "/gmail/v1/users/me/drafts/draft-1":
            return httpx.Response(
                200,
                json={
                    "id": "draft-1",
                    "message": {
                        "id": "draft-message-1",
                        "historyId": "history-before",
                        "labelIds": ["DRAFT"],
                    },
                },
            )
        if request.method == "POST" and request.url.path == "/gmail/v1/users/me/messages/draft-message-1/trash":
            # A Gmail trash response without metadata carries no labels and no
            # history id; the after-state must come from a fresh read.
            return httpx.Response(200, json={"id": "draft-message-1", "threadId": "draft-message-1"})
        if request.method == "GET" and request.url.path == "/gmail/v1/users/me/messages/draft-message-1":
            return httpx.Response(
                200,
                json={
                    "id": "draft-message-1",
                    "historyId": "history-after",
                    "labelIds": ["DRAFT", "TRASH"],
                },
            )
        return httpx.Response(404)

    database = Database(tmp_path / "discard-draft.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test",
        "mcp-token",
        "human-token-user-1-0123456789abcdef",
        user_id="user-1",
    )
    account_id = repository.create_account(
        user_id,
        "gmail",
        "mailbox@example.test",
        "Mailbox",
        account_id="account-1",
    )
    permissions = PermissionStore(database, DeployFloors.all_enabled())
    permissions.set_mode(
        user_id, account_id, Action.DISCARD_DRAFT, PermissionMode.ALLOW
    )
    credentials = CredentialStore(database, CredentialCipher(b"k" * 32))
    credentials.put("mock-refresh-token", user_id, account_id, "gmail")
    client_factory = lambda: httpx.AsyncClient(
        base_url="https://gmail.googleapis.com",
        transport=httpx.MockTransport(handler),
    )
    core = MailAgentCore(
        repository,
        permissions,
        ApprovalStore(database),
        GmailAdapterFactory(
            credentials,
            client_factory=client_factory,
            access_token_resolver=lambda _: "mock-access-token",
        ),
    )

    receipt = await core.invoke(
        user_id,
        Action.DISCARD_DRAFT.value,
        {
            "account_id": account_id,
            "draft_id": "draft-1",
            "nonce": "discard-httpx-nonce-001",
        },
    )

    assert receipt["reversible"] is True
    assert [(request.method, request.url.path) for request in requests] == [
        ("GET", "/gmail/v1/users/me/drafts/draft-1"),
        ("POST", "/gmail/v1/users/me/messages/draft-message-1/trash"),
        ("GET", "/gmail/v1/users/me/messages/draft-message-1"),
    ]
    assert dict(requests[0].url.params) == {"format": "minimal"}
    assert requests[1].content == b"{}"
    assert dict(requests[2].url.params) == {"format": "minimal"}
    assert all("/drafts/" not in request.url.path or request.method == "GET" for request in requests)
    event = repository.event(user_id, receipt["receipt_id"])
    assert event.before["history_id"] == "history-before"
    assert event.after["history_id"] == "history-after"


@pytest.mark.anyio
async def test_discard_draft_approval_describes_subject_and_recipients(
    tmp_path,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.method == "GET" and request.url.path == "/gmail/v1/users/me/drafts/draft-1":
            return httpx.Response(
                200,
                json={
                    "id": "draft-1",
                    "message": {
                        "id": "draft-message-1",
                        "payload": {
                            "headers": [
                                {"name": "Subject", "value": "Discard me"},
                                {"name": "To", "value": "to@example.test"},
                                {"name": "Cc", "value": "cc@example.test"},
                            ]
                        },
                    },
                },
            )
        return httpx.Response(404)

    app = create_app(
        tmp_path / "discard-approval.sqlite",
        master_key=b"k" * 32,
        floors=DeployFloors.all_enabled(),
        gmail_client_factory=lambda: httpx.AsyncClient(
            base_url="https://gmail.googleapis.com",
            transport=httpx.MockTransport(handler),
        ),
        gmail_access_token_resolver=lambda _: "mock-access-token",
        allowed_hosts=["testserver"],
    )
    user_id = app.state.repository.create_user(
        "user@example.test",
        "mcp-token",
        "human-token-user-1-0123456789abcdef",
        user_id="user-1",
    )
    account_id = app.state.repository.create_account(
        user_id,
        "gmail",
        "mailbox@example.test",
        "Mailbox",
        account_id="account-1",
    )
    app.state.credentials.put("mock-refresh-token", user_id, account_id, "gmail")
    with pytest.raises(PermissionDenied, match="human confirmation"):
        await app.state.core.invoke(
            user_id,
            Action.DISCARD_DRAFT.value,
            {
                "account_id": account_id,
                "draft_id": "draft-1",
                "nonce": "discard-approval-nonce-1",
            },
        )
    credentials = base64.b64encode(
        b"user@example.test:human-token-user-1-0123456789abcdef"
    ).decode()
    with TestClient(app) as client:
        page = client.get(
            "/approvals",
            headers={
                "tailscale-user-login": "user@example.test",
                "authorization": f"Basic {credentials}",
            },
        )
    assert page.status_code == 200
    assert "Discard me" in page.text
    assert "to@example.test" in page.text
    assert "cc@example.test" in page.text
    assert [(request.method, request.url.path) for request in requests] == [
        ("GET", "/gmail/v1/users/me/drafts/draft-1")
    ]


@pytest.mark.anyio
async def test_set_labels_refuses_reserved_labels_and_overflow_before_http(tmp_path) -> None:
    calls = 0

    def fail_handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(500)

    database = Database(tmp_path / "test.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef0123456789abcdef", user_id="user-1"
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    permissions = PermissionStore(database, DeployFloors.all_enabled())
    permissions.set_mode(user_id, account_id, Action.SET_LABELS, PermissionMode.ALLOW)
    approvals = ApprovalStore(database)
    client_factory = lambda: httpx.AsyncClient(
        base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(fail_handler)
    )
    store = CredentialStore(database, CredentialCipher(b"k" * 32))
    store.put("mock-refresh-token", user_id, account_id, "gmail")
    factory = GmailAdapterFactory(
        store,
        client_factory=client_factory,
        access_token_resolver=lambda _: "mock-access-token",
    )
    core = MailAgentCore(repository, permissions, approvals, factory)

    # Reserved labels in add or remove
    for reserved in ("TRASH", "SPAM", "INBOX", "STARRED", "UNREAD"):
        with pytest.raises(InvalidToolCall, match="reserved label ids"):
            await core.invoke(
                user_id,
                Action.SET_LABELS.value,
                {
                    "account_id": account_id,
                    "message_id": "m1",
                    "add": [reserved],
                    "remove": [],
                    "nonce": "nonce-0000000001",
                },
            )
        with pytest.raises(InvalidToolCall, match="reserved label ids"):
            await core.invoke(
                user_id,
                Action.SET_LABELS.value,
                {
                    "account_id": account_id,
                    "message_id": "m1",
                    "add": [],
                    "remove": [reserved],
                    "nonce": "nonce-0000000002",
                },
            )

    # More than 20 label IDs in add or remove
    overflow_labels = [f"Label_{i}" for i in range(21)]
    with pytest.raises(InvalidToolCall):
        await core.invoke(
            user_id,
            Action.SET_LABELS.value,
            {
                "account_id": account_id,
                "message_id": "m1",
                "add": overflow_labels,
                "remove": [],
                "nonce": "nonce-0000000003",
            },
        )
    with pytest.raises(InvalidToolCall):
        await core.invoke(
            user_id,
            Action.SET_LABELS.value,
            {
                "account_id": account_id,
                "message_id": "m1",
                "add": [],
                "remove": overflow_labels,
                "nonce": "nonce-0000000004",
            },
        )

    # Also test set_thread_labels with reserved / overflow
    for reserved in ("TRASH", "SPAM", "INBOX", "STARRED", "UNREAD"):
        with pytest.raises(InvalidToolCall, match="reserved label ids"):
            await core.invoke(
                user_id,
                Action.SET_THREAD_LABELS.value,
                {
                    "account_id": account_id,
                    "thread_id": "t1",
                    "add": [reserved],
                    "remove": [],
                    "nonce": "nonce-0000000005",
                },
            )

    assert calls == 0


@pytest.mark.anyio
async def test_set_spam_adds_removes_inbox_spam_and_undo_inverts(tmp_path) -> None:
    labels = {"m1": ["INBOX"]}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/gmail/v1/users/me/messages/m1" and request.method == "GET":
            return httpx.Response(200, json={"id": "m1", "labelIds": sorted(labels["m1"]), "historyId": "h1"})
        if path == "/gmail/v1/users/me/messages/m1/modify" and request.method == "POST":
            body = json.loads(request.content)
            cur = set(labels["m1"])
            cur.update(body.get("addLabelIds", []))
            cur.difference_update(body.get("removeLabelIds", []))
            labels["m1"] = sorted(cur)
            return httpx.Response(200, json={"id": "m1", "labelIds": labels["m1"]})
        return httpx.Response(404)

    database = Database(tmp_path / "spam.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef0123456789abcdef", user_id="user-1"
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    permissions = PermissionStore(database, DeployFloors.all_enabled())
    permissions.set_mode(user_id, account_id, Action.SET_SPAM, PermissionMode.ALLOW)
    permissions.set_mode(user_id, account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW)
    approvals = ApprovalStore(database)
    client_factory = lambda: httpx.AsyncClient(
        base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler)
    )
    store = CredentialStore(database, CredentialCipher(b"k" * 32))
    store.put("mock-refresh-token", user_id, account_id, "gmail")
    factory = GmailAdapterFactory(
        store,
        client_factory=client_factory,
        access_token_resolver=lambda _: "mock-access-token",
    )
    core = MailAgentCore(repository, permissions, approvals, factory)

    # set_spam=True adds SPAM and removes INBOX
    receipt = await core.invoke(
        user_id,
        Action.SET_SPAM.value,
        {"account_id": account_id, "message_id": "m1", "spam": True, "nonce": "nonce-spam-0000000001"},
    )
    assert receipt["action"] == Action.SET_SPAM.value
    assert receipt["reversible"] is True
    assert "SPAM" in labels["m1"]
    assert "INBOX" not in labels["m1"]

    # Undo inverts (removes SPAM, adds INBOX)
    undo_receipt = await core.invoke(
        user_id,
        Action.UNDO_MUTATION.value,
        {"receipt_id": receipt["receipt_id"], "nonce": "nonce-undo-0000000001"},
    )
    assert undo_receipt["action"] == Action.UNDO_MUTATION.value
    assert "INBOX" in labels["m1"]
    assert "SPAM" not in labels["m1"]


@pytest.mark.anyio
async def test_set_thread_labels_records_before_state_per_message_and_undo_reapplies(tmp_path) -> None:
    msg_labels = {"m1": ["INBOX", "Label_A"], "m2": ["INBOX"]}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/gmail/v1/users/me/threads/t1" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "id": "t1",
                    "historyId": "h-t1",
                    "messages": [
                        {"id": "m1", "labelIds": sorted(msg_labels["m1"]), "historyId": "h-m1"},
                        {"id": "m2", "labelIds": sorted(msg_labels["m2"]), "historyId": "h-m2"},
                    ],
                },
            )
        if path == "/gmail/v1/users/me/threads/t1/modify" and request.method == "POST":
            body = json.loads(request.content)
            for mid in msg_labels:
                cur = set(msg_labels[mid])
                cur.update(body.get("addLabelIds", []))
                cur.difference_update(body.get("removeLabelIds", []))
                msg_labels[mid] = sorted(cur)
            return httpx.Response(200, json={"id": "t1"})
        if path.startswith("/gmail/v1/users/me/messages/") and path.endswith("/modify") and request.method == "POST":
            mid = path.split("/")[-2]
            body = json.loads(request.content)
            cur = set(msg_labels[mid])
            cur.update(body.get("addLabelIds", []))
            cur.difference_update(body.get("removeLabelIds", []))
            msg_labels[mid] = sorted(cur)
            return httpx.Response(200, json={"id": mid, "labelIds": msg_labels[mid]})
        return httpx.Response(404)

    database = Database(tmp_path / "thread_labels.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef0123456789abcdef", user_id="user-1"
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    permissions = PermissionStore(database, DeployFloors.all_enabled())
    permissions.set_mode(user_id, account_id, Action.SET_THREAD_LABELS, PermissionMode.ALLOW)
    permissions.set_mode(user_id, account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW)
    approvals = ApprovalStore(database)
    client_factory = lambda: httpx.AsyncClient(
        base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler)
    )
    store = CredentialStore(database, CredentialCipher(b"k" * 32))
    store.put("mock-refresh-token", user_id, account_id, "gmail")
    factory = GmailAdapterFactory(
        store,
        client_factory=client_factory,
        access_token_resolver=lambda _: "mock-access-token",
    )
    core = MailAgentCore(repository, permissions, approvals, factory)

    receipt = await core.invoke(
        user_id,
        Action.SET_THREAD_LABELS.value,
        {
            "account_id": account_id,
            "thread_id": "t1",
            "add": ["Label_B"],
            "remove": ["Label_A"],
            "nonce": "nonce-thread-000000001",
        },
    )
    assert receipt["action"] == Action.SET_THREAD_LABELS.value
    assert receipt["reversible"] is True

    # Undo re-applies per message via messages.modify
    undo_receipt = await core.invoke(
        user_id,
        Action.UNDO_MUTATION.value,
        {"receipt_id": receipt["receipt_id"], "nonce": "nonce-thread-undo-0001"},
    )
    assert undo_receipt["action"] == Action.UNDO_MUTATION.value
    assert "Label_A" in msg_labels["m1"]
    assert "Label_B" not in msg_labels["m1"]


@pytest.mark.anyio
async def test_trash_and_restore_thread_undo_roundtrip(tmp_path) -> None:
    calls: list[str] = []
    trashed = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal trashed
        calls.append(request.url.path)
        if (
            request.url.path == "/gmail/v1/users/me/threads/t1"
            and request.method == "GET"
        ):
            return httpx.Response(
                200,
                json={
                    "id": "t1",
                    "historyId": "h-t1",
                    "messages": [
                        {
                            "id": "m1",
                            "historyId": "h-m1",
                            "labelIds": ["TRASH"] if trashed else [],
                        }
                    ],
                },
            )
        if request.url.path == "/gmail/v1/users/me/threads/t1/trash":
            trashed = True
            return httpx.Response(200, json={"id": "t1"})
        if request.url.path == "/gmail/v1/users/me/threads/t1/untrash":
            trashed = False
            return httpx.Response(200, json={"id": "t1"})
        if request.url.path == "/gmail/v1/users/me/messages/m1/trash":
            trashed = True
            return httpx.Response(200, json={"id": "t1"})
        return httpx.Response(404)

    database = Database(tmp_path / "thread_trash.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef0123456789abcdef", user_id="user-1"
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    permissions = PermissionStore(database, DeployFloors.all_enabled())
    permissions.set_mode(user_id, account_id, Action.TRASH_THREAD, PermissionMode.ALLOW)
    permissions.set_mode(user_id, account_id, Action.RESTORE_THREAD, PermissionMode.ALLOW)
    permissions.set_mode(user_id, account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW)
    approvals = ApprovalStore(database)
    client_factory = lambda: httpx.AsyncClient(
        base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler)
    )
    store = CredentialStore(database, CredentialCipher(b"k" * 32))
    store.put("mock-refresh-token", user_id, account_id, "gmail")
    factory = GmailAdapterFactory(
        store,
        client_factory=client_factory,
        access_token_resolver=lambda _: "mock-access-token",
    )
    core = MailAgentCore(repository, permissions, approvals, factory)

    # trash_thread then undo calls threads.untrash
    trash_receipt = await core.invoke(
        user_id,
        Action.TRASH_THREAD.value,
        {"account_id": account_id, "thread_id": "t1", "nonce": "nonce-t-trash-00001"},
    )
    assert calls[-1] == "/gmail/v1/users/me/threads/t1/trash"
    await core.invoke(
        user_id,
        Action.UNDO_MUTATION.value,
        {"receipt_id": trash_receipt["receipt_id"], "nonce": "nonce-t-undo-0000001"},
    )
    assert calls[-1] == "/gmail/v1/users/me/threads/t1/untrash"

    # restore_thread then undo trashes only the message captured by its receipt
    trashed = True
    restore_receipt = await core.invoke(
        user_id,
        Action.RESTORE_THREAD.value,
        {
            "account_id": account_id,
            "thread_id": "t1",
            "to": "archive",
            "nonce": "nonce-t-restore-0001",
        },
    )
    assert "/gmail/v1/users/me/threads/t1/untrash" in calls[-3:]
    await core.invoke(
        user_id,
        Action.UNDO_MUTATION.value,
        {"receipt_id": restore_receipt["receipt_id"], "nonce": "nonce-t-undo-0000002"},
    )
    assert calls[-2:] == [
        "/gmail/v1/users/me/messages/m1/trash",
        "/gmail/v1/users/me/threads/t1",
    ]


@pytest.mark.anyio
async def test_create_label_receipt_is_irreversible_and_undo_fails(tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/gmail/v1/users/me/labels" and request.method == "POST":
            return httpx.Response(200, json={"id": "Label_new", "name": "Archive 2026"})
        return httpx.Response(404)

    database = Database(tmp_path / "label_create.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef0123456789abcdef", user_id="user-1"
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    permissions = PermissionStore(database, DeployFloors.all_enabled())
    permissions.set_mode(user_id, account_id, Action.CREATE_LABEL, PermissionMode.ALLOW)
    permissions.set_mode(user_id, account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW)
    approvals = ApprovalStore(database)
    client_factory = lambda: httpx.AsyncClient(
        base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler)
    )
    store = CredentialStore(database, CredentialCipher(b"k" * 32))
    store.put("mock-refresh-token", user_id, account_id, "gmail")
    factory = GmailAdapterFactory(
        store,
        client_factory=client_factory,
        access_token_resolver=lambda _: "mock-access-token",
    )
    core = MailAgentCore(repository, permissions, approvals, factory)

    receipt = await core.invoke(
        user_id,
        Action.CREATE_LABEL.value,
        {"account_id": account_id, "name": "Archive 2026", "nonce": "nonce-lbl-create-001"},
    )
    assert receipt["action"] == Action.CREATE_LABEL.value
    assert receipt["reversible"] is False

    with pytest.raises(IrreversibleMutationError):
        await core.invoke(
            user_id,
            Action.UNDO_MUTATION.value,
            {"receipt_id": receipt["receipt_id"], "nonce": "nonce-lbl-undo-00001"},
        )


@pytest.mark.anyio
async def test_rename_label_records_old_name_and_undo_restores(tmp_path) -> None:
    current_name = "OldLabelName"

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal current_name
        path = request.url.path
        if path == "/gmail/v1/users/me/labels" and request.method == "GET":
            return httpx.Response(
                200, json={"labels": [{"id": "Label_1", "name": current_name, "type": "user"}]}
            )
        if path == "/gmail/v1/users/me/labels/Label_1" and request.method == "PATCH":
            body = json.loads(request.content)
            current_name = body["name"]
            return httpx.Response(200, json={"id": "Label_1", "name": current_name})
        return httpx.Response(404)

    database = Database(tmp_path / "label_rename.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef0123456789abcdef", user_id="user-1"
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    permissions = PermissionStore(database, DeployFloors.all_enabled())
    permissions.set_mode(user_id, account_id, Action.RENAME_LABEL, PermissionMode.ALLOW)
    permissions.set_mode(user_id, account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW)
    approvals = ApprovalStore(database)
    client_factory = lambda: httpx.AsyncClient(
        base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler)
    )
    store = CredentialStore(database, CredentialCipher(b"k" * 32))
    store.put("mock-refresh-token", user_id, account_id, "gmail")
    factory = GmailAdapterFactory(
        store,
        client_factory=client_factory,
        access_token_resolver=lambda _: "mock-access-token",
    )
    core = MailAgentCore(repository, permissions, approvals, factory)

    receipt = await core.invoke(
        user_id,
        Action.RENAME_LABEL.value,
        {
            "account_id": account_id,
            "label_id": "Label_1",
            "name": "NewFancyName",
            "nonce": "nonce-lbl-rename-001",
        },
    )
    assert receipt["action"] == Action.RENAME_LABEL.value
    assert current_name == "NewFancyName"

    undo_receipt = await core.invoke(
        user_id,
        Action.UNDO_MUTATION.value,
        {"receipt_id": receipt["receipt_id"], "nonce": "nonce-lbl-undo-00002"},
    )
    assert undo_receipt["action"] == Action.UNDO_MUTATION.value
    assert current_name == "OldLabelName"


@pytest.mark.anyio
async def test_read_actions_envelopes_and_data_boundaries() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        path = request.url.path
        if path == "/gmail/v1/users/me/labels":
            return httpx.Response(
                200,
                json={
                    "labels": [
                        {"id": "INBOX", "name": "INBOX", "type": "system"},
                        {"id": "Label_1", "name": "Work Projects", "type": "user"},
                    ]
                },
            )
        if path == "/gmail/v1/users/me/drafts":
            return httpx.Response(
                200,
                json={
                    "drafts": [
                        {"id": "draft-1", "message": {"id": "msg-1"}},
                        {"id": "draft-2", "message": {"id": "msg-2"}},
                    ]
                },
            )
        if path == "/gmail/v1/users/me/drafts/draft-1":
            return httpx.Response(
                200,
                json={
                    "id": "draft-1",
                    "message": {
                        "id": "msg-1",
                        "threadId": "thread-1",
                        "payload": {
                            "headers": [
                                {"name": "Subject", "value": "Project Update"},
                                {"name": "From", "value": "alice@example.com"},
                            ],
                            "body": {},
                        },
                    },
                },
            )
        return httpx.Response(404)

    client = httpx.AsyncClient(
        base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler)
    )
    adapter = GmailAdapter(
        "sentinel",
        {Action.LIST_LABELS, Action.LIST_DRAFTS, Action.GET_DRAFT},
        client,
    )

    # 1. list_labels names wrapped as UNTRUSTED_EMAIL_DATA
    labels_res = await adapter.list_labels()
    assert len(labels_res["labels"]) == 2
    assert labels_res["labels"][0]["id"] == "INBOX"
    assert labels_res["labels"][0]["name"] == {"type": "UNTRUSTED_EMAIL_DATA", "data": "INBOX"}
    assert labels_res["labels"][1]["id"] == "Label_1"
    assert labels_res["labels"][1]["name"] == {"type": "UNTRUSTED_EMAIL_DATA", "data": "Work Projects"}

    # 2. list_drafts returns ids only
    drafts_res = await adapter.list_drafts(max_results=50)
    assert drafts_res == {
        "drafts": [
            {"draft_id": "draft-1", "message_id": "msg-1"},
            {"draft_id": "draft-2", "message_id": "msg-2"},
        ]
    }

    # 3. get_draft returns bounded envelope plus draft_id
    draft_res = await adapter.get_draft("draft-1")
    assert draft_res["draft_id"] == "draft-1"
    assert draft_res["email"]["type"] == "UNTRUSTED_EMAIL_DATA"
    assert draft_res["email"]["data"]["headers"]["Subject"] == "Project Update"
    assert draft_res["email"]["data"]["headers"]["From"] == "alice@example.com"

    await client.aclose()


def test_permission_defaults_reads_allow_mutations_ask(tmp_path) -> None:
    database = Database(tmp_path / "test_perm.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef0123456789abcdef", user_id="user-1"
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    permissions = PermissionStore(database, DeployFloors.all_enabled())

    parity_reads = [
        Action.LIST_LABELS,
        Action.LIST_DRAFTS,
        Action.GET_DRAFT,
    ]
    parity_mutations = [
        Action.DISCARD_DRAFT,
        Action.MOVE_TO_INBOX_MESSAGE,
        Action.SET_LABELS,
        Action.SET_THREAD_LABELS,
        Action.ARCHIVE_THREAD,
        Action.MOVE_TO_INBOX_THREAD,
        Action.SET_SPAM,
        Action.TRASH_THREAD,
        Action.RESTORE_THREAD,
        Action.CREATE_LABEL,
        Action.RENAME_LABEL,
    ]

    for action in parity_reads:
        assert DEFAULT_MODES[action] == PermissionMode.ALLOW
        assert permissions.effective(user_id, account_id, action) == PermissionMode.ALLOW

    for action in parity_mutations:
        assert DEFAULT_MODES[action] == PermissionMode.ASK
        assert permissions.effective(user_id, account_id, action) == PermissionMode.ASK


def test_mcp_surface_set_labels_allow_and_deny(tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/gmail/v1/users/me/messages/msg-1" and "format=minimal" in str(request.url):
            return httpx.Response(200, json={"id": "msg-1", "labelIds": ["INBOX"], "historyId": "h1"})
        if path == "/gmail/v1/users/me/messages/msg-1/modify":
            return httpx.Response(200, json={"id": "msg-1", "labelIds": ["INBOX", "Label_1"]})
        return httpx.Response(404)

    app = create_app(
        tmp_path / "mcp_parity.sqlite",
        master_key=b"k" * 32,
        floors=DeployFloors.all_enabled(),
        allowed_hosts=["testserver"],
        google_client_id="mock-id",
        google_client_secret="mock-secret",
    )
    app.state.core.gmail_factory._access_token_resolver = lambda _: "mock-token"
    app.state.core.gmail_factory._client_factory = lambda: httpx.AsyncClient(
        base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler)
    )
    repository = app.state.repository
    user_id = repository.create_user(
        "user@example.test", "secret-token", "human-token-user-1-0123456789abcdef0123456789abcdef", user_id="user-1"
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    app.state.credentials.put("mock-refresh-token", user_id, account_id, "gmail")

    headers = {
        "tailscale-user-login": "user@example.test",
        "authorization": "Bearer secret-token",
        "accept": "application/json",
        "content-type": "application/json",
    }

    with TestClient(app) as client:
        session_id, session_headers = _initialize(client, headers)

        # 1. With DENY: tool is absent from tools/list and direct call is refused
        app.state.permissions.set_mode(user_id, account_id, Action.SET_LABELS, PermissionMode.DENY)
        list_resp = client.post(
            "/mcp",
            headers=session_headers,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        )
        tool_names = {t["name"] for t in list_resp.json()["result"]["tools"]}
        assert "set_labels" not in tool_names

        deny_call = client.post(
            "/mcp",
            headers=session_headers,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "set_labels",
                    "arguments": {
                        "account_id": account_id,
                        "message_id": "msg-1",
                        "add": ["Label_1"],
                        "remove": [],
                        "nonce": "nonce-0000000001",
                    },
                },
            },
        )
        assert deny_call.status_code == 200
        assert deny_call.json()["result"]["isError"] is True

        # 2. With ALLOW: tool is present in tools/list and call succeeds with receipt
        app.state.permissions.set_mode(user_id, account_id, Action.SET_LABELS, PermissionMode.ALLOW)
        allow_list = client.post(
            "/mcp",
            headers=session_headers,
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
        )
        allow_names = {t["name"] for t in allow_list.json()["result"]["tools"]}
        assert "set_labels" in allow_names

        allow_call = client.post(
            "/mcp",
            headers=session_headers,
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "set_labels",
                    "arguments": {
                        "account_id": account_id,
                        "message_id": "msg-1",
                        "add": ["Label_1"],
                        "remove": [],
                        "nonce": "nonce-0000000002",
                    },
                },
            },
        )
        assert allow_call.status_code == 200
        result = allow_call.json()["result"]
        assert result.get("isError") is not True
        receipt = json.loads(result["content"][0]["text"])
        assert receipt["action"] == "set_labels"
        assert receipt["reversible"] is True
