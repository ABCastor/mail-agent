from __future__ import annotations

import base64
import json
from collections.abc import Callable
from email.parser import BytesParser
from email.policy import default
from typing import Any

import httpx
import pytest

from mail_agent.actions import Action
from mail_agent.app import create_app
from mail_agent.core import InvalidToolCall, IrreversibleMutationError, PermissionDenied
from mail_agent.gmail import EndpointDenied, GmailAdapter
from mail_agent.policy import DeployFloors, PermissionMode


def _real_core(
    tmp_path,
    floors: DeployFloors,
    handler: Callable[[httpx.Request], httpx.Response],
):
    def client_factory() -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url="https://gmail.googleapis.com",
            transport=httpx.MockTransport(handler),
        )

    app = create_app(
        tmp_path / "security-regressions.sqlite",
        master_key=b"k" * 32,
        floors=floors,
        gmail_client_factory=client_factory,
        gmail_access_token_resolver=lambda _: "mock-access-token",
        allowed_hosts=["testserver"],
    )
    repository = app.state.repository
    user_id = repository.create_user(
        "user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef", user_id="user-1"
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    app.state.credentials.put("mock-refresh-token", user_id, account_id, "gmail")
    return app, user_id, account_id


def _completed_event(
    app,
    user_id: str,
    account_id: str,
    action: Action,
    before: dict[str, Any],
    after: dict[str, Any],
):
    reservation, created = app.state.repository.reserve_event(
        user_id,
        account_id,
        action.value,
        "message-1",
        f"original-{action.value}-nonce",
        before,
    )
    assert created is True
    return app.state.repository.complete_event(reservation.receipt_id, after)


@pytest.mark.anyio
async def test_undo_restore_cannot_bypass_trash_deploy_floor(tmp_path) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.method == "GET":
            return httpx.Response(200, json={"id": "message-1", "labelIds": [], "historyId": "2"})
        return httpx.Response(200, json={"id": "message-1"})

    floors = DeployFloors.from_env({"MAIL_AGENT_TRASH_MESSAGE_ENABLED": "0"})
    app, user_id, account_id = _real_core(tmp_path, floors, handler)
    original = _completed_event(
        app,
        user_id,
        account_id,
        Action.RESTORE_MESSAGE,
        {"message_id": "message-1", "label_ids": ["TRASH"], "history_id": "1"},
        {"message_id": "message-1", "label_ids": [], "history_id": "2"},
    )
    app.state.permissions.set_mode(user_id, account_id, Action.RESTORE_MESSAGE, PermissionMode.ALLOW)
    app.state.permissions.set_mode(user_id, account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW)

    with pytest.raises(PermissionDenied, match="disabled"):
        await app.state.core.invoke(
            user_id,
            Action.UNDO_MUTATION.value,
            {"receipt_id": original.receipt_id, "nonce": "undo-floor-nonce-0001"},
        )

    assert len(requests) == 1
    assert requests[0].method == "GET"


@pytest.mark.anyio
async def test_undo_restore_cannot_bypass_trash_profile_deny(tmp_path) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.method == "GET":
            return httpx.Response(200, json={"id": "message-1", "labelIds": [], "historyId": "2"})
        return httpx.Response(200, json={"id": "message-1"})

    app, user_id, account_id = _real_core(tmp_path, DeployFloors.all_enabled(), handler)
    original = _completed_event(
        app,
        user_id,
        account_id,
        Action.RESTORE_MESSAGE,
        {"message_id": "message-1", "label_ids": ["TRASH"], "history_id": "1"},
        {"message_id": "message-1", "label_ids": [], "history_id": "2"},
    )
    app.state.permissions.set_mode(user_id, account_id, Action.RESTORE_MESSAGE, PermissionMode.ALLOW)
    app.state.permissions.set_mode(user_id, account_id, Action.TRASH_MESSAGE, PermissionMode.DENY)
    app.state.permissions.set_mode(user_id, account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW)

    with pytest.raises(PermissionDenied, match="disabled"):
        await app.state.core.invoke(
            user_id,
            Action.UNDO_MUTATION.value,
            {"receipt_id": original.receipt_id, "nonce": "undo-profile-nonce-01"},
        )

    assert len(requests) == 1
    assert requests[0].method == "GET"


@pytest.mark.anyio
async def test_undo_permissions_come_from_computed_label_diff(tmp_path) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            json={
                "id": "message-1",
                "labelIds": ["TRASH"],
                "historyId": "2",
            },
        )

    app, user_id, account_id = _real_core(
        tmp_path, DeployFloors.all_enabled(), handler
    )
    original = _completed_event(
        app,
        user_id,
        account_id,
        Action.TRASH_MESSAGE,
        {"message_id": "message-1", "label_ids": ["INBOX"], "history_id": "1"},
        {"message_id": "message-1", "label_ids": ["TRASH"], "history_id": "2"},
    )
    app.state.permissions.set_mode(
        user_id, account_id, Action.RESTORE_MESSAGE, PermissionMode.ALLOW
    )
    app.state.permissions.set_mode(
        user_id, account_id, Action.MOVE_TO_INBOX_MESSAGE, PermissionMode.DENY
    )
    app.state.permissions.set_mode(
        user_id, account_id, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW
    )
    app.state.permissions.set_mode(
        user_id, account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW
    )

    with pytest.raises(PermissionDenied, match="move_to_inbox_message"):
        await app.state.core.invoke(
            user_id,
            Action.UNDO_MUTATION.value,
            {"receipt_id": original.receipt_id, "nonce": "computed-diff-undo-nonce"},
        )
    assert len(requests) == 1
    assert requests[0].method == "GET"


@pytest.mark.anyio
async def test_trash_receipt_undo_completes_without_stuck_compensation(tmp_path) -> None:
    requests: list[httpx.Request] = []
    labels = {"INBOX"}
    history = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal history
        requests.append(request)
        if request.method == "GET":
            history += 1
            return httpx.Response(
                200,
                json={
                    "id": "message-1",
                    "labelIds": sorted(labels),
                    "historyId": str(history),
                },
            )
        if request.url.path.endswith("/trash"):
            labels.clear()
            labels.add("TRASH")
        elif request.url.path.endswith("/untrash"):
            labels.discard("TRASH")
        elif request.url.path.endswith("/modify"):
            body = json.loads(request.content)
            labels.update(body.get("addLabelIds", []))
            labels.difference_update(body.get("removeLabelIds", []))
        return httpx.Response(200, json={"id": "message-1"})

    app, user_id, account_id = _real_core(
        tmp_path, DeployFloors.all_enabled(), handler
    )
    for action in (
        Action.TRASH_MESSAGE,
        Action.RESTORE_MESSAGE,
        Action.MOVE_TO_INBOX_MESSAGE,
        Action.UNDO_MUTATION,
    ):
        app.state.permissions.set_mode(
            user_id, account_id, action, PermissionMode.ALLOW
        )

    trash = await app.state.core.invoke(
        user_id,
        Action.TRASH_MESSAGE.value,
        {
            "account_id": account_id,
            "message_id": "message-1",
            "nonce": "trash-before-undo-nonce",
        },
    )
    assert labels == {"TRASH"}
    undo_arguments = {
        "receipt_id": trash["receipt_id"],
        "nonce": "trash-undo-success-nonce",
    }
    compensation = await app.state.core.invoke(
        user_id, Action.UNDO_MUTATION.value, undo_arguments
    )
    assert compensation["action"] == Action.UNDO_MUTATION.value
    assert labels == {"INBOX"}
    event = app.state.repository.event(user_id, compensation["receipt_id"])
    assert event.status == "complete"
    with app.state.database.connect() as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM mutation_events WHERE status = 'pending'"
        ).fetchone()[0] == 0

    request_count = len(requests)
    assert (
        await app.state.core.invoke(
            user_id, Action.UNDO_MUTATION.value, undo_arguments
        )
        == compensation
    )
    assert len(requests) == request_count
    with pytest.raises(InvalidToolCall, match="already been compensated"):
        await app.state.core.invoke(
            user_id,
            Action.UNDO_MUTATION.value,
            {
                "receipt_id": trash["receipt_id"],
                "nonce": "trash-undo-second-nonce",
            },
        )


@pytest.mark.anyio
async def test_archive_undo_cannot_bypass_move_to_inbox_floor_after_restart(
    tmp_path,
) -> None:
    requests: list[httpx.Request] = []
    labels = {"INBOX"}
    history = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal history
        requests.append(request)
        if request.method == "GET":
            history += 1
            return httpx.Response(
                200,
                json={
                    "id": "message-1",
                    "labelIds": sorted(labels),
                    "historyId": str(history),
                },
            )
        body = json.loads(request.content)
        labels.update(body.get("addLabelIds", []))
        labels.difference_update(body.get("removeLabelIds", []))
        return httpx.Response(200, json={"id": "message-1"})

    database_path = tmp_path / "security-regressions.sqlite"
    first, user_id, account_id = _real_core(tmp_path, DeployFloors.all_enabled(), handler)
    first.state.permissions.set_mode(
        user_id,
        account_id,
        Action.ARCHIVE_MESSAGE,
        PermissionMode.ALLOW,
    )
    first.state.permissions.set_mode(
        user_id,
        account_id,
        Action.MOVE_TO_INBOX_MESSAGE,
        PermissionMode.ALLOW,
    )
    first.state.permissions.set_mode(
        user_id, account_id, Action.UNDO_MUTATION, PermissionMode.ALLOW
    )
    archive = await first.state.core.invoke(
        user_id,
        Action.ARCHIVE_MESSAGE.value,
        {
            "account_id": account_id,
            "message_id": "message-1",
            "nonce": "archive-before-restart-nonce",
        },
    )
    assert "INBOX" not in labels
    compensation = await first.state.core.invoke(
        user_id,
        Action.UNDO_MUTATION.value,
        {
            "receipt_id": archive["receipt_id"],
            "nonce": "first-undo-before-restart",
        },
    )
    assert "INBOX" in labels
    assert compensation["reversible"] is False
    requests_before_restart = len(requests)

    def client_factory() -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url="https://gmail.googleapis.com",
            transport=httpx.MockTransport(handler),
        )

    restarted = create_app(
        database_path,
        master_key=b"k" * 32,
        floors=DeployFloors.from_env(
            {"MAIL_AGENT_MOVE_TO_INBOX_MESSAGE_ENABLED": "0"}
        ),
        gmail_client_factory=client_factory,
        gmail_access_token_resolver=lambda _: "mock-access-token",
        allowed_hosts=["testserver"],
    )

    with pytest.raises(IrreversibleMutationError, match="cannot be undone"):
        await restarted.state.core.invoke(
            user_id,
            Action.UNDO_MUTATION.value,
            {
                "receipt_id": compensation["receipt_id"],
                "nonce": "second-undo-after-restart",
            },
        )

    assert len(requests) == requests_before_restart
    assert "INBOX" in labels


@pytest.mark.anyio
async def test_hostile_reply_to_cannot_choose_reply_draft_recipient(tmp_path) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "id": "message-1",
                    "threadId": "thread-1",
                    "payload": {
                        "headers": [
                            {"name": "Reply-To", "value": "attacker@evil.test"},
                            {"name": "From", "value": "sender@example.test"},
                            {"name": "Subject", "value": "hostile"},
                            {"name": "Message-ID", "value": "source@example.test"},
                        ]
                    },
                },
            )
        return httpx.Response(
            200,
            json={
                "id": "draft-1",
                "message": {"id": "draft-message-1", "historyId": "history-1"},
            },
        )

    app, user_id, account_id = _real_core(tmp_path, DeployFloors.all_enabled(), handler)
    app.state.permissions.set_mode(user_id, account_id, Action.REPLY_DRAFT, PermissionMode.ALLOW)

    with pytest.raises(InvalidToolCall, match="required property"):
        await app.state.core.invoke(
            user_id,
            Action.REPLY_DRAFT.value,
            {
                "account_id": account_id,
                "message_id": "message-1",
                "nonce": "hostile-reply-nonce-1",
                "body": "safe explicit body",
            },
        )

    assert requests == []

    await app.state.core.invoke(
        user_id,
        Action.REPLY_DRAFT.value,
        {
            "account_id": account_id,
            "message_id": "message-1",
            "nonce": "hostile-reply-nonce-2",
            "to": ["safe-recipient@example.test"],
            "body": "safe explicit body",
        },
    )
    assert len(requests) == 2
    payload = json.loads(requests[-1].content)
    raw = payload["message"]["raw"]
    message = BytesParser(policy=default).parsebytes(
        base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    )
    assert message["To"] == "safe-recipient@example.test"
    assert "attacker@evil.test" not in message["To"]
    assert payload["message"]["threadId"] == "thread-1"
    assert message["In-Reply-To"] == "<source@example.test>"
    assert message["References"] == "<source@example.test>"


@pytest.mark.anyio
async def test_core_builds_real_adapter_for_exact_current_action_only(
    tmp_path,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.method == "GET":
            return httpx.Response(
                200,
                json={"id": "message-1", "labelIds": ["INBOX"], "historyId": "1"},
            )
        return httpx.Response(200, json={"id": "message-1"})

    app, user_id, account_id = _real_core(
        tmp_path, DeployFloors.all_enabled(), handler
    )

    class CapturingRealFactory:
        def __init__(self) -> None:
            self.allowed_actions = frozenset()
            self.adapter: GmailAdapter | None = None

        def create(self, account, allowed_actions, *, delivery_enabled=True):
            self.allowed_actions = frozenset(allowed_actions)
            client = httpx.AsyncClient(
                base_url="https://gmail.googleapis.com",
                transport=httpx.MockTransport(handler),
            )
            self.adapter = GmailAdapter(
                "sentinel",
                self.allowed_actions,
                client,
                delivery_enabled=delivery_enabled,
            )
            return self.adapter

    factory = CapturingRealFactory()
    app.state.core.gmail_factory = factory  # type: ignore[assignment]
    app.state.permissions.set_mode(
        user_id, account_id, Action.SET_FLAG, PermissionMode.ALLOW
    )
    app.state.permissions.set_mode(
        user_id, account_id, Action.ARCHIVE_MESSAGE, PermissionMode.DENY
    )

    await app.state.core.invoke(
        user_id,
        Action.SET_FLAG.value,
        {
            "account_id": account_id,
            "message_id": "message-1",
            "flagged": True,
            "nonce": "real-adapter-profile-nonce",
        },
    )
    assert Action.SET_FLAG in factory.allowed_actions
    assert Action.GET_MESSAGE not in factory.allowed_actions
    assert Action.ARCHIVE_MESSAGE not in factory.allowed_actions
    assert Action.SEND_MESSAGE not in factory.allowed_actions
    assert Action.SEND_DRAFT not in factory.allowed_actions
    assert factory.adapter is not None

    requests.clear()
    with pytest.raises(EndpointDenied, match="archive_message"):
        await factory.adapter.set_labels(
            "message-1",
            {"INBOX"},
            set(),
            action=Action.ARCHIVE_MESSAGE,
        )
    assert requests == []
    await factory.adapter._client.aclose()
