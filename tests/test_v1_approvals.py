from __future__ import annotations

import base64
import re

import httpx
import pytest
from starlette.testclient import TestClient

from mail_agent.actions import Action
from mail_agent.app import create_app
from mail_agent.approvals import ApprovalDisplay, ApprovalError
from mail_agent.core import PermissionDenied, approval_resource
from mail_agent.policy import DeployFloors


def _approval_app(tmp_path):
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "id": "message-1",
                    "labelIds": ["INBOX"],
                    "historyId": str(len(requests)),
                },
            )
        return httpx.Response(200, json={"id": "message-1"})

    def client_factory() -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url="https://gmail.googleapis.com",
            transport=httpx.MockTransport(handler),
        )

    app = create_app(
        tmp_path / "approvals.sqlite",
        master_key=b"k" * 32,
        floors=DeployFloors.all_enabled(),
        gmail_client_factory=client_factory,
        gmail_access_token_resolver=lambda _: "mock-access-token",
        allowed_hosts=["testserver"],
    )
    user_id = app.state.repository.create_user(
        "user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef", user_id="user-1"
    )
    account_id = app.state.repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    app.state.credentials.put("mock-refresh-token", user_id, account_id, "gmail")
    return app, requests, user_id, account_id


def _approve_form(html: str, approval_id: str) -> str:
    match = re.search(
        rf'action="/approvals/{approval_id}/approve".*?name="csrf" value="([^"]+)"',
        html,
    )
    assert match is not None
    return match.group(1)


def _human_headers(login: str, token: str) -> dict[str, str]:
    credentials = base64.b64encode(f"{login}:{token}".encode()).decode()
    return {
        "tailscale-user-login": login,
        "authorization": f"Basic {credentials}",
    }


@pytest.mark.anyio
async def test_ask_request_human_approve_retry_executes_once(tmp_path) -> None:
    app, requests, user_id, account_id = _approval_app(tmp_path)
    arguments = {
        "account_id": account_id,
        "message_id": "message-1",
        "nonce": "approval-ui-nonce-01",
    }

    with pytest.raises(PermissionDenied, match="human confirmation"):
        await app.state.core.invoke(user_id, Action.ARCHIVE_MESSAGE.value, arguments)
    assert [r for r in requests if "format=full" not in str(r.url)] == []  # the approvals page may read a subject; nothing else
    pending = app.state.approvals.list_pending(user_id)
    assert len(pending) == 1

    human_headers = _human_headers("user@example.test", "human-token-user-1-0123456789abcdef")
    model_headers = {
        "tailscale-user-login": "user@example.test",
        "authorization": "Bearer mcp-token",
    }
    with TestClient(app) as client:
        page = client.get("/approvals", headers=human_headers)
        assert page.status_code == 200
        assert "archive_message" in page.text
        assert "mailbox@example.test" in page.text
        assert "approval-ui-nonce" not in page.text
        csrf = _approve_form(page.text, pending[0].approval_id)

        challenge = client.get(
            "/approvals",
            headers={"tailscale-user-login": "user@example.test"},
        )
        assert challenge.status_code == 401
        assert challenge.headers["www-authenticate"].startswith("Basic ")
        assert (
            client.get(
                "/approvals",
                headers={"tailscale-user-login": "user@example.test"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                f"/approvals/{pending[0].approval_id}/approve",
                headers={"tailscale-user-login": "user@example.test"},
                data={"csrf": csrf},
            ).status_code
            == 401
        )
        assert client.get("/approvals", headers=model_headers).status_code == 403
        assert (
            client.post(
                f"/approvals/{pending[0].approval_id}/approve",
                headers=model_headers,
                data={"csrf": csrf},
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/approvals/{pending[0].approval_id}/approve",
                headers=human_headers,
                data={},
            ).status_code
            == 403
        )
        approved = client.post(
            f"/approvals/{pending[0].approval_id}/approve",
            headers=human_headers,
            data={"csrf": csrf},
            follow_redirects=False,
        )
        assert approved.status_code == 303

    receipt = await app.state.core.invoke(
        user_id, Action.ARCHIVE_MESSAGE.value, arguments
    )
    assert receipt["action"] == Action.ARCHIVE_MESSAGE.value
    assert len([r for r in requests if "format=full" not in str(r.url)]) == 3  # page subject reads excluded
    assert (
        await app.state.core.invoke(user_id, Action.ARCHIVE_MESSAGE.value, arguments)
    ) == receipt
    assert len([r for r in requests if "format=full" not in str(r.url)]) == 3  # page subject reads excluded


@pytest.mark.anyio
async def test_human_reject_keeps_exact_request_closed(tmp_path) -> None:
    app, requests, user_id, account_id = _approval_app(tmp_path)
    arguments = {
        "account_id": account_id,
        "message_id": "message-1",
        "nonce": "approval-reject-nonce",
    }
    with pytest.raises(PermissionDenied):
        await app.state.core.invoke(user_id, Action.ARCHIVE_MESSAGE.value, arguments)
    pending = app.state.approvals.list_pending(user_id)[0]
    headers = _human_headers("user@example.test", "human-token-user-1-0123456789abcdef")
    with TestClient(app) as client:
        page = client.get("/approvals", headers=headers)
        approve_csrf = _approve_form(page.text, pending.approval_id)
        reject_csrf = approve_csrf.replace(
            approve_csrf.split(".", 1)[1],
            "0" * 64,
        )
        assert (
            client.post(
                f"/approvals/{pending.approval_id}/reject",
                headers=headers,
                data={"csrf": reject_csrf},
            ).status_code
            == 403
        )
        reject_match = re.search(
            rf'action="/approvals/{pending.approval_id}/reject".*?name="csrf" value="([^"]+)"',
            page.text,
        )
        assert reject_match is not None
        assert (
            client.post(
                f"/approvals/{pending.approval_id}/reject",
                headers=headers,
                data={"csrf": reject_match.group(1)},
                follow_redirects=False,
            ).status_code
            == 303
        )
    with pytest.raises(PermissionDenied, match="rejected"):
        await app.state.core.invoke(user_id, Action.ARCHIVE_MESSAGE.value, arguments)
    assert [r for r in requests if "format=full" not in str(r.url)] == []  # the approvals page may read a subject; nothing else


def test_approval_page_escapes_hostile_display_fields_and_is_user_scoped(tmp_path) -> None:
    app, _, user_id, account_id = _approval_app(tmp_path)
    app.state.approvals.request(
        user_id,
        account_id,
        Action.ARCHIVE_MESSAGE,
        approval_resource(Action.ARCHIVE_MESSAGE, "message-1", {"nonce": "escape-nonce-0001"}),
        "escape-nonce-0001",
        display_resource="<script>alert(1)</script>",
        resolved_recipients=("recipient@example.test",),
    )
    other_user = app.state.repository.create_user(
        "other@example.test",
        "other-mcp-token",
        "human-token-user-2-0123456789abcdef",
        user_id="user-2",
    )
    other_account = app.state.repository.create_account(
        other_user,
        "gmail",
        "other-mailbox@example.test",
        "Other mailbox",
        account_id="account-2",
    )
    other_pending = app.state.approvals.request(
        other_user,
        other_account,
        Action.ARCHIVE_MESSAGE,
        approval_resource(
            Action.ARCHIVE_MESSAGE,
            "other-message",
            {"nonce": "other-escape-nonce"},
        ),
        "other-escape-nonce",
        display_resource="other-user-only-marker",
    )
    with TestClient(app) as client:
        response = client.get(
            "/approvals",
            headers=_human_headers(
                "user@example.test", "human-token-user-1-0123456789abcdef"
            ),
        )
        other_response = client.get(
            "/approvals",
            headers=_human_headers(
                "other@example.test", "human-token-user-2-0123456789abcdef"
            ),
        )
        other_csrf = _approve_form(other_response.text, other_pending.approval_id)
        cross_user = client.post(
            f"/approvals/{other_pending.approval_id}/approve",
            headers=_human_headers(
                "user@example.test", "human-token-user-1-0123456789abcdef"
            ),
            data={"csrf": other_csrf},
        )
    assert response.status_code == 200
    assert "<script>" not in response.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in response.text
    assert "recipient@example.test" in response.text
    assert "other-user-only-marker" not in response.text
    assert "other-user-only-marker" in other_response.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" not in other_response.text
    assert cross_user.status_code == 403
    assert [row.approval_id for row in app.state.approvals.list_pending(other_user)] == [
        other_pending.approval_id
    ]
    assert response.headers["cache-control"] == "no-store"


def test_human_basic_secret_is_distinct_from_mcp_and_identity_bound(tmp_path) -> None:
    app, _, _, _ = _approval_app(tmp_path)
    with TestClient(app) as client:
        assert (
            client.get(
                "/approvals",
                headers=_human_headers(
                    "user@example.test", "wrong-human-token"
                ),
            ).status_code
            == 401
        )
        assert (
            client.get(
                "/approvals",
                headers=_human_headers(
                    "other@example.test", "human-token-user-1-0123456789abcdef"
                ),
            ).status_code
            == 401
        )
        human_on_mcp = client.post(
            "/mcp",
            headers={
                **_human_headers(
                    "user@example.test", "human-token-user-1-0123456789abcdef"
                ),
                "accept": "application/json",
                "content-type": "application/json",
            },
            json={},
        )
        assert human_on_mcp.status_code == 403


def test_expired_unconsumed_approval_can_be_requested_again_for_same_intent(
    tmp_path,
) -> None:
    app, _, user_id, account_id = _approval_app(tmp_path)
    resource = approval_resource(
        Action.ARCHIVE_MESSAGE,
        "message-1",
        {"nonce": "expired-reissue-nonce-0001"},
    )
    first = app.state.approvals.request(
        user_id,
        account_id,
        Action.ARCHIVE_MESSAGE,
        resource,
        "expired-reissue-nonce-0001",
        display_resource="message-1",
        ttl_seconds=1,
        now=100,
    )
    app.state.approvals.decide(first.approval_id, user_id, "approve", now=100)

    second = app.state.approvals.request(
        user_id,
        account_id,
        Action.ARCHIVE_MESSAGE,
        resource,
        "expired-reissue-nonce-0001",
        display_resource="message-1",
        ttl_seconds=300,
        now=102,
    )
    assert second.approval_id != first.approval_id
    assert second.expires_at == 402
    with pytest.raises(ApprovalError, match="not found"):
        app.state.approvals.decide(first.approval_id, user_id, "approve", now=102)
    with pytest.raises(ApprovalError, match="another intent"):
        app.state.approvals.request(
            user_id,
            account_id,
            Action.ARCHIVE_MESSAGE,
            resource + ":changed",
            "expired-reissue-nonce-0001",
            display_resource="message-1",
            now=102,
        )


def test_send_display_digest_remains_a_defense_in_depth_binding(tmp_path) -> None:
    app, _, user_id, account_id = _approval_app(tmp_path)
    recipients = ("approved@example.test",)
    approved_display = ApprovalDisplay(
        recipients, "approved subject", "approved body", True
    )
    changed_display = ApprovalDisplay(
        recipients, "changed subject", "approved body", True
    )

    app.state.approvals.request(
        user_id,
        account_id,
        Action.SEND_MESSAGE,
        "fixed-resource-for-expiry-test",
        "display-expiry-nonce-0001",
        display_resource="new-message",
        resolved_recipients=recipients,
        display=approved_display,
        ttl_seconds=1,
        now=100,
    )
    with pytest.raises(ApprovalError, match="display is bound"):
        app.state.approvals.request(
            user_id,
            account_id,
            Action.SEND_MESSAGE,
            "fixed-resource-for-expiry-test",
            "display-expiry-nonce-0001",
            display_resource="new-message",
            resolved_recipients=recipients,
            display=changed_display,
            now=102,
        )

    pending = app.state.approvals.request(
        user_id,
        account_id,
        Action.SEND_MESSAGE,
        "fixed-resource-for-consume-test",
        "display-consume-nonce-0001",
        display_resource="new-message",
        resolved_recipients=recipients,
        display=approved_display,
        now=200,
    )
    app.state.approvals.decide(pending.approval_id, user_id, "approve", now=200)
    with pytest.raises(ApprovalError, match="confirmation required"):
        app.state.approvals.consume_server_side(
            user_id,
            account_id,
            Action.SEND_MESSAGE,
            "fixed-resource-for-consume-test",
            "display-consume-nonce-0001",
            display_digest=changed_display.digest,
            now=200,
        )
