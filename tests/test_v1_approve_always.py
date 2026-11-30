"""Gate 15: an approval can be granted once, or granted and made permanent for that mailbox;
send actions never get the permanent option."""

from __future__ import annotations

import re

from starlette.testclient import TestClient

from mail_agent.actions import Action
from mail_agent.approvals import ApprovalDisplay
from mail_agent.core import approval_resource
from mail_agent.policy import PermissionMode
from tests.test_v1_approvals import _approval_app, _human_headers


def _form(html: str, approval_id: str, decision: str) -> str | None:
    match = re.search(rf'action="/approvals/{approval_id}/{decision}".*?name="csrf" value="([^"]+)"', html)
    return match.group(1) if match else None


def _pending(app, user_id, account_id, action, nonce):
    display = ApprovalDisplay(("recipient@example.test",), "subject", "body", False) if action in {Action.SEND_DRAFT, Action.SEND_MESSAGE} else None
    return app.state.approvals.request(
        user_id, account_id, action,
        approval_resource(action, "message-1", {"nonce": nonce}), nonce,
        display_resource="message-1", resolved_recipients=("recipient@example.test",), display=display,
    )


def test_gate_15_approve_always_grants_once_and_flips_the_permission(tmp_path) -> None:
    app, _, user_id, account_id = _approval_app(tmp_path)
    headers = _human_headers("user@example.test", "human-token-user-1-0123456789abcdef")
    pending = _pending(app, user_id, account_id, Action.ARCHIVE_MESSAGE, "always-nonce-000001")
    assert app.state.permissions.effective(user_id, account_id, Action.ARCHIVE_MESSAGE) == PermissionMode.ASK
    with TestClient(app) as client:
        page = client.get("/approvals", headers=headers)
        assert "Approve once" in page.text and "Always allow" in page.text
        token = _form(page.text, pending.approval_id, "approve-always")
        assert token
        wrong = client.post(f"/approvals/{pending.approval_id}/approve-always", data={"csrf": "nope"}, headers=headers, follow_redirects=False)
        assert wrong.status_code == 403
        res = client.post(f"/approvals/{pending.approval_id}/approve-always", data={"csrf": token}, headers=headers, follow_redirects=False)
        assert res.status_code == 303
    assert app.state.permissions.effective(user_id, account_id, Action.ARCHIVE_MESSAGE) == PermissionMode.ALLOW
    assert app.state.approvals.list_pending(user_id) == []


def test_gate_15_send_actions_never_offer_or_accept_always(tmp_path) -> None:
    app, _, user_id, account_id = _approval_app(tmp_path)
    headers = _human_headers("user@example.test", "human-token-user-1-0123456789abcdef")
    pending = _pending(app, user_id, account_id, Action.SEND_DRAFT, "always-nonce-000002")
    before = app.state.permissions.effective(user_id, account_id, Action.SEND_DRAFT)
    assert before != PermissionMode.ALLOW
    with TestClient(app) as client:
        page = client.get("/approvals", headers=headers)
        assert _form(page.text, pending.approval_id, "approve-always") is None
        assert _form(page.text, pending.approval_id, "approve") is not None
        forged = _form(page.text, pending.approval_id, "approve")
        res = client.post(f"/approvals/{pending.approval_id}/approve-always", data={"csrf": forged}, headers=headers, follow_redirects=False)
        assert res.status_code == 403
    assert app.state.permissions.effective(user_id, account_id, Action.SEND_DRAFT) == before
    assert [row.approval_id for row in app.state.approvals.list_pending(user_id)] == [pending.approval_id]


def test_an_approval_card_says_what_yes_does_and_how_far_always_reaches(tmp_path) -> None:
    """Approval cards distinguish sending from drafting and state the scope of a persistent choice."""
    app, _, user_id, account_id = _approval_app(tmp_path)
    headers = _human_headers("user@example.test", "human-token-user-1-0123456789abcdef")
    _pending(app, user_id, account_id, Action.CREATE_DRAFT, "card-copy-nonce-0001")
    _pending(app, user_id, account_id, Action.SEND_DRAFT, "card-copy-nonce-0002")
    with TestClient(app) as client:
        page = client.get("/approvals", headers=headers).text
    assert '<p class="does">A new draft in Drafts. Nothing is sent.</p>' in page
    assert '<p class="does">Sends the draft as soon as you approve. It cannot be recalled.</p>' in page
    assert ">Always allow in this mailbox</button>" in page


def test_a_stale_approval_click_explains_itself_instead_of_a_bare_status(tmp_path) -> None:
    """A stale approval explains why it cannot run."""
    app, _, user_id, account_id = _approval_app(tmp_path)
    headers = _human_headers("user@example.test", "human-token-user-1-0123456789abcdef")
    pending = _pending(app, user_id, account_id, Action.ARCHIVE_MESSAGE, "stale-click-nonce-001")
    with TestClient(app) as client:
        token = _form(client.get("/approvals", headers=headers).text, pending.approval_id, "approve")
        assert token
        stale = client.post(f"/approvals/{pending.approval_id}/approve", data={"csrf": "gone"}, headers=headers, follow_redirects=False)
        assert stale.status_code == 403
        assert "That button had gone stale" in stale.text and "Nothing was done." in stale.text
        assert 'href="/approvals"' in stale.text and stale.headers["content-type"].startswith("text/html")
        first = client.post(f"/approvals/{pending.approval_id}/approve", data={"csrf": token}, headers=headers, follow_redirects=False)
        assert first.status_code == 303
        again = client.post(f"/approvals/{pending.approval_id}/approve", data={"csrf": token}, headers=headers, follow_redirects=False)
    assert again.status_code in (403, 404, 409)
    assert "Nothing" in again.text and "forbidden" not in again.text and "approval already used" not in again.text
