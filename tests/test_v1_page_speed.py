"""The pages answer fast: one read of the permissions per render, and an approval's subject read
from the mailbox once, in parallel, and never shown once the read permission is gone."""
import sqlite3

import httpx
import pytest
from starlette.testclient import TestClient

from mail_agent.actions import Action, SEND_ACTIONS
from mail_agent.app import create_app
from mail_agent.core import PermissionDenied
from mail_agent.database import Database
from mail_agent.policy import DeployFloors, PermissionMode
from test_v1_approvals import _human_headers
from test_v1_settings import _human_basic_header, _make_settings_app


def _five_mailboxes(app, user_id):
    ids = ["acc-alice"]
    for n in range(4):
        account = app.state.repository.create_account(
            user_id, "gmail", f"box{n}@gmail.test", f"Box {n}", account_id=f"acc-box{n}"
        )
        app.state.credentials.put(f"refresh-{n}", user_id, account, "gmail")
        ids.append(account)
    return ids


def test_settings_page_reads_permissions_in_one_connection(tmp_path, monkeypatch):
    app, alice, *_ = _make_settings_app(tmp_path)
    ids = _five_mailboxes(app, alice)
    app.state.permissions.set_mode(alice, ids[2], Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW)
    opened = []
    original = Database.connect

    def counting(self):
        opened.append(1)
        return original(self)

    with TestClient(app) as client:
        client.headers["tailscale-user-login"] = "alice@example.test"
        client.headers["authorization"] = _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef")
        monkeypatch.setattr(Database, "connect", counting)
        page = client.get("/settings")
    assert page.status_code == 200
    assert page.text.count('class="perm"') == 31 * 6
    # sign-in, the mailbox list, and one read of every stored permission
    assert len(opened) <= 3, len(opened)


def test_permission_view_answers_exactly_like_the_store(tmp_path):
    floors = DeployFloors.from_env({"MAIL_AGENT_TRASH_MESSAGE_ENABLED": "0", "SEND_ENABLED": "1"})
    app, alice, bob, acc_alice, acc_bob = _make_settings_app(tmp_path, floors=floors)
    ids = _five_mailboxes(app, alice)
    store = app.state.permissions
    store.set_default(alice, Action.ARCHIVE_MESSAGE, PermissionMode.DENY)
    store.set_default(alice, Action.GET_MESSAGE, PermissionMode.ASK)
    store.set_mode(alice, ids[1], Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW)
    store.set_mode(alice, ids[3], Action.GET_THREAD, PermissionMode.DENY)
    store.set_mode(bob, acc_bob, Action.SET_FLAG, PermissionMode.ALLOW)   # another user's, never visible
    with sqlite3.connect(tmp_path / "settings_test.sqlite") as raw:     # a legacy stored allow on a send
        raw.execute("INSERT INTO permission_profiles (user_id, account_id, action, mode, updated_at) "
                    "VALUES (?, ?, 'send_draft', 'allow', 0)", (alice, ids[4]))
        raw.execute("INSERT INTO permission_defaults (user_id, action, mode, updated_at) "
                    "VALUES (?, 'send_message', 'allow', 0)", (alice,))
    view = store.view(alice)
    assert (acc_bob, Action.SET_FLAG.value) not in view.stored_overrides
    for action in Action:
        assert view.default(action) == store.default(alice, action), action
        for account in ids:
            assert view.override(account, action) == store.override(alice, account, action), (account, action)
            assert view.effective(account, action) == store.effective(alice, account, action), (account, action)
    assert all(view.effective(account, action) != PermissionMode.ALLOW for account in ids for action in SEND_ACTIONS)


def _mailbox_app(tmp_path):
    reads: list[httpx.Request] = []

    def gmail(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.params.get("format") == "full":
            reads.append(request)
            message_id = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, json={"id": message_id, "threadId": "t", "labelIds": ["INBOX"], "payload": {
                "headers": [{"name": "Subject", "value": f"Invoice {message_id}"}, {"name": "From", "value": "Dana <dana@example.test>"}]}})
        return httpx.Response(200, json={"id": "m", "labelIds": ["INBOX"], "historyId": "1"})

    app = create_app(
        tmp_path / "speed.sqlite", master_key=b"k" * 32, floors=DeployFloors.all_enabled(),
        gmail_client_factory=lambda: httpx.AsyncClient(base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(gmail)),
        gmail_access_token_resolver=lambda _: "mock-access-token", allowed_hosts=["testserver"],
    )
    user = app.state.repository.create_user("user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef", user_id="user-1")
    account = app.state.repository.create_account(user, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1")
    app.state.credentials.put("mock-refresh-token", user, account, "gmail")
    return app, reads, user, account


@pytest.mark.anyio
async def test_approval_subjects_are_read_once_and_rechecked_on_every_render(tmp_path, monkeypatch):
    monkeypatch.setenv("MAIL_AGENT_NOTIFY", "0")
    app, reads, user, account = _mailbox_app(tmp_path)
    for n in (1, 2):
        with pytest.raises(PermissionDenied):
            await app.state.core.invoke(user, Action.ARCHIVE_MESSAGE.value, {
                "account_id": account, "message_id": f"message-{n}", "nonce": f"speed-nonce-{n:02d}-0123"})
    headers = _human_headers("user@example.test", "human-token-user-1-0123456789abcdef")
    with TestClient(app) as client:
        first = client.get("/approvals", headers=headers).text
        read_after_first = len(reads)
        second = client.get("/approvals", headers=headers).text
        assert len(reads) == read_after_first            # the second render asks Google for nothing
        for page in (first, second):
            assert "“Invoice message-1” from Dana &lt;dana@example.test&gt;" in page
            assert "“Invoice message-2”" in page
        app.state.permissions.set_mode(user, account, Action.GET_MESSAGE, PermissionMode.DENY)
        revoked = client.get("/approvals", headers=headers).text
    assert "Invoice message-1" not in revoked                # a cached subject needs today's permission
    assert revoked.count('class="pend"') == 2
