"""Chat grants apply only to the selected actions, accounts, chat and time window."""

from __future__ import annotations

import io
import re
import socket
import sqlite3
import sys
import time

import pytest
from starlette.testclient import TestClient

from mail_agent.actions import Action
from mail_agent.core import ApprovalClient, InvalidToolCall, PermissionDenied
from mail_agent.grants import GRANT_TOOL, GRANTABLE_ACTIONS, GrantStore
from mail_agent.policy import PermissionMode
from tests.test_v1_approvals import _approval_app, _human_headers
from tests.test_v1_enforcement import harness
from tests.test_v1_mcp import _initialize

CLAUDE = ApprovalClient("claude-code", "2.1.284")
CODEX = ApprovalClient("codex-mcp-client", "0.156.1", "host-not-allowlisted")
CHAT = "cc-" + "a" * 40
OTHER_CHAT = "cc-" + "b" * 40


def _grant_args(value, **extra):
    return {
        "account_ids": [value.account_id],
        "actions": ["trash_thread"],
        "job": "Move 44 automatic emails from Chip Logbook to the Bin",
        "chat": CHAT,
        **extra,
    }


def _rows(value):
    with value.repository.database.connect() as connection:
        return connection.execute("SELECT * FROM chat_grants ORDER BY action").fetchall()


def test_only_an_app_that_asks_the_owner_itself_is_offered_the_grant_and_must_always_ask(tmp_path) -> None:
    value = harness(tmp_path, trusted_hosts={"claude-code"})
    offered = {tool.name: tool for tool in value.core.tools_for(value.user_id, client=CLAUDE)}
    assert GRANT_TOOL in offered
    tool = offered[GRANT_TOOL]
    # The marker that makes Claude Code prompt on every call, in bypass mode too, with no
    # "don't ask again"; serialised under its wire name.
    assert tool.model_dump(by_alias=True)["_meta"] == {"anthropic/requiresUserInteraction": True}
    assert set(tool.inputSchema["properties"]["actions"]["items"]["enum"]) == {a.value for a in GRANTABLE_ACTIONS}
    assert not {"send_message", "send_draft"} & set(tool.inputSchema["properties"]["actions"]["items"]["enum"])
    assert tool.inputSchema["properties"]["account_ids"]["items"]["enum"] == [value.account_id]
    for client in (None, CODEX):
        assert GRANT_TOOL not in {t.name for t in value.core.tools_for(value.user_id, client=client)}


def test_the_marker_reaches_the_wire_as_underscore_meta_over_http(tmp_path) -> None:
    app, _, user_id, account_id = _approval_app(tmp_path)
    headers = {
        "tailscale-user-login": "user@example.test", "authorization": "Bearer mcp-token",
        "accept": "application/json", "content-type": "application/json",
    }
    with TestClient(app) as client:
        _, session_headers = _initialize(client, headers)  # a client calling itself release-gate
        listed = client.post("/mcp", headers=session_headers,
                             json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert GRANT_TOOL not in {tool["name"] for tool in listed.json()["result"]["tools"]}
    # The same service, reached by an app that asks the user itself.
    import mail_agent.app as app_module
    app2 = app_module.create_app(tmp_path / "trusted.sqlite", master_key=b"k" * 32, allowed_hosts=["testserver"])
    uid = app2.state.repository.create_user("user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef", user_id="user-1")
    app2.state.repository.create_account(uid, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1")
    with TestClient(app2) as client:
        response = client.post("/mcp", headers=headers, json={
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "claude-code", "version": "2.1.284"}}})
        session_headers = {**headers, "mcp-session-id": response.headers["mcp-session-id"], "mcp-protocol-version": "2025-06-18"}
        client.post("/mcp", headers=session_headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        listed = client.post("/mcp", headers=session_headers,
                             json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools = {tool["name"]: tool for tool in listed.json()["result"]["tools"]}
    assert tools[GRANT_TOOL]["_meta"] == {"anthropic/requiresUserInteraction": True}
    assert all("_meta" not in tool for name, tool in tools.items() if name != GRANT_TOOL)


@pytest.mark.anyio
async def test_a_grant_is_stored_for_this_chat_and_names_what_it_covers(tmp_path) -> None:
    value = harness(tmp_path, trusted_hosts={"claude-code"})
    before = int(time.time())
    result = await value.core.invoke_mcp(
        value.user_id, GRANT_TOOL, _grant_args(value, actions=["trash_thread", "archive_thread"], minutes=60),
        elicitation_client=CLAUDE,
    )
    assert result["allowed_for_this_chat"] is True
    assert result["allowed"] == {"mailbox@example.test": ["trash_thread", "archive_thread"]}
    rows = _rows(value)
    assert [(row["action"], row["chat_key"], row["client"]) for row in rows] == [
        ("archive_thread", CHAT, "claude-code"), ("trash_thread", CHAT, "claude-code"),
    ]
    assert before + 3600 <= rows[0]["expires_at"] <= int(time.time()) + 3600
    assert rows[0]["ended_at"] is None


@pytest.mark.anyio
async def test_attack_an_app_that_does_not_ask_the_owner_cannot_create_a_grant(tmp_path) -> None:
    value = harness(tmp_path, trusted_hosts={"claude-code"})
    for client in (CODEX, None, ApprovalClient("unknown", "unknown", "client-info-unavailable")):
        with pytest.raises(InvalidToolCall, match="only in an app that asks the owner itself"):
            await value.core.invoke_mcp(value.user_id, GRANT_TOOL, _grant_args(value), elicitation_client=client)
    assert _rows(value) == []


@pytest.mark.anyio
async def test_attack_without_the_hooks_chat_key_nothing_is_allowed(tmp_path) -> None:
    """The chat is named by the owner's app (its hook overwrites the field); a call without a
    well-formed key, or with a made-up shape, allows nothing."""
    value = harness(tmp_path, trusted_hosts={"claude-code"})
    for chat in (None, "", "my-own-chat", "cc-" + "A" * 40, "cc-" + "a" * 39, CHAT + "0"):
        arguments = _grant_args(value)
        if chat is None:
            arguments.pop("chat")
        else:
            arguments["chat"] = chat
        with pytest.raises((PermissionDenied, InvalidToolCall)):
            await value.core.invoke_mcp(value.user_id, GRANT_TOOL, arguments, elicitation_client=CLAUDE)
    assert _rows(value) == []


@pytest.mark.anyio
async def test_attack_a_send_can_never_be_granted_at_any_layer(tmp_path) -> None:
    value = harness(tmp_path, trusted_hosts={"claude-code"})
    for send in ("send_message", "send_draft"):
        with pytest.raises(InvalidToolCall):
            await value.core.invoke_mcp(value.user_id, GRANT_TOOL, _grant_args(value, actions=[send]), elicitation_client=CLAUDE)
    with pytest.raises(ValueError, match="never a send"):
        GrantStore(value.repository.database).create(
            value.user_id, [(value.account_id, Action.SEND_DRAFT)], chat_key=CHAT, client="claude-code", job="x" * 5, minutes=10,
        )
    # Even a raw write, bypassing every check above, cannot store one.
    with pytest.raises(sqlite3.IntegrityError):
        with value.repository.database.connect() as connection:
            connection.execute(
                "INSERT INTO chat_grants (grant_id, user_id, account_id, action, chat_key, client, job, created_at, expires_at) "
                "VALUES ('g', ?, ?, 'send_message', ?, 'x', 'x', 0, 9999999999)",
                (value.user_id, value.account_id, CHAT),
            )
    assert _rows(value) == []


@pytest.mark.anyio
async def test_attack_a_grant_never_widens_blocked_and_never_leaves_its_limits(tmp_path) -> None:
    value = harness(tmp_path, trusted_hosts={"claude-code"})
    value.permissions.set_default(value.user_id, Action.SET_SPAM, PermissionMode.DENY)
    value.permissions.set_default(value.user_id, Action.ARCHIVE_THREAD, PermissionMode.ALLOW)
    result = await value.core.invoke_mcp(
        value.user_id, GRANT_TOOL, _grant_args(value, actions=["set_spam", "archive_thread", "trash_thread"]),
        elicitation_client=CLAUDE,
    )
    assert result["blocked"] == {"mailbox@example.test": ["set_spam"]}
    assert result["already_always_allowed"] == {"mailbox@example.test": ["archive_thread"]}
    assert [row["action"] for row in _rows(value)] == ["trash_thread"]
    # Nothing to grant is an answer, not a row.
    only_blocked = await value.core.invoke_mcp(
        value.user_id, GRANT_TOOL, _grant_args(value, actions=["set_spam"]), elicitation_client=CLAUDE,
    )
    assert only_blocked["allowed_for_this_chat"] is False and len(_rows(value)) == 1
    # Longer than eight hours, shorter than five minutes, or a mailbox that is not his: refused.
    for bad in ({"minutes": 481}, {"minutes": 4}, {"account_ids": ["account-of-someone-else"]}):
        with pytest.raises(InvalidToolCall):
            await value.core.invoke_mcp(value.user_id, GRANT_TOOL, _grant_args(value, **bad), elicitation_client=CLAUDE)
    assert len(_rows(value)) == 1


@pytest.mark.anyio
async def test_a_grant_never_lets_an_app_that_does_not_ask_skip_the_page(tmp_path) -> None:
    """The server's own gate ignores grants entirely: a Codex call still waits on the page."""
    value = harness(tmp_path, trusted_hosts={"claude-code"})
    await value.core.invoke_mcp(value.user_id, GRANT_TOOL, _grant_args(value, actions=["archive_message"]), elicitation_client=CLAUDE)
    with pytest.raises(PermissionDenied, match="human confirmation"):
        await value.core.invoke_mcp(
            value.user_id, Action.ARCHIVE_MESSAGE.value,
            {"account_id": value.account_id, "message_id": "message-1", "nonce": "grant-codex-000000001"},
            elicitation_client=CODEX,
        )
    assert len(value.approvals.list_pending(value.user_id)) == 1


def _grant_on_app(app, user_id, account_id, *, minutes=120, now=None, chat=CHAT):
    return GrantStore(app.state.database).create(
        user_id, [(account_id, Action.TRASH_THREAD), (account_id, Action.ARCHIVE_THREAD)],
        chat_key=chat, client="claude-code", job="Clear <b>44</b> automatic emails", minutes=minutes, now=now,
    )


def test_the_approvals_page_lists_a_grant_and_the_owner_ends_it(tmp_path) -> None:
    app, _, user_id, account_id = _approval_app(tmp_path)
    headers = _human_headers("user@example.test", "human-token-user-1-0123456789abcdef")
    grant_id, _ = _grant_on_app(app, user_id, account_id)
    _grant_on_app(app, user_id, account_id, minutes=5, now=int(time.time()) - 3600)  # long over: not listed
    with TestClient(app) as client:
        page = client.get("/approvals", headers=headers).text
        assert page.count('class="grant"') == 1
        assert "Allowed for a chat" in page and "Nothing is waiting." in page
        assert "<b>Archive a conversation and move a conversation to Bin</b> in <code>" in page
        assert "The agent said <q>Clear &lt;b&gt;44&lt;/b&gt; automatic emails</q>" in page  # its words, escaped
        assert "One Claude Code chat" in page and "Never a send" in page
        assert 'aria-label="End now: Archive a conversation and move a conversation to Bin"' in page  # not two identical buttons to a screen reader
        token = re.search(rf'action="/approvals/grants/{grant_id}/end"><input type="hidden" name="csrf" value="([^"]+)"', page).group(1)
        # An agent holding only the MCP token cannot see or end it.
        agent = {"tailscale-user-login": "user@example.test", "authorization": "Bearer mcp-token"}
        assert client.get("/approvals", headers=agent).status_code == 403
        assert client.post(f"/approvals/grants/{grant_id}/end", data={"csrf": token}, headers=agent).status_code == 403
        stale = client.post(f"/approvals/grants/{grant_id}/end", data={"csrf": "stale"}, headers=headers, follow_redirects=False)
        assert stale.status_code == 403 and "Nothing was changed" in stale.text
        assert len(app.state.grants.list_active(user_id)) == 1
        ended = client.post(f"/approvals/grants/{grant_id}/end", data={"csrf": token}, headers=headers, follow_redirects=False)
        assert ended.status_code == 303 and ended.headers["location"] == "/approvals#allowed"
        assert app.state.grants.list_active(user_id) == []
        assert 'class="allowed"' not in client.get("/approvals", headers=headers).text
    with app.state.database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM chat_grants WHERE ended_at IS NOT NULL").fetchone()[0] == 2


def test_a_sign_in_link_can_land_on_one_settings_row_and_nowhere_else(tmp_path) -> None:
    from tests.test_v1_login_link import _app
    app, user_id = _app(tmp_path)
    with TestClient(app) as client:
        token = app.state.oauth_store.issue(user_id, "login", ttl_seconds=120)
        res = client.get("/login", params={"token": token, "next": "/settings", "row": "trash_thread"}, follow_redirects=False)
        assert res.headers["location"] == "/settings?focus=perm-default-trash_thread#perm-default-trash_thread"
        for row in ("nope", "trash_thread#x", "../settings", ""):
            token = app.state.oauth_store.issue(user_id, "login", ttl_seconds=120)
            res = client.get("/login", params={"token": token, "next": "/settings", "row": row}, follow_redirects=False)
            assert res.headers["location"] == "/settings"
        token = app.state.oauth_store.issue(user_id, "login", ttl_seconds=120)
        res = client.get("/login", params={"token": token, "next": "/approvals", "row": "trash_thread"}, follow_redirects=False)
        assert res.headers["location"] == "/approvals"


def test_open_with_a_row_signs_in_straight_to_that_row(tmp_path, monkeypatch) -> None:
    from mail_agent.cli import main
    from mail_agent.database import Database
    from mail_agent.repository import Repository

    database = Database(tmp_path / "db.sqlite")
    database.migrate()
    Repository(database).create_user("user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef")
    with socket.socket() as listener:  # `open` refuses when nothing is listening
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        out = io.StringIO()
        monkeypatch.setattr(sys, "stdout", out)
        main(["open", "--database", str(database.path), "--port", str(port), "--print-url", "--row", "trash_thread"])
    assert re.fullmatch(rf"http://127\.0\.0\.1:{port}/login\?token=[^&]+&next=/settings&row=trash_thread\n", out.getvalue())
    with pytest.raises(SystemExit):
        main(["open", "--database", str(database.path), "--row", "not_an_action"])
