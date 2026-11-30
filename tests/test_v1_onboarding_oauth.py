from __future__ import annotations

import base64
import logging
from pathlib import Path
import re
import pytest
import httpx
from starlette.testclient import TestClient

from mail_agent.actions import Action
from mail_agent.app import create_app
from mail_agent.credentials import CredentialStore
from mail_agent.policy import DeployFloors, PermissionMode


def _human_basic_header(login: str, token: str) -> str:
    encoded = base64.b64encode(f"{login}:{token}".encode("utf-8")).decode("ascii")
    return f"Basic {encoded}"


def _make_oauth_app(
    tmp_path: Path,
    *,
    custom_handler=None,
    db_name: str = "oauth_test.sqlite",
):
    requests_log: list[httpx.Request] = []

    def default_handler(request: httpx.Request) -> httpx.Response:
        requests_log.append(request)
        if request.url.host == "oauth2.googleapis.com" and request.url.path == "/token":
            return httpx.Response(
                200,
                json={
                    "access_token": "mock-access-token-12345",
                    "refresh_token": "mock-refresh-token-67890",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )
        if (
            request.url.host == "gmail.googleapis.com"
            and request.url.path == "/gmail/v1/users/me/profile"
        ):
            return httpx.Response(
                200,
                json={
                    "emailAddress": "alice.gmail@example.com",
                    "messagesTotal": 42,
                    "threadsTotal": 12,
                    "historyId": "99999",
                },
            )
        if request.url.host == "oauth2.googleapis.com" and request.url.path == "/revoke":
            return httpx.Response(200, json={})
        return httpx.Response(404, json={"error": "not found"})

    handler = custom_handler or default_handler
    client_factory = lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler))

    app = create_app(
        tmp_path / db_name,
        master_key=b"k" * 32,
        floors=DeployFloors.all_enabled(),
        allowed_hosts=["testserver"],
        onboarding_client_factory=client_factory,
        google_client_id="mock-google-client-id",
        google_client_secret="mock-google-client-secret",
        oauth_redirect_uri="http://127.0.0.1:8766/oauth/gmail/callback",
    )
    user_id = app.state.repository.create_user(
        "alice@example.test",
        "mcp-token-alice-0123456789abcdef",
        "human-token-alice-0123456789abcdef",
        user_id="user-alice",
    )
    other_user_id = app.state.repository.create_user(
        "bob@example.test",
        "mcp-token-bob-0123456789abcdef",
        "human-token-bob-0123456789abcdef",
        user_id="user-bob",
    )
    return app, user_id, other_user_id, requests_log


def test_gate_03_mcp_tool_list_snapshot_unchanged(tmp_path) -> None:
    app, user_id, _, _ = _make_oauth_app(tmp_path)

    # When user has no accounts yet: only list_accounts is exposed
    tools_no_accounts = app.state.core.tools_for(user_id)
    assert [t.name for t in tools_no_accounts] == ["list_accounts"]

    # Seed an account with default permissions (read=allow, mutation=host, send=deny)
    account_id = app.state.repository.create_account(
        user_id, "gmail", "alice@gmail.test", "Alice Mailbox", account_id="acc-alice"
    )
    app.state.credentials.put("mock-refresh-token", user_id, account_id, "gmail")

    # Literal list of tools visible with default permissions (send actions denied by default)
    expected_default_tools = [
        "list_accounts",
        "search_messages",
        "get_message",
        "get_thread",
        "get_attachment",
        "list_labels",
        "list_drafts",
        "get_draft",
        "create_draft",
        "replace_draft",
        "reply_draft",
        "forward_draft",
        "discard_draft",
        "archive_message",
        "move_to_inbox_message",
        "trash_message",
        "restore_message",
        "set_flag",
        "set_read_state",
        "set_labels",
        "set_thread_labels",
        "archive_thread",
        "move_to_inbox_thread",
        "set_spam",
        "trash_thread",
        "restore_thread",
        "create_label",
        "rename_label",
        "undo_mutation",
    ]
    tools_default = app.state.core.tools_for(user_id)
    assert [t.name for t in tools_default] == expected_default_tools
    tools_by_name = {tool.name: tool for tool in tools_default}
    for restore_action in ("restore_message", "restore_thread"):
        destination = tools_by_name[restore_action].inputSchema["properties"]["to"]
        assert destination == {
            "type": "string",
            "enum": ["inbox", "archive"],
            "default": "inbox",
        }

    # When send actions are set to ask, all tools are visible
    app.state.permissions.set_mode(user_id, account_id, Action.SEND_MESSAGE, PermissionMode.ASK)
    app.state.permissions.set_mode(user_id, account_id, Action.SEND_DRAFT, PermissionMode.ASK)

    expected_all_tools = [
        "list_accounts",
        "search_messages",
        "get_message",
        "get_thread",
        "get_attachment",
        "list_labels",
        "list_drafts",
        "get_draft",
        "create_draft",
        "replace_draft",
        "reply_draft",
        "forward_draft",
        "discard_draft",
        "archive_message",
        "move_to_inbox_message",
        "trash_message",
        "restore_message",
        "set_flag",
        "set_read_state",
        "set_labels",
        "set_thread_labels",
        "archive_thread",
        "move_to_inbox_thread",
        "set_spam",
        "trash_thread",
        "restore_thread",
        "create_label",
        "rename_label",
        "undo_mutation",
        "send_message",
        "send_draft",
    ]
    tools_all = app.state.core.tools_for(user_id)
    assert [t.name for t in tools_all] == expected_all_tools


def test_gate_04_oauth_state_rejections_at_callback(tmp_path) -> None:
    app, user_id, other_user_id, _ = _make_oauth_app(tmp_path)
    client = TestClient(app)
    alice_headers = {
        "tailscale-user-login": "alice@example.test",
        "authorization": _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef"),
    }

    # 1. Unknown state value
    res_unknown = client.get(
        "/oauth/gmail/callback?state=completely-unknown-state-value&code=auth-code-123",
        headers=alice_headers,
    )
    assert res_unknown.status_code == 400
    assert "The connection attempt expired or is invalid." in res_unknown.text
    assert app.state.repository.list_user_accounts(user_id) == []

    # 2. Expired state value
    expired_state = app.state.oauth_store.issue(user_id, "gmail", ttl_seconds=-10)
    res_expired = client.get(
        f"/oauth/gmail/callback?state={expired_state}&code=auth-code-123",
        headers=alice_headers,
    )
    assert res_expired.status_code == 400
    assert "The connection attempt expired or is invalid." in res_expired.text
    assert app.state.repository.list_user_accounts(user_id) == []

    # 3. Wrong user's state value (issued for bob, consumed by alice)
    bob_state = app.state.oauth_store.issue(other_user_id, "gmail", ttl_seconds=600)
    res_wrong_user = client.get(
        f"/oauth/gmail/callback?state={bob_state}&code=auth-code-123",
        headers=alice_headers,
    )
    assert res_wrong_user.status_code == 400
    assert "The connection attempt expired or is invalid." in res_wrong_user.text
    assert app.state.repository.list_user_accounts(user_id) == []
    assert app.state.repository.list_user_accounts(other_user_id) == []

    # 4. Wrong provider state value
    with app.state.database.connect() as conn:
        conn.execute(
            "INSERT INTO oauth_state (state_digest, user_id, provider, expires_at) "
            "VALUES (?, ?, 'outlook', ?)",
            ("fake-digest-outlook", user_id, 9999999999),
        )
    res_wrong_provider = client.get(
        "/oauth/gmail/callback?state=fake-outlook-state&code=auth-code-123",
        headers=alice_headers,
    )
    assert res_wrong_provider.status_code == 400
    assert "The connection attempt expired or is invalid." in res_wrong_provider.text
    assert app.state.repository.list_user_accounts(user_id) == []

    # 5. Replayed state value: first call succeeds, second call is rejected
    valid_state = app.state.oauth_store.issue(user_id, "gmail", ttl_seconds=600)
    res_first = client.get(
        f"/oauth/gmail/callback?state={valid_state}&code=auth-code-123",
        headers=alice_headers,
        follow_redirects=False,
    )
    assert res_first.status_code == 303
    assert len(app.state.repository.list_user_accounts(user_id)) == 1

    # Second call with the same state must be rejected and create no second account
    res_replayed = client.get(
        f"/oauth/gmail/callback?state={valid_state}&code=auth-code-123",
        headers=alice_headers,
    )
    assert res_replayed.status_code == 400
    assert "The connection attempt expired or is invalid." in res_replayed.text
    assert len(app.state.repository.list_user_accounts(user_id)) == 1


def test_gate_06_sentinel_token_redaction_and_encryption(tmp_path, caplog) -> None:
    sentinel_refresh = "sentinel-refresh-token-xyz-secret-987"
    sentinel_access = "sentinel-access-token-abc-secret-654"

    def sentinel_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "oauth2.googleapis.com" and request.url.path == "/token":
            return httpx.Response(
                200,
                json={
                    "access_token": sentinel_access,
                    "refresh_token": sentinel_refresh,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )
        if (
            request.url.host == "gmail.googleapis.com"
            and request.url.path == "/gmail/v1/users/me/profile"
        ):
            return httpx.Response(
                200,
                json={
                    "emailAddress": "sentinel.user@example.com",
                    "messagesTotal": 1,
                    "threadsTotal": 1,
                    "historyId": "1",
                },
            )
        return httpx.Response(404, json={})

    app, user_id, _, _ = _make_oauth_app(
        tmp_path, custom_handler=sentinel_handler, db_name="sentinel.sqlite"
    )
    alice_headers = {
        "tailscale-user-login": "alice@example.test",
        "authorization": _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef"),
    }

    with TestClient(app) as client:
        # Step 1: GET /settings to fetch CSRF token for oauth_start
        settings_initial = client.get("/settings", headers=alice_headers)
        match = re.search(r'action="/oauth/gmail/start".*?name="csrf" value="([^"]+)"', settings_initial.text)
        assert match is not None
        csrf = match.group(1)

        # Step 2: POST /oauth/gmail/start
        start_res = client.post("/oauth/gmail/start", headers=alice_headers, data={"csrf": csrf}, follow_redirects=False)
        assert start_res.status_code == 303
        redirect_location = start_res.headers["location"]
        state_match = re.search(r"state=([^&]+)", redirect_location)
        assert state_match is not None
        state = state_match.group(1)

        # Assert sentinel is not in start response body
        assert sentinel_refresh not in start_res.text
        assert sentinel_access not in start_res.text

        # Step 3: GET /oauth/gmail/callback
        caplog.set_level(logging.DEBUG)
        callback_res = client.get(
            f"/oauth/gmail/callback?state={state}&code=auth-code-valid",
            headers=alice_headers,
            follow_redirects=False,
        )
        assert callback_res.status_code == 303
        assert sentinel_refresh not in callback_res.text
        assert sentinel_access not in callback_res.text

        # Step 4: GET /settings
        settings_res = client.get("/settings", headers=alice_headers)
        assert settings_res.status_code == 200
        assert "sentinel.user@example.com" in settings_res.text
        assert sentinel_refresh not in settings_res.text
        assert sentinel_access not in settings_res.text

        # Step 5: Test logging record redaction
        logger = logging.getLogger("test_redaction_gate_06")
        logger.error("Simulated log with sentinel: %s and %s", sentinel_refresh, sentinel_access)
        assert sentinel_refresh not in caplog.text
        assert sentinel_access not in caplog.text

        # Step 6: Test SQLite file content as raw bytes
        db_bytes = b"".join(p.read_bytes() for p in tmp_path.glob("sentinel.sqlite*"))
        assert sentinel_refresh.encode() not in db_bytes
        assert sentinel_access.encode() not in db_bytes

        # Step 7: Failing profile fetch exception string & error page
        def failing_profile_handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "oauth2.googleapis.com" and request.url.path == "/token":
                return httpx.Response(
                    200,
                    json={
                        "access_token": sentinel_access,
                        "refresh_token": sentinel_refresh,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    },
                )
            if (
                request.url.host == "gmail.googleapis.com"
                and request.url.path == "/gmail/v1/users/me/profile"
            ):
                return httpx.Response(500, text=f"Simulated upstream error containing {sentinel_access}")
            return httpx.Response(404, json={})

        fail_app, fail_user_id, _, _ = _make_oauth_app(
            tmp_path, custom_handler=failing_profile_handler, db_name="fail_profile.sqlite"
        )
        fail_client = TestClient(fail_app)
        fail_state = fail_app.state.oauth_store.issue(fail_user_id, "gmail", ttl_seconds=600)
        fail_res = fail_client.get(
            f"/oauth/gmail/callback?state={fail_state}&code=code-123",
            headers={
                "tailscale-user-login": "alice@example.test",
                "authorization": _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef"),
            },
        )
        assert fail_res.status_code == 502
        assert "Google accepted the connection but the mailbox address could not be read." in fail_res.text
        assert sentinel_refresh not in fail_res.text
        assert sentinel_access not in fail_res.text


def test_gate_10_callback_atomicity_rolls_back_account(tmp_path, monkeypatch) -> None:
    app, user_id, _, _ = _make_oauth_app(tmp_path, db_name="atomicity.sqlite")
    client = TestClient(app)
    alice_headers = {
        "tailscale-user-login": "alice@example.test",
        "authorization": _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef"),
    }

    def failing_credential_put(refresh_token: str, uid: str, acc_id: str, provider: str) -> None:
        raise RuntimeError("Simulated CredentialStore storage hardware failure")

    monkeypatch.setattr(app.state.credentials, "put", failing_credential_put)

    valid_state = app.state.oauth_store.issue(user_id, "gmail", ttl_seconds=600)

    # When CredentialStore.put raises, the callback must raise/fail and roll back the account creation
    with pytest.raises(RuntimeError, match="Simulated CredentialStore storage hardware failure"):
        client.get(
            f"/oauth/gmail/callback?state={valid_state}&code=auth-code-123",
            headers=alice_headers,
        )

    # Assert no accounts row exists for this user in repository or database
    assert app.state.repository.list_user_accounts(user_id) == []
    with app.state.database.connect() as conn:
        rows = conn.execute("SELECT * FROM accounts WHERE user_id = ?", (user_id,)).fetchall()
        assert len(rows) == 0


def test_gate_12_mock_transport_isolation_no_network(tmp_path) -> None:
    seen_hosts: set[str] = set()

    def strict_handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        seen_hosts.add(host)
        if host not in {"oauth2.googleapis.com", "gmail.googleapis.com"}:
            raise AssertionError(f"Unexpected external host contacted: {host}")

        if host == "oauth2.googleapis.com" and request.url.path == "/token":
            return httpx.Response(
                200,
                json={
                    "access_token": "mock-access-token-gate12",
                    "refresh_token": "mock-refresh-token-gate12",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
            )
        if (
            request.url.host == "gmail.googleapis.com"
            and request.url.path == "/gmail/v1/users/me/profile"
        ):
            return httpx.Response(
                200,
                json={
                    "emailAddress": "gate12@example.com",
                    "messagesTotal": 5,
                    "threadsTotal": 2,
                    "historyId": "123",
                },
            )
        if host == "oauth2.googleapis.com" and request.url.path == "/revoke":
            return httpx.Response(200, json={})
        return httpx.Response(404, json={})

    app, user_id, _, _ = _make_oauth_app(
        tmp_path, custom_handler=strict_handler, db_name="gate12.sqlite"
    )
    alice_headers = {
        "tailscale-user-login": "alice@example.test",
        "authorization": _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef"),
    }

    client = TestClient(app)
    state = app.state.oauth_store.issue(user_id, "gmail", ttl_seconds=600)

    # 1. Complete OAuth callback (hits oauth2.googleapis.com/token and gmail.googleapis.com/.../profile)
    callback_res = client.get(
        f"/oauth/gmail/callback?state={state}&code=gate12-code",
        headers=alice_headers,
        follow_redirects=False,
    )
    assert callback_res.status_code == 303
    accounts = app.state.repository.list_user_accounts(user_id)
    assert len(accounts) == 1
    account_id = accounts[0].id

    # 2. Complete revoke action (hits oauth2.googleapis.com/revoke)
    settings_page = client.get("/settings", headers=alice_headers)
    match = re.search(
        rf'action="/settings/accounts/{account_id}/revoke".*?name="csrf" value="([^"]+)"',
        settings_page.text,
    )
    assert match is not None
    revoke_csrf = match.group(1)

    revoke_res = client.post(
        f"/settings/accounts/{account_id}/revoke",
        headers=alice_headers,
        data={"csrf": revoke_csrf},
        follow_redirects=False,
    )
    assert revoke_res.status_code == 303

    # Assert mock handler saw ONLY oauth2.googleapis.com and gmail.googleapis.com
    assert seen_hosts == {"oauth2.googleapis.com", "gmail.googleapis.com"}
