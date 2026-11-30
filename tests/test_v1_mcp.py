from __future__ import annotations

from starlette.testclient import TestClient

from mail_agent.actions import Action
from mail_agent.app import create_app
from mail_agent.policy import DeployFloors, PermissionMode


def _initialize(client: TestClient, headers: dict[str, str]) -> tuple[str, dict[str, str]]:
    response = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "release-gate", "version": "1"},
            },
        },
    )
    assert response.status_code == 200
    session_id = response.headers["mcp-session-id"]
    session_headers = {
        **headers,
        "mcp-session-id": session_id,
        "mcp-protocol-version": "2025-06-18",
    }
    initialized = client.post(
        "/mcp",
        headers=session_headers,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert initialized.status_code == 202
    return session_id, session_headers


def test_starlette_streamable_http_mcp_uses_authenticated_per_session_tools(tmp_path) -> None:
    app = create_app(
        tmp_path / "service.sqlite",
        master_key=b"k" * 32,
        floors=DeployFloors.from_env({"SEND_ENABLED": "0"}),
        allowed_hosts=["testserver"],
    )
    repository = app.state.repository
    user_id = repository.create_user(
        "user@example.test", "secret-token", "human-token-user-1-0123456789abcdef", user_id="user-1"
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    app.state.credentials.put("provider-token-sentinel", user_id, account_id, "gmail")
    with app.state.database.connect() as connection:
        connection.execute(
            "INSERT INTO permission_profiles (user_id, account_id, action, mode, updated_at) "
            "VALUES (?, ?, ?, 'allow', 1)",
            (user_id, account_id, Action.SEND_MESSAGE.value),
        )
    app.state.permissions.set_mode(
        user_id, account_id, Action.ARCHIVE_MESSAGE, PermissionMode.ALLOW
    )
    other_user = repository.create_user(
        "other@example.test", "other-token", "human-token-user-2-0123456789abcdef", user_id="user-2"
    )
    repository.create_account(
        other_user, "gmail", "other-mailbox@example.test", "Other", account_id="account-2"
    )

    headers = {
        "tailscale-user-login": "user@example.test",
        "authorization": "Bearer secret-token",
        "accept": "application/json",
        "content-type": "application/json",
    }
    with TestClient(app) as client:
        unauthenticated = client.post(
            "/mcp", headers={"accept": "application/json", "content-type": "application/json"}, json={}
        )
        assert unauthenticated.status_code == 401

        session_id, session_headers = _initialize(client, headers)
        response = client.post(
            "/mcp",
            headers=session_headers,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        names = {tool["name"] for tool in response.json()["result"]["tools"]}
        assert Action.GET_MESSAGE.value in names
        assert Action.ARCHIVE_MESSAGE.value in names
        assert Action.SEND_MESSAGE.value not in names

        app.state.permissions.set_mode(
            user_id, account_id, Action.ARCHIVE_MESSAGE, PermissionMode.DENY
        )
        refreshed = client.post(
            "/mcp",
            headers=session_headers,
            json={"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}},
        )
        refreshed_names = {tool["name"] for tool in refreshed.json()["result"]["tools"]}
        assert Action.ARCHIVE_MESSAGE.value not in refreshed_names

        forged = client.post(
            "/mcp",
            headers=session_headers,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": Action.ARCHIVE_MESSAGE.value,
                    "arguments": {
                        "account_id": account_id,
                        "message_id": "message-1",
                        "nonce": "nonce-0000000009",
                    },
                },
            },
        )
        assert forged.status_code == 200
        assert forged.json()["result"]["isError"] is True
        assert "not one of" in forged.json()["result"]["content"][0]["text"]

        foreign = client.post(
            "/mcp",
            headers=session_headers,
            json={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": Action.GET_MESSAGE.value,
                    "arguments": {"account_id": "account-2", "message_id": "message-1"},
                },
            },
        )
        assert foreign.status_code == 200
        assert foreign.json()["result"]["isError"] is True
        assert foreign.json()["result"]["content"][0]["text"] == "account not found"

        stolen_session_headers = {
            **session_headers,
            "tailscale-user-login": "other@example.test",
            "authorization": "Bearer other-token",
            "mcp-session-id": session_id,
        }
        stolen = client.post(
            "/mcp",
            headers=stolen_session_headers,
            json={"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}},
        )
        assert stolen.status_code == 404
