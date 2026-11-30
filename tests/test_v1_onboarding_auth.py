from __future__ import annotations

import argparse
import base64
import os
import pytest
from starlette.testclient import TestClient

from mail_agent.app import create_app
from mail_agent.cli import run_serve
from mail_agent.policy import DeployFloors


def _human_basic_header(login: str, token: str) -> str:
    encoded = base64.b64encode(f"{login}:{token}".encode("utf-8")).decode("ascii")
    return f"Basic {encoded}"


def _app(tmp_path, *, name: str = "auth_test.sqlite", local_login: str | None = None):
    app = create_app(
        tmp_path / name,
        master_key=b"k" * 32,
        floors=DeployFloors.all_enabled(),
        local_login=local_login,
        allowed_hosts=["testserver"],
        google_client_id="mock-client-id",
        google_client_secret="mock-client-secret",
        oauth_redirect_uri="http://127.0.0.1:8766/oauth/gmail/callback",
    )
    user_id = app.state.repository.create_user(
        "alice@example.test",
        "mcp-token-alice-0123456789abcdef",
        "human-token-alice-0123456789abcdef",
        user_id="user-alice",
    )
    account_id = app.state.repository.create_account(
        user_id, "gmail", "alice@gmail.test", "Alice Mailbox", account_id="acc-alice"
    )
    app.state.credentials.put("refresh-token-alice", user_id, account_id, "gmail")
    return app, user_id, account_id


def test_gate_01_mcp_scope_gets_403_on_all_onboarding_routes(tmp_path) -> None:
    app, user_id, account_id = _app(tmp_path)
    client = TestClient(app)

    mcp_headers = {
        "tailscale-user-login": "alice@example.test",
        "authorization": "Bearer mcp-token-alice-0123456789abcdef",
    }

    # 1. GET /settings
    res = client.get("/settings", headers=mcp_headers)
    assert res.status_code == 403, f"Expected 403 for /settings, got {res.status_code}"

    # 2. POST /settings/permissions
    res = client.post("/settings/permissions", headers=mcp_headers, data={"action": "get_message"})
    assert res.status_code == 403, f"Expected 403 for /settings/permissions, got {res.status_code}"

    # 3. POST /settings/accounts/{account_id}/disconnect
    res = client.post(f"/settings/accounts/{account_id}/disconnect", headers=mcp_headers)
    assert res.status_code == 403, f"Expected 403 for disconnect, got {res.status_code}"

    # 4. POST /settings/accounts/{account_id}/revoke
    res = client.post(f"/settings/accounts/{account_id}/revoke", headers=mcp_headers)
    assert res.status_code == 403, f"Expected 403 for revoke, got {res.status_code}"

    # 5. POST /oauth/gmail/start
    res = client.post("/oauth/gmail/start", headers=mcp_headers)
    assert res.status_code == 403, f"Expected 403 for /oauth/gmail/start, got {res.status_code}"

    # 6. GET /oauth/gmail/callback
    res = client.get("/oauth/gmail/callback?state=test&code=test", headers=mcp_headers)
    assert res.status_code == 403, f"Expected 403 for /oauth/gmail/callback, got {res.status_code}"


def test_gate_02_missing_identity_header_returns_401(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("MAIL_AGENT_LOCAL_LOGIN", raising=False)
    app, user_id, account_id = _app(tmp_path, local_login=None)
    client = TestClient(app)

    # Missing tailscale-user-login header
    headers = {
        "authorization": _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef")
    }

    # 1. GET /settings
    res = client.get("/settings", headers=headers)
    assert res.status_code == 401
    assert res.headers["www-authenticate"].startswith('Basic realm="mail-agent-human"')

    # 2. POST /settings/permissions
    res = client.post("/settings/permissions", headers=headers, data={})
    assert res.status_code == 401

    # 3. POST /settings/accounts/{account_id}/disconnect
    res = client.post(f"/settings/accounts/{account_id}/disconnect", headers=headers)
    assert res.status_code == 401

    # 4. POST /settings/accounts/{account_id}/revoke
    res = client.post(f"/settings/accounts/{account_id}/revoke", headers=headers)
    assert res.status_code == 401

    # 5. POST /oauth/gmail/start
    res = client.post("/oauth/gmail/start", headers=headers)
    assert res.status_code == 401

    # 6. GET /oauth/gmail/callback
    res = client.get("/oauth/gmail/callback?state=test&code=test", headers=headers)
    assert res.status_code == 401


def test_gate_13_local_mode_identity_and_bind_validation(tmp_path, monkeypatch) -> None:
    # Part 1: Local mode with MAIL_AGENT_LOCAL_LOGIN set
    monkeypatch.setenv("MAIL_AGENT_LOCAL_LOGIN", "alice@example.test")
    app, user_id, account_id = _app(tmp_path, local_login="alice@example.test")
    client = TestClient(app)

    # Request with no tailscale-user-login header authenticates with the right token
    auth_header = _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef")
    res = client.get("/settings", headers={"authorization": auth_header})
    assert res.status_code == 200
    assert "alice@gmail.test" in res.text

    # Request carrying a tailscale-user-login header for a DIFFERENT login is still resolved to configured login
    spoofed_headers = {
        "tailscale-user-login": "bob@example.test",
        "authorization": auth_header,
    }
    res_spoofed = client.get("/settings", headers=spoofed_headers)
    assert res_spoofed.status_code == 200
    assert "alice@gmail.test" in res_spoofed.text

    # With local mode UNSET, request with no header is rejected
    monkeypatch.delenv("MAIL_AGENT_LOCAL_LOGIN", raising=False)
    remote_app, _, _ = _app(tmp_path, name="remote.sqlite", local_login=None)
    remote_client = TestClient(remote_app)
    res_rejected = remote_client.get("/settings", headers={"authorization": auth_header})
    assert res_rejected.status_code == 401

    # Part 2: Starting the service with MAIL_AGENT_LOCAL_LOGIN set and a non-loopback bind fails before listening
    monkeypatch.setenv("MAIL_AGENT_LOCAL_LOGIN", "alice@example.test")
    non_loopback_args = argparse.Namespace(
        database=tmp_path / "auth_test.sqlite",
        host="0.0.0.0",
        port=8766,
    )
    assert run_serve(non_loopback_args) == 1

    external_ip_args = argparse.Namespace(
        database=tmp_path / "auth_test.sqlite",
        host="192.168.1.50",
        port=8766,
    )
    assert run_serve(external_ip_args) == 1
