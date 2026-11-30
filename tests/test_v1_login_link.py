"""Gate 14: the sign-in link and session cookie, the CSP that lets the connect form reach Google,
and the access-log redaction regression."""

from __future__ import annotations

import hmac
import logging
import secrets

from starlette.testclient import TestClient

from mail_agent.app import create_app
from mail_agent.auth import SESSION_COOKIE, sign_session
from mail_agent.policy import DeployFloors
from mail_agent.redaction import RUNTIME_REDACTOR

MASTER_KEY = secrets.token_bytes(32)
LOGIN = "user@example.test"


def _app(tmp_path):
    app = create_app(
        tmp_path / "db.sqlite",
        master_key=MASTER_KEY,
        floors=DeployFloors.all_enabled(),
        local_login=LOGIN,
    )
    user_id = app.state.repository.create_user(LOGIN, "mcp-" + secrets.token_urlsafe(32), "human-" + secrets.token_urlsafe(32))
    return app, user_id


def test_gate_14_login_link_sets_session_and_authenticates(tmp_path) -> None:
    app, user_id = _app(tmp_path)
    with TestClient(app) as client:
        token = app.state.oauth_store.issue(user_id, "login", ttl_seconds=120)
        response = client.get("/login", params={"token": token}, follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"] == "/settings"
        assert SESSION_COOKIE in client.cookies
        page = client.get("/settings")  # no Authorization header, cookie only
        assert page.status_code == 200
        assert "Connect a Gmail account" in page.text
        # a second redemption of the same link is refused and sets no cookie
        again = client.get("/login", params={"token": token}, follow_redirects=False)
        assert again.status_code == 400 and "set-cookie" not in again.headers


def test_gate_14_bad_links_and_cookies_are_refused(tmp_path) -> None:
    app, user_id = _app(tmp_path)
    with TestClient(app) as client:
        assert client.get("/login", params={"token": "nope"}, follow_redirects=False).status_code == 400
        expired = app.state.oauth_store.issue(user_id, "login", ttl_seconds=-1)
        assert client.get("/login", params={"token": expired}, follow_redirects=False).status_code == 400
        wrong_kind = app.state.oauth_store.issue(user_id, "gmail", ttl_seconds=120)
        assert client.get("/login", params={"token": wrong_kind}, follow_redirects=False).status_code == 400
        assert SESSION_COOKIE not in client.cookies
        # a forged cookie signed with another key does not authenticate
        forged = sign_session(user_id, secrets.token_bytes(32))
        assert client.get("/settings", cookies={SESSION_COOKIE: forged}).status_code == 401
        # a correctly signed cookie for a user that does not exist does not authenticate either
        client.cookies.clear()
        real_session_key = hmac.digest(MASTER_KEY, b"mail-agent-session-v1", "sha256")
        ghost = sign_session("ghost-user-id", real_session_key)
        assert client.get("/settings", cookies={SESSION_COOKIE: ghost}).status_code == 401
        # and the same key for the real user does authenticate, so the check above is not vacuous
        real = sign_session(user_id, real_session_key)
        assert client.get("/settings", cookies={SESSION_COOKIE: real}).status_code == 200


def test_gate_14_mcp_bearer_still_forbidden_even_with_cookie(tmp_path) -> None:
    app, user_id = _app(tmp_path)
    mcp_token = "mcp-" + secrets.token_urlsafe(32)
    human_token = "human-" + secrets.token_urlsafe(32)
    app.state.repository.rotate_user_tokens(LOGIN, mcp_token, human_token)
    with TestClient(app) as client:
        token = app.state.oauth_store.issue(user_id, "login", ttl_seconds=120)
        client.get("/login", params={"token": token}, follow_redirects=False)
        response = client.get("/settings", headers={"Authorization": f"Bearer {mcp_token}"})
        assert response.status_code == 403


def test_gate_14_settings_csp_allows_redirect_to_google_only_there(tmp_path) -> None:
    app, user_id = _app(tmp_path)
    with TestClient(app) as client:
        token = app.state.oauth_store.issue(user_id, "login", ttl_seconds=120)
        client.get("/login", params={"token": token}, follow_redirects=False)
        settings_csp = client.get("/settings").headers["content-security-policy"]
        assert "form-action 'self' https://accounts.google.com" in settings_csp
        approvals_csp = client.get("/approvals").headers["content-security-policy"]
        assert "form-action 'self';" in approvals_csp and "google" not in approvals_csp


def test_gate_14_uvicorn_access_records_survive_redaction() -> None:
    from uvicorn.logging import AccessFormatter

    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 1,
        '%s - "%s %s HTTP/%s" %d', ("127.0.0.1:1", "GET", "/settings?token=SECRETVALUE", "1.1", 303), None,
    )
    RUNTIME_REDACTOR.register("SECRETVALUE")
    assert RUNTIME_REDACTOR.filter(record) is True
    rendered = AccessFormatter().format(record)
    assert "/settings" in rendered and "SECRETVALUE" not in rendered and "303" in rendered


def test_gate_14_next_target_is_same_origin_path_only(tmp_path) -> None:
    app, user_id = _app(tmp_path)
    with TestClient(app) as client:
        token = app.state.oauth_store.issue(user_id, "login", ttl_seconds=120)
        res = client.get("/login", params={"token": token, "next": "/approvals"}, follow_redirects=False)
        assert res.status_code == 303 and res.headers["location"] == "/approvals"
        token = app.state.oauth_store.issue(user_id, "login", ttl_seconds=120)
        res = client.get("/login", params={"token": token, "next": "https://evil.example/x"}, follow_redirects=False)
        assert res.status_code == 303 and res.headers["location"] == "/settings"
        token = app.state.oauth_store.issue(user_id, "login", ttl_seconds=120)
        res = client.get("/login", params={"token": token, "next": "//evil.example"}, follow_redirects=False)
        assert res.headers["location"] == "/settings"


def test_session_cookie_and_token_share_one_lifetime() -> None:
    """The cookie's max-age and the signed token's TTL must agree: whichever is shorter
    silently decides how long a sign-in lasts, and they were 12 hours apart once."""
    import inspect
    from mail_agent import app as app_module
    from mail_agent.auth import SESSION_TTL_SECONDS, sign_session

    assert inspect.signature(sign_session).parameters["ttl_seconds"].default == SESSION_TTL_SECONDS
    source = inspect.getsource(app_module)
    assert "max_age=43_200" not in source and "max_age=43200" not in source
    assert source.count("max_age=SESSION_TTL_SECONDS") == 2
