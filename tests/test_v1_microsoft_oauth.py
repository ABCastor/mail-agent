from __future__ import annotations

import base64
import hashlib
import hmac
import re
import sys
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
import pytest
from starlette.testclient import TestClient

from mail_agent.app import create_app
from mail_agent import onboarding


@pytest.fixture
def microsoft_app(tmp_path, monkeypatch):
    calls = []
    token_result = {"access_token": "ms-access-sentinel", "refresh_token": "ms-refresh-sentinel"}
    profile = {"mail": "owner@university.example", "userPrincipalName": "fallback@university.example"}

    class MockApplication:
        def __init__(self, client_id, *, authority):
            assert client_id == "microsoft-client-id"
            assert authority == "https://login.microsoftonline.com/common"

        def initiate_auth_code_flow(self, scopes, **kwargs):
            assert scopes == ["Mail.ReadWrite", "User.Read"]
            # Match MSAL's reserved-scope handling, which rejects an explicit offline_access.
            calls.append(("authorize", kwargs))
            return {
                "auth_uri": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?" + urlencode({
                    **kwargs,
                    "client_id": "microsoft-client-id",
                    "scope": " ".join(scopes + ["offline_access", "openid", "profile"]),
                    "code_challenge": "mock-challenge",
                    "code_challenge_method": "S256",
                }),
                "state": kwargs["state"],
                "code_verifier": "mock-verifier-sentinel",
            }

        def acquire_token_by_auth_code_flow(self, flow, response, *, scopes):
            assert scopes == ["Mail.ReadWrite", "User.Read"]
            assert flow["code_verifier"] == "mock-verifier-sentinel"
            assert response["state"] == flow["state"]
            calls.append(("token", response["code"]))
            return token_result.copy()

    monkeypatch.setitem(sys.modules, "msal", SimpleNamespace(PublicClientApplication=MockApplication))

    def handler(request):
        calls.append(("http", request))
        assert request.url.host == "graph.microsoft.com"
        assert request.url.path == "/v1.0/me"
        assert request.headers["Authorization"] == "Bearer ms-access-sentinel"
        assert request.headers["Prefer"] == 'IdType="ImmutableId"'
        assert request.url.params["$select"] == "mail,userPrincipalName"
        return httpx.Response(200, json=profile)

    app = create_app(
        tmp_path / "microsoft.sqlite", master_key=b"k" * 32,
        local_login="owner@example.test", microsoft_client_id="microsoft-client-id",
        onboarding_client_factory=lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    user_id = app.state.repository.create_user("owner@example.test", "mcp-0123456789abcdef", "human-0123456789abcdef-0123456789abcdef")
    headers = {"Authorization": "Basic " + base64.b64encode(b"owner@example.test:human-0123456789abcdef-0123456789abcdef").decode()}
    return app, user_id, headers, calls, token_result, profile


def csrf(client, headers):
    page = client.get("/settings", headers=headers)
    assert "Connect a Microsoft 365 / Outlook mailbox" in page.text
    assert "https://login.microsoftonline.com" in page.headers["content-security-policy"]
    return re.search(r'action="/oauth/microsoft/start"><input type="hidden" name="csrf" value="([^"]+)"', page.text).group(1)


def begin(client, headers):
    response = client.post("/oauth/microsoft/start", headers=headers, data={"csrf": csrf(client, headers)}, follow_redirects=False)
    assert response.status_code == 303
    location = response.headers["location"]
    if urlparse(location).hostname == "localhost":
        response = client.get(location, follow_redirects=False)
        assert response.status_code == 303
        location = response.headers["location"]
    query = parse_qs(urlparse(location).query)
    assert query["redirect_uri"] == ["http://localhost:8766/oauth/microsoft/callback"]
    assert set(query["scope"][0].split()) == {"Mail.ReadWrite", "User.Read", "offline_access", "openid", "profile"}
    assert query["code_challenge"] == ["mock-challenge"]
    assert query["code_challenge_method"] == ["S256"]
    assert "Mail.Send" not in location
    return query["state"][0]


def test_microsoft_client_credentials_require_only_client_id(monkeypatch):
    monkeypatch.setenv("MAIL_AGENT_MICROSOFT_CLIENT_ID", "client-id")
    monkeypatch.delenv("MAIL_AGENT_MICROSOFT_CLIENT_SECRET", raising=False)
    assert onboarding.microsoft_client_credentials_from_env() == ("client-id", None)

    monkeypatch.setenv("MAIL_AGENT_MICROSOFT_CLIENT_SECRET", "client-secret")
    assert onboarding.microsoft_client_credentials_from_env() == (
        "client-id",
        "client-secret",
    )

    monkeypatch.delenv("MAIL_AGENT_MICROSOFT_CLIENT_ID")
    with pytest.raises(RuntimeError, match="MAIL_AGENT_MICROSOFT_CLIENT_ID is required"):
        onboarding.microsoft_client_credentials_from_env()


def test_microsoft_start_callback_reconnect_and_encrypted_secret(microsoft_app, tmp_path):
    app, uid, headers, calls, _, _ = microsoft_app
    client = TestClient(app, base_url="http://localhost:8766")
    for _ in range(2):
        state = begin(client, headers)
        response = client.get("/oauth/microsoft/callback", params={"state": state, "code": "mock-code"}, headers=headers, follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"] == "/settings"
    accounts = app.state.repository.list_user_accounts(uid)
    assert len(accounts) == 1
    assert accounts[0].provider == "microsoft"
    assert accounts[0].address == "owner@university.example"
    assert app.state.credentials.decrypt_for_adapter(uid, accounts[0].id, "microsoft") == "ms-refresh-sentinel"
    page = client.get("/settings", headers=headers)
    assert "ms-refresh-sentinel" not in page.text
    assert "ms-access-sentinel" not in page.text
    assert "Revoke at Google" not in page.text
    assert "Blocked by Microsoft permissions" in page.text
    assert "cannot list or administer" in page.text
    assert b"ms-refresh-sentinel" not in (tmp_path / "microsoft.sqlite").read_bytes()
    with pytest.raises(LookupError):
        app.state.credentials.decrypt_for_adapter(uid, accounts[0].id, "gmail")
    assert len([call for call in calls if call[0] == "token"]) == 2


def test_microsoft_unavailable_permission_cannot_be_enabled_by_direct_post(microsoft_app):
    app, uid, headers, _, _, _ = microsoft_app
    client = TestClient(app, base_url="http://localhost:8766")
    state = begin(client, headers)
    assert client.get(
        "/oauth/microsoft/callback",
        params={"state": state, "code": "code"},
        headers=headers,
        follow_redirects=False,
    ).status_code == 303
    aid = app.state.repository.list_user_accounts(uid)[0].id
    expiry = int(time.time()) + 1800
    csrf_key = hmac.digest(b"k" * 32, b"mail-agent-approval-csrf-v1", "sha256")
    signature = hmac.new(
        csrf_key,
        f"{uid}\0permission:{aid}:list_labels\0{expiry}".encode(),
        hashlib.sha256,
    ).hexdigest()
    response = client.post(
        "/settings/permissions",
        headers=headers,
        data={
            "account_id": aid,
            "action": "list_labels",
            "mode": "allow",
            "csrf": f"{expiry}.{signature}",
        },
    )
    assert response.status_code == 400
    assert "blocked for Microsoft mailboxes" in response.text


def test_microsoft_localhost_cookie_handover(microsoft_app):
    app, uid, _, _, _, _ = microsoft_app
    client = TestClient(app, base_url="http://127.0.0.1:8766")
    token = app.state.oauth_store.issue(uid, "login")
    client.get("/login", params={"token": token})
    start = client.post("/oauth/microsoft/start", data={"csrf": csrf(client, {})}, follow_redirects=False)
    bridge = start.headers["location"]
    assert bridge.startswith("http://localhost:8766/oauth/microsoft/continue?token=")
    continuation = client.get(bridge, follow_redirects=False)
    assert continuation.status_code == 303
    assert "HttpOnly" in continuation.headers["set-cookie"]
    state = parse_qs(urlparse(continuation.headers["location"]).query)["state"][0]
    callback = client.get("http://localhost:8766/oauth/microsoft/callback", params={"state": state, "code": "code"}, follow_redirects=False)
    assert callback.status_code == 303
    assert client.get(bridge, follow_redirects=False).status_code == 400


@pytest.mark.parametrize("kind", ["unknown", "replay", "expired", "wrong-user", "wrong-provider"])
def test_microsoft_state_rejected(microsoft_app, kind):
    app, uid, headers, calls, _, _ = microsoft_app
    other = app.state.repository.create_user("other@example.test", "mcp-other-0123456789", "human-other-0123456789-0123456789abcdef")
    state = app.state.oauth_store.issue(other if kind == "wrong-user" else uid, "gmail" if kind == "wrong-provider" else "microsoft", now=1 if kind == "expired" else None)
    if kind == "replay":
        app.state.oauth_store.consume(state, uid, "microsoft")
    if kind == "unknown":
        state = "unknown"
    response = TestClient(app).get("/oauth/microsoft/callback", params={"state": state, "code": "code"}, headers=headers)
    assert response.status_code == 400
    assert "expired or is invalid" in response.text
    assert app.state.repository.list_user_accounts(uid) == []
    assert calls == []


@pytest.mark.parametrize("route,method", [("/oauth/microsoft/start", "post"), ("/oauth/microsoft/callback", "get"), ("/oauth/microsoft/continue", "get")])
def test_microsoft_routes_reject_machine(microsoft_app, route, method):
    app, _, _, calls, _, _ = microsoft_app
    response = getattr(TestClient(app), method)(route, headers={"Authorization": "Bearer mcp-0123456789abcdef"})
    assert response.status_code == 403
    assert calls == []


def test_microsoft_csrf_and_missing_human_session(microsoft_app):
    app, _, headers, calls, _, _ = microsoft_app
    client = TestClient(app)
    assert client.post("/oauth/microsoft/start", headers=headers).status_code == 403
    assert client.post("/oauth/microsoft/start").status_code == 401
    assert client.get("/oauth/microsoft/callback").status_code == 401
    assert calls == []


@pytest.mark.parametrize("at_token_endpoint", [False, True])
def test_microsoft_admin_consent_error_on_settings(microsoft_app, at_token_endpoint):
    app, uid, headers, _, result, _ = microsoft_app
    client = TestClient(app, base_url="http://localhost:8766")
    state = begin(client, headers)
    error = {"error": "access_denied", "error_description": "AADSTS65001: admin approval needed <script>secret-sentinel</script>"}
    params = {"state": state, "code": "code"}
    if at_token_endpoint:
        result.clear()
        result.update(error)
    else:
        params.update(error)
    response = client.get("/oauth/microsoft/callback", params=params, headers=headers)
    assert response.status_code == 400
    for text in ("Mailboxes", "organisation", "administrator", "microsoft-client-id", "Mail.ReadWrite", "User.Read", "Connect a Microsoft 365 / Outlook mailbox"):
        assert text in response.text
    assert "secret-sentinel" not in response.text
    assert "<script>" not in response.text
    assert app.state.repository.list_user_accounts(uid) == []
    assert client.get("/oauth/microsoft/callback", params=params, headers=headers).status_code == 400


def test_microsoft_admin_consent_error_text_is_unchanged():
    assert onboarding.microsoft_connection_error(
        "microsoft-client-id", "access_denied", "AADSTS65001: admin approval needed"
    ) == (
        "Your organisation has not approved this mailbox connection. Ask its Microsoft 365 "
        "administrator to approve app client ID microsoft-client-id with the delegated permissions "
        "Mail.ReadWrite and User.Read. Mail.ReadWrite lets the app manage mail and drafts; "
        "User.Read identifies the mailbox. Then connect again. Nothing was saved."
    )


def test_microsoft_user_cancel_is_not_misreported_as_admin_block(microsoft_app):
    app, uid, headers, _, _, _ = microsoft_app
    client = TestClient(app, base_url="http://localhost:8766")
    state = begin(client, headers)
    response = client.get(
        "/oauth/microsoft/callback",
        params={
            "state": state,
            "error": "access_denied",
            "error_description": "AADSTS65004: user declined to consent",
        },
        headers=headers,
    )
    assert response.status_code == 400
    assert "Microsoft did not complete" in response.text
    assert "administrator" not in response.text
    assert "microsoft-client-id" not in response.text
    assert app.state.repository.list_user_accounts(uid) == []


def test_microsoft_profile_fallback_missing_tokens_and_storage_rollback(microsoft_app, monkeypatch):
    app, uid, headers, _, result, profile = microsoft_app
    client = TestClient(app, base_url="http://localhost:8766")
    profile["mail"] = None
    state = begin(client, headers)
    response = client.get("/oauth/microsoft/callback", params={"state": state, "code": "code"}, headers=headers, follow_redirects=False)
    assert response.status_code == 303
    account = app.state.repository.list_user_accounts(uid)[0]
    assert account.address == "fallback@university.example"
    profile["mail"] = "second@university.example"
    monkeypatch.setattr(app.state.credentials, "put", lambda *args: (_ for _ in ()).throw(RuntimeError("ms-refresh-sentinel")))
    state = begin(client, headers)
    response = client.get("/oauth/microsoft/callback", params={"state": state, "code": "code"}, headers=headers)
    assert response.status_code == 503
    assert "ms-refresh-sentinel" not in response.text
    assert len(app.state.repository.list_user_accounts(uid)) == 1
    result.pop("refresh_token")
    state = begin(client, headers)
    assert client.get("/oauth/microsoft/callback", params={"state": state, "code": "code"}, headers=headers).status_code == 400


def test_microsoft_reconnect_credential_and_account_update_is_atomic(microsoft_app):
    app, uid, headers, _, _, _ = microsoft_app
    aid = app.state.repository.create_account(
        uid, "microsoft", "owner@university.example", "Owner"
    )
    app.state.credentials.put("old-refresh-sentinel", uid, aid, "microsoft")
    with app.state.repository.database.connect() as connection:
        connection.execute("UPDATE accounts SET enabled = 0 WHERE id = ?", (aid,))
        connection.execute(
            "CREATE TRIGGER reject_microsoft_enable BEFORE UPDATE OF enabled ON accounts "
            "WHEN NEW.id = '" + aid + "' AND NEW.enabled = 1 "
            "BEGIN SELECT RAISE(ABORT, 'injected enable failure'); END"
        )

    client = TestClient(app, base_url="http://localhost:8766")
    state = begin(client, headers)
    response = client.get(
        "/oauth/microsoft/callback",
        params={"state": state, "code": "code"},
        headers=headers,
    )
    assert response.status_code == 503
    assert "Nothing was saved" in response.text
    account = app.state.repository.get_account_record(uid, aid)
    assert account.enabled is False
    assert (
        app.state.credentials.decrypt_for_adapter(uid, aid, "microsoft")
        == "old-refresh-sentinel"
    )


def test_microsoft_revoke_never_posts_credential_to_google(microsoft_app):
    app, uid, headers, calls, _, _ = microsoft_app
    aid = app.state.repository.create_account(uid, "microsoft", "owner@university.example", "Owner")
    app.state.credentials.put("ms-refresh-sentinel", uid, aid, "microsoft")
    client = TestClient(app)
    page = client.get("/settings", headers=headers)
    disconnect_csrf = re.search(rf'action="/settings/accounts/{aid}/disconnect"><input type="hidden" name="csrf" value="([^"]+)"', page.text).group(1)
    assert "Revoke at Google" not in page.text
    expiry = int(time.time()) + 1800
    csrf_key = hmac.digest(b"k" * 32, b"mail-agent-approval-csrf-v1", "sha256")
    signature = hmac.new(csrf_key, f"{uid}\0revoke:{aid}\0{expiry}".encode(), hashlib.sha256).hexdigest()
    refused = client.post(f"/settings/accounts/{aid}/revoke", headers=headers, data={"csrf": f"{expiry}.{signature}"})
    assert refused.status_code == 400
    assert "organisation's administrator" in refused.text.replace("&#x27;", "'")
    assert app.state.credentials.decrypt_for_adapter(uid, aid, "microsoft") == "ms-refresh-sentinel"
    response = client.post(f"/settings/accounts/{aid}/disconnect", headers=headers, data={"csrf": disconnect_csrf}, follow_redirects=False)
    assert response.status_code == 303
    with pytest.raises(LookupError):
        app.state.credentials.decrypt_for_adapter(uid, aid, "microsoft")
    assert calls == []


@pytest.mark.parametrize(
    "client_secret", [None, "mock-msal-secret"], ids=["public", "confidential"]
)
def test_real_msal_authorization_and_mock_token_endpoint(monkeypatch, client_secret):
    """Exercise both MSAL clients against a mocked discovery and token endpoint."""
    msal = pytest.importorskip("msal", reason="orchestrator must sync the new MSAL dependency")
    actual_public_application = msal.PublicClientApplication
    actual_confidential_application = msal.ConfidentialClientApplication
    requests = []
    flow = {}

    def handler(request):
        requests.append(request)
        assert request.url.host == "login.microsoftonline.com"
        if request.url.path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json={
                "authorization_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
                "token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                "issuer": "https://login.microsoftonline.com/common/v2.0",
                "jwks_uri": "https://login.microsoftonline.com/common/discovery/v2.0/keys",
            })
        assert request.method == "POST"
        assert request.url.path == "/common/oauth2/v2.0/token"
        form = parse_qs(request.content.decode())
        if client_secret is None:
            assert "client_secret" not in form
        else:
            assert form["client_secret"] == [client_secret]
        assert form["grant_type"] == ["authorization_code"]
        assert form["redirect_uri"] == ["http://localhost:8766/oauth/microsoft/callback"]
        assert form["code_verifier"] == [flow["code_verifier"]]
        assert set(form["scope"][0].split()) == {"Mail.ReadWrite", "User.Read", "offline_access", "openid", "profile"}
        return httpx.Response(200, json={"access_token": "mock-msal-access", "refresh_token": "mock-msal-refresh", "expires_in": 3600, "token_type": "Bearer"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as transport:
        monkeypatch.setattr(
            msal,
            "PublicClientApplication",
            lambda *args, **kwargs: actual_public_application(
                *args, **kwargs, http_client=transport
            ),
        )
        monkeypatch.setattr(
            msal,
            "ConfidentialClientApplication",
            lambda *args, **kwargs: actual_confidential_application(
                *args, **kwargs, http_client=transport
            ),
        )
        flow = onboarding.microsoft_authorization_flow(
            "mock-msal-client", client_secret, "mock-state"
        )
        url = flow["auth_uri"]
        query = parse_qs(urlparse(url).query)
        assert query["state"] == ["mock-state"]
        assert set(query["scope"][0].split()) == {"Mail.ReadWrite", "User.Read", "offline_access", "openid", "profile"}
        assert isinstance(flow.get("code_verifier"), str)
        assert query["code_challenge"]
        result = onboarding.exchange_microsoft_flow(
            "mock-msal-client", client_secret, flow,
            {"state": "mock-state", "code": "mock-code"},
        )
        assert result["refresh_token"] == "mock-msal-refresh"
    assert any(request.method == "POST" for request in requests)
