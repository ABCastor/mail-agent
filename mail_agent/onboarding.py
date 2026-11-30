"""Human-only Google and Microsoft OAuth onboarding helpers."""

from __future__ import annotations

import os
import urllib.parse
from typing import Any

import httpx

from mail_agent.redaction import register_runtime_secret

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_PROFILE_URL = "https://gmail.googleapis.com/gmail/v1/users/me/profile"
GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke"

GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.modify"
MICROSOFT_AUTHORITY = "https://login.microsoftonline.com/common"
MICROSOFT_REDIRECT_URI = "http://localhost:8766/oauth/microsoft/callback"
MICROSOFT_PROFILE_URL = "https://graph.microsoft.com/v1.0/me"
# MSAL adds its reserved offline_access scope itself; passing it explicitly raises.
MICROSOFT_SCOPES = ("Mail.ReadWrite", "User.Read")


def microsoft_client_credentials_from_env() -> tuple[str, str | None]:
    client_id = os.environ.get("MAIL_AGENT_MICROSOFT_CLIENT_ID")
    client_secret = os.environ.get("MAIL_AGENT_MICROSOFT_CLIENT_SECRET") or None
    if not client_id:
        raise RuntimeError("MAIL_AGENT_MICROSOFT_CLIENT_ID is required")
    return client_id, client_secret


def microsoft_application(client_id: str, client_secret: str | None):
    # Lazy import keeps Gmail deployments usable before Microsoft is configured.
    import msal

    if client_secret is None:
        return msal.PublicClientApplication(client_id, authority=MICROSOFT_AUTHORITY)
    register_runtime_secret(client_secret)
    return msal.ConfidentialClientApplication(
        client_id, client_credential=client_secret, authority=MICROSOFT_AUTHORITY,
    )


def microsoft_authorization_flow(
    client_id: str, client_secret: str | None, state: str
) -> dict[str, Any]:
    flow = microsoft_application(client_id, client_secret).initiate_auth_code_flow(
        list(MICROSOFT_SCOPES),
        state=state,
        redirect_uri=MICROSOFT_REDIRECT_URI,
        prompt="select_account",
    )
    if flow.get("state") != state or not isinstance(flow.get("auth_uri"), str):
        raise OnboardingError("Microsoft did not create a valid authorization flow")
    for name in ("code_verifier", "nonce"):
        if isinstance(flow.get(name), str):
            register_runtime_secret(flow[name])
    return flow


def exchange_microsoft_flow(
    client_id: str,
    client_secret: str | None,
    flow: dict[str, Any],
    authorization_response: dict[str, str],
) -> dict[str, Any]:
    code = authorization_response.get("code")
    if isinstance(code, str):
        register_runtime_secret(code)
    return microsoft_application(client_id, client_secret).acquire_token_by_auth_code_flow(
        flow, authorization_response, scopes=list(MICROSOFT_SCOPES)
    )


def microsoft_connection_error(client_id: str, error: str, description: str = "") -> str:
    """Provider error text is classified, never reflected into a response or log."""
    detail = f"{error} {description}".casefold()
    if any(
        marker in detail
        for marker in (
            "aadsts65001",
            "aadsts90094",
            "admin consent required",
            "admin approval required",
        )
    ):
        return (
            "Your organisation has not approved this mailbox connection. Ask its Microsoft 365 "
            f"administrator to approve app client ID {client_id} with the delegated permissions "
            "Mail.ReadWrite and User.Read. Mail.ReadWrite lets the app manage mail and drafts; "
            "User.Read identifies the mailbox. Then connect again. Nothing was saved."
        )
    return "Microsoft did not complete the mailbox connection. Return to the connect button and try again. Nothing was saved."


async def fetch_microsoft_profile_email(client: httpx.AsyncClient, access_token: str) -> str:
    response = await client.get(
        MICROSOFT_PROFILE_URL,
        params={"$select": "mail,userPrincipalName"},
        headers={"Authorization": f"Bearer {access_token}", "Prefer": 'IdType="ImmutableId"'},
    )
    if response.status_code != 200:
        raise OnboardingError("Microsoft mailbox address could not be read")
    data = response.json()
    address = data.get("mail") or data.get("userPrincipalName")
    if not isinstance(address, str) or not address.strip():
        raise OnboardingError("Microsoft mailbox address was missing")
    return address


class OnboardingError(RuntimeError):
    pass


def default_redirect_uri(port: int = 8766) -> str:
    uri = os.environ.get("MAIL_AGENT_OAUTH_REDIRECT_URI")
    if uri:
        return uri
    local_login = os.environ.get("MAIL_AGENT_LOCAL_LOGIN")
    if local_login is not None:
        return f"http://127.0.0.1:{port}/oauth/gmail/callback"
    raise RuntimeError("MAIL_AGENT_OAUTH_REDIRECT_URI is required when local mode is not active")


def google_client_credentials_from_env() -> tuple[str, str]:
    client_id = os.environ.get("MAIL_AGENT_GOOGLE_CLIENT_ID")
    client_secret = os.environ.get("MAIL_AGENT_GOOGLE_CLIENT_SECRET")
    if not client_id or not client_secret:
        raise RuntimeError("MAIL_AGENT_GOOGLE_CLIENT_ID and MAIL_AGENT_GOOGLE_CLIENT_SECRET are required")
    return client_id, client_secret


def build_authorization_url(
    client_id: str,
    redirect_uri: str,
    state: str,
    *,
    scope: str = GMAIL_SCOPE,
) -> str:
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": scope,
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
    }
    return f"{GOOGLE_AUTH_URL}?{urllib.parse.urlencode(params)}"


async def exchange_code(
    client: httpx.AsyncClient,
    client_id: str,
    client_secret: str,
    code: str,
    redirect_uri: str,
) -> dict[str, Any]:
    response = await client.post(
        GOOGLE_TOKEN_URL,
        data={
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        },
    )
    if response.status_code != 200:
        raise OnboardingError(f"Google token exchange failed with status {response.status_code}: {response.text}")
    data = response.json()
    refresh_token = data.get("refresh_token")
    if not refresh_token:
        raise OnboardingError(
            "Google reused a prior grant without issuing a refresh token. "
            "Remove this app from your Google Account permissions page (https://myaccount.google.com/permissions) and try again."
        )
    return data


async def fetch_profile_email(
    client: httpx.AsyncClient,
    access_token: str,
) -> str:
    response = await client.get(
        GOOGLE_PROFILE_URL,
        headers={"Authorization": f"Bearer {access_token}"},
    )
    if response.status_code != 200:
        raise OnboardingError(f"Google profile read failed with status {response.status_code}: {response.text}")
    data = response.json()
    email = data.get("emailAddress")
    if not email:
        raise OnboardingError("Could not determine mailbox address from Google profile response")
    return str(email)


async def revoke_token(
    client: httpx.AsyncClient,
    token: str,
) -> bool:
    try:
        response = await client.post(
            GOOGLE_REVOKE_URL,
            data={"token": token},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        return response.status_code == 200
    except Exception:
        return False
