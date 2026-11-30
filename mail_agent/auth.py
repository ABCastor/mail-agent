"""Separate MCP-bearer and human-only Tailscale authentication scopes."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import time

from starlette.authentication import AuthCredentials, AuthenticationBackend
from starlette.requests import HTTPConnection

from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken

from mail_agent.repository import Repository


SESSION_COOKIE = "mail_agent_session"
# One number owns how long a signed-in browser stays signed in: the token and the cookie
# must agree, or the shorter one silently decides.
SESSION_TTL_SECONDS = 2_592_000  # 30 days


# Thirty days, not twelve hours: this service listens on localhost only, the cookie is signed,
# HttpOnly and SameSite=Lax, and the alternative is the user typing an access token into a
# browser prompt, which is the worse security outcome. Anything able to steal this cookie can
# already read the tokens on the same disk.
def sign_session(user_id: str, key: bytes, *, ttl_seconds: int = SESSION_TTL_SECONDS, now: int | None = None) -> str:
    expires_at = int(time.time() if now is None else now) + ttl_seconds
    payload = f"{user_id}.{expires_at}"
    signature = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"


def verify_session(value: str, key: bytes, *, now: int | None = None) -> str | None:
    try:
        user_id, expiry_text, signature = value.split(".", 2)
        expires_at = int(expiry_text)
    except (ValueError, AttributeError):
        return None
    if expires_at <= int(time.time() if now is None else now):
        return None
    expected = hmac.new(key, f"{user_id}.{expires_at}".encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return None
    return user_id


class MailAgentIdentityBackend(AuthenticationBackend):
    def __init__(
        self,
        repository: Repository,
        *,
        local_login: str | None = None,
        session_key: bytes | None = None,
    ) -> None:
        self.repository = repository
        self.local_login = local_login or os.environ.get("MAIL_AGENT_LOCAL_LOGIN")
        self.session_key = session_key

    def _session_user(self, connection: HTTPConnection):
        if self.session_key is None or connection.headers.get("authorization") is not None:
            return None
        cookie = connection.cookies.get(SESSION_COOKIE)
        if not cookie:
            return None
        user_id = verify_session(cookie, self.session_key)
        if user_id is None or self.repository.user_login(user_id) is None:
            return None
        return AuthCredentials(["human"]), AuthenticatedUser(
            AccessToken(
                token="<verified-and-redacted>",
                client_id=f"mail-agent-user:{user_id}",
                scopes=["human"],
                subject=user_id,
                claims={"iss": "mail-agent"},
            )
        )

    async def authenticate(self, connection: HTTPConnection):
        session = self._session_user(connection)
        if session is not None:
            return session
        login = self.local_login if self.local_login else connection.headers.get("tailscale-user-login")
        if not login:
            return None
        authorization = connection.headers.get("authorization")
        if authorization is None:
            return None
        if authorization.lower().startswith("bearer "):
            user_id = self.repository.authenticate(login, authorization[7:])
            scope = "mcp"
        elif authorization.lower().startswith("basic "):
            try:
                credentials = base64.b64decode(
                    authorization[6:], validate=True
                ).decode("utf-8")
                basic_login, human_token = credentials.split(":", 1)
            except (binascii.Error, UnicodeDecodeError, ValueError):
                return None
            if not self.local_login and basic_login != login:
                return None
            user_id = self.repository.authenticate_human(login, human_token)
            scope = "human"
        else:
            return None
        if user_id is None:
            return None
        user = AuthenticatedUser(
            AccessToken(
                token="<verified-and-redacted>",
                client_id=f"mail-agent-user:{user_id}",
                scopes=[scope],
                subject=user_id,
                claims={"iss": "mail-agent"},
            )
        )
        return AuthCredentials([scope]), user
