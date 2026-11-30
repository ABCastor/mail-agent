"""Short-lived, single-use, identity-bound OAuth state."""

from __future__ import annotations

import hashlib
import secrets
import time

from mail_agent.database import Database


class OAuthStateError(ValueError):
    pass


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class OAuthStateStore:
    def __init__(self, database: Database) -> None:
        self.database = database

    def issue(
        self, user_id: str, provider: str, *, ttl_seconds: int = 600, now: int | None = None
    ) -> str:
        current = int(time.time() if now is None else now)
        raw = secrets.token_urlsafe(32)
        with self.database.connect() as connection:
            connection.execute(
                "INSERT INTO oauth_state (state_digest, user_id, provider, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (_digest(raw), user_id, provider, current + ttl_seconds),
            )
        return raw

    def consume(
        self, raw: str, user_id: str, provider: str, *, now: int | None = None
    ) -> None:
        current = int(time.time() if now is None else now)
        digest = _digest(raw)
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT user_id, provider, expires_at, used_at FROM oauth_state WHERE state_digest = ?",
                (digest,),
            ).fetchone()
            if row is None:
                raise OAuthStateError("unknown state")
            if row["user_id"] != user_id:
                raise OAuthStateError("state belongs to another user")
            if row["provider"] != provider:
                raise OAuthStateError("state belongs to another provider")
            if row["expires_at"] <= current:
                raise OAuthStateError("state expired")
            if row["used_at"] is not None:
                raise OAuthStateError("state already used")
            updated = connection.execute(
                "UPDATE oauth_state SET used_at = ? WHERE state_digest = ? AND used_at IS NULL",
                (current, digest),
            )
            if updated.rowcount != 1:
                raise OAuthStateError("state already used")


    def redeem(self, raw: str, provider: str, *, now: int | None = None) -> str:
        """Consume a token and return the user it was minted for.

        For sign-in links only: the caller is not authenticated yet, so the token itself
        is the credential. Same single-use, expiry and provider binding as consume().
        """
        current = int(time.time() if now is None else now)
        digest = _digest(raw)
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT user_id, provider, expires_at, used_at FROM oauth_state WHERE state_digest = ?",
                (digest,),
            ).fetchone()
            if row is None:
                raise OAuthStateError("unknown state")
            if row["provider"] != provider:
                raise OAuthStateError("state belongs to another provider")
            if row["expires_at"] <= current:
                raise OAuthStateError("state expired")
            if row["used_at"] is not None:
                raise OAuthStateError("state already used")
            updated = connection.execute(
                "UPDATE oauth_state SET used_at = ? WHERE state_digest = ? AND used_at IS NULL",
                (current, digest),
            )
            if updated.rowcount != 1:
                raise OAuthStateError("state already used")
            return str(row["user_id"])
