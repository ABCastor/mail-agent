"""AES-256-GCM credential blobs with identity-bound associated data."""

from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from mail_agent.database import Database


MASTER_KEY_ENV = "MAIL_AGENT_MASTER_KEY"
NEW_MASTER_KEY_ENV = "MAIL_AGENT_NEW_MASTER_KEY"


def _decode_key(value: str) -> bytes:
    try:
        key = base64.urlsafe_b64decode(value.encode("ascii"))
    except Exception as error:
        raise ValueError("master key is not valid base64") from error
    if len(key) != 32:
        raise ValueError("master key must decode to 32 bytes")
    return key


def master_key_from_env() -> bytes:
    return key_from_env(MASTER_KEY_ENV)


def key_from_env(name: str) -> bytes:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"{name} is required")
    return _decode_key(value)


def _aad(user_id: str, account_id: str, provider: str) -> bytes:
    return json.dumps([user_id, account_id, provider], separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class EncryptedCredential:
    nonce: bytes
    ciphertext: bytes


class CredentialCipher:
    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("AES-256-GCM requires a 32-byte key")
        self._key = key

    @classmethod
    def from_env(cls) -> CredentialCipher:
        return cls(master_key_from_env())

    def encrypt(self, plaintext: bytes, user_id: str, account_id: str, provider: str) -> EncryptedCredential:
        nonce = os.urandom(12)
        return EncryptedCredential(
            nonce,
            AESGCM(self._key).encrypt(nonce, plaintext, _aad(user_id, account_id, provider)),
        )

    def decrypt(
        self, value: EncryptedCredential, user_id: str, account_id: str, provider: str
    ) -> bytes:
        return AESGCM(self._key).decrypt(
            value.nonce, value.ciphertext, _aad(user_id, account_id, provider)
        )


class CredentialStore:
    def __init__(self, database: Database, cipher: CredentialCipher) -> None:
        self.database = database
        self._cipher = cipher

    def put(self, secret: str, user_id: str, account_id: str, provider: str) -> None:
        value = self._cipher.encrypt(secret.encode("utf-8"), user_id, account_id, provider)
        with self.database.connect() as connection:
            connection.execute(
                "INSERT INTO credentials (user_id, account_id, provider, nonce, ciphertext, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(user_id, account_id, provider) DO UPDATE SET "
                "nonce = excluded.nonce, ciphertext = excluded.ciphertext, updated_at = excluded.updated_at",
                (user_id, account_id, provider, value.nonce, value.ciphertext, int(time.time())),
            )

    def put_and_enable_existing_account(
        self, secret: str, user_id: str, account_id: str, provider: str
    ) -> None:
        """Replace a credential and enable its existing account atomically."""
        value = self._cipher.encrypt(secret.encode("utf-8"), user_id, account_id, provider)
        with self.database.connect() as connection:
            connection.execute(
                "INSERT INTO credentials (user_id, account_id, provider, nonce, ciphertext, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(user_id, account_id, provider) DO UPDATE SET "
                "nonce = excluded.nonce, ciphertext = excluded.ciphertext, updated_at = excluded.updated_at",
                (user_id, account_id, provider, value.nonce, value.ciphertext, int(time.time())),
            )
            updated = connection.execute(
                "UPDATE accounts SET enabled = 1 WHERE id = ? AND user_id = ? AND provider = ?",
                (account_id, user_id, provider),
            )
            if updated.rowcount != 1:
                raise LookupError("account not found")

    def decrypt_for_adapter(self, user_id: str, account_id: str, provider: str) -> str:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT nonce, ciphertext FROM credentials "
                "WHERE user_id = ? AND account_id = ? AND provider = ?",
                (user_id, account_id, provider),
            ).fetchone()
        if row is None:
            raise LookupError("credential not found")
        plaintext = self._cipher.decrypt(
            EncryptedCredential(row["nonce"], row["ciphertext"]), user_id, account_id, provider
        )
        return plaintext.decode("utf-8")

    def delete(self, user_id: str, account_id: str, provider: str) -> None:
        with self.database.connect() as connection:
            connection.execute(
                "DELETE FROM credentials WHERE user_id = ? AND account_id = ? AND provider = ?",
                (user_id, account_id, provider),
            )

    def rotate(self, new_key: bytes) -> None:
        replacement = CredentialCipher(new_key)
        with self.database.connect() as connection:
            rows = connection.execute(
                "SELECT user_id, account_id, provider, nonce, ciphertext FROM credentials"
            ).fetchall()
            updates: list[tuple[bytes, bytes, int, str, str, str]] = []
            for row in rows:
                plaintext = self._cipher.decrypt(
                    EncryptedCredential(row["nonce"], row["ciphertext"]),
                    row["user_id"],
                    row["account_id"],
                    row["provider"],
                )
                encrypted = replacement.encrypt(
                    plaintext, row["user_id"], row["account_id"], row["provider"]
                )
                updates.append(
                    (
                        encrypted.nonce,
                        encrypted.ciphertext,
                        int(time.time()),
                        row["user_id"],
                        row["account_id"],
                        row["provider"],
                    )
                )
            connection.executemany(
                "UPDATE credentials SET nonce = ?, ciphertext = ?, updated_at = ? "
                "WHERE user_id = ? AND account_id = ? AND provider = ?",
                updates,
            )
        self._cipher = replacement
