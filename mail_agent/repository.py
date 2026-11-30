"""Ownership-scoped persistence. Foreign identifiers deliberately look missing."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
import unicodedata
import uuid
from dataclasses import dataclass
from typing import Any

from mail_agent.database import Database


class NotFoundError(LookupError):
    pass


@dataclass(frozen=True)
class UserSummary:
    id: str
    login: str
    created_at: int


@dataclass(frozen=True)
class AccountRecord:
    id: str
    user_id: str
    provider: str
    address: str
    display_name: str
    enabled: bool
    created_at: int
    position: int = 0
    label: str = ""


@dataclass(frozen=True)
class Account:
    id: str
    user_id: str
    provider: str
    address: str
    display_name: str
    position: int = 0
    label: str = ""


@dataclass(frozen=True)
class MutationEvent:
    receipt_id: str
    user_id: str
    account_id: str
    action: str
    resource_id: str
    request_nonce: str
    before: dict[str, Any]
    after: dict[str, Any]
    status: str
    reversible: bool


@dataclass(frozen=True)
class OutboundNotification:
    notification_id: str
    receipt_id: str
    user_id: str
    account_id: str
    action: str
    resolved_recipients: tuple[str, ...]
    autonomous: bool
    status: str


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# Every list of one user's mailboxes follows the user's order of importance.
ACCOUNT_COLUMNS = "id, user_id, provider, address, display_name, enabled, created_at, position, label"
ACCOUNT_ORDER = "ORDER BY position, created_at, id"
LABEL_MAX_LENGTH = 40


def _account(row: Any) -> Account:
    return Account(
        id=str(row["id"]),
        user_id=str(row["user_id"]),
        provider=str(row["provider"]),
        address=str(row["address"]),
        display_name=str(row["display_name"]),
        position=int(row["position"]),
        label=str(row["label"]),
    )


def _account_record(row: Any) -> AccountRecord:
    return AccountRecord(
        id=str(row["id"]),
        user_id=str(row["user_id"]),
        provider=str(row["provider"]),
        address=str(row["address"]),
        display_name=str(row["display_name"]),
        enabled=bool(row["enabled"]),
        created_at=int(row["created_at"]),
        position=int(row["position"]),
        label=str(row["label"]),
    )


class Repository:
    def __init__(self, database: Database) -> None:
        self.database = database

    def create_user(
        self,
        login: str,
        access_token: str,
        human_token: str,
        *,
        user_id: str | None = None,
    ) -> str:
        if secrets.compare_digest(access_token, human_token):
            raise ValueError("MCP and human tokens must be distinct")
        if len(human_token.encode("utf-8")) < 32:
            raise ValueError("human token must contain at least 32 bytes")
        identifier = user_id or uuid.uuid4().hex
        with self.database.connect() as connection:
            connection.execute(
                "INSERT INTO users "
                "(id, tailscale_login, access_token_digest, human_token_digest, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    identifier,
                    login,
                    token_digest(access_token),
                    token_digest(human_token),
                    int(time.time()),
                ),
            )
        return identifier

    def authenticate(self, login: str, access_token: str) -> str | None:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT id, access_token_digest FROM users WHERE tailscale_login = ?", (login,)
            ).fetchone()
        if row is None or not secrets.compare_digest(row["access_token_digest"], token_digest(access_token)):
            return None
        return str(row["id"])

    def authenticate_human(self, login: str, human_token: str) -> str | None:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT id, human_token_digest FROM users WHERE tailscale_login = ?", (login,)
            ).fetchone()
        if (
            row is None
            or row["human_token_digest"] is None
            or not secrets.compare_digest(
                str(row["human_token_digest"]), token_digest(human_token)
            )
        ):
            return None
        return str(row["id"])

    def user_login(self, user_id: str) -> str | None:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT tailscale_login FROM users WHERE id = ?", (user_id,)
            ).fetchone()
        return None if row is None else str(row["tailscale_login"])

    def list_users(self) -> list[UserSummary]:
        with self.database.connect() as connection:
            rows = connection.execute(
                "SELECT id, tailscale_login, created_at FROM users ORDER BY created_at, id"
            ).fetchall()
        return [
            UserSummary(
                id=str(row["id"]),
                login=str(row["tailscale_login"]),
                created_at=int(row["created_at"]),
            )
            for row in rows
        ]

    def rotate_user_tokens(
        self,
        login: str,
        access_token: str,
        human_token: str,
    ) -> None:
        if secrets.compare_digest(access_token, human_token):
            raise ValueError("MCP and human tokens must be distinct")
        if len(human_token.encode("utf-8")) < 32:
            raise ValueError("human token must contain at least 32 bytes")
        with self.database.connect() as connection:
            updated = connection.execute(
                "UPDATE users SET access_token_digest = ?, human_token_digest = ? "
                "WHERE tailscale_login = ?",
                (token_digest(access_token), token_digest(human_token), login),
            )
            if updated.rowcount == 0:
                raise NotFoundError("user not found")

    def create_account(
        self,
        user_id: str,
        provider: str,
        address: str,
        display_name: str,
        *,
        account_id: str | None = None,
    ) -> str:
        with self.database.connect() as connection:
            existing = connection.execute(
                "SELECT id FROM accounts WHERE user_id = ? AND provider = ? AND address = ?",
                (user_id, provider, address),
            ).fetchone()
            if existing is not None:
                existing_id = str(existing["id"])
                connection.execute(
                    "UPDATE accounts SET enabled = 1, display_name = ? WHERE id = ? AND user_id = ?",
                    (display_name, existing_id, user_id),
                )
                return existing_id
            identifier = account_id or uuid.uuid4().hex
            # A new mailbox joins at the end of the user's order; a reconnect above keeps its place.
            connection.execute(
                "INSERT INTO accounts "
                "(id, user_id, provider, address, display_name, created_at, position) "
                "VALUES (?, ?, ?, ?, ?, ?, "
                "(SELECT COALESCE(MAX(position), 0) + 1 FROM accounts WHERE user_id = ?))",
                (identifier, user_id, provider, address, display_name, int(time.time()), user_id),
            )
            return identifier

    def list_accounts(self, user_id: str) -> list[Account]:
        with self.database.connect() as connection:
            rows = connection.execute(
                f"SELECT {ACCOUNT_COLUMNS} FROM accounts "
                f"WHERE user_id = ? AND enabled = 1 {ACCOUNT_ORDER}",
                (user_id,),
            ).fetchall()
        return [_account(row) for row in rows]

    def list_user_accounts(self, user_id: str) -> list[AccountRecord]:
        with self.database.connect() as connection:
            rows = connection.execute(
                f"SELECT {ACCOUNT_COLUMNS} FROM accounts WHERE user_id = ? {ACCOUNT_ORDER}",
                (user_id,),
            ).fetchall()
        return [_account_record(row) for row in rows]

    def find_account(self, user_id: str, provider: str, address: str) -> AccountRecord | None:
        with self.database.connect() as connection:
            row = connection.execute(
                f"SELECT {ACCOUNT_COLUMNS} FROM accounts "
                "WHERE user_id = ? AND provider = ? AND address = ?",
                (user_id, provider, address),
            ).fetchone()
        return None if row is None else _account_record(row)

    def set_account_order(self, user_id: str, account_ids: list[str]) -> None:
        """The named mailboxes take positions 1..n in the given order; every other mailbox of
        this user, connected or not, follows in its current relative order. All or nothing."""
        if len(set(account_ids)) != len(account_ids):
            raise ValueError("A mailbox is named more than once.")
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = [
                str(row["id"])
                for row in connection.execute(
                    f"SELECT id FROM accounts WHERE user_id = ? {ACCOUNT_ORDER}", (user_id,)
                )
            ]
            if any(account_id not in current for account_id in account_ids):
                raise NotFoundError("account not found")
            ordered = list(account_ids) + [
                account_id for account_id in current if account_id not in account_ids
            ]
            connection.executemany(
                "UPDATE accounts SET position = ? WHERE id = ? AND user_id = ?",
                [(index, account_id, user_id) for index, account_id in enumerate(ordered, start=1)],
            )

    def set_account_label(self, user_id: str, account_id: str, label: str) -> None:
        """The owner's own short name for a mailbox, e.g. "main" or "second". Empty clears it."""
        label = label.strip()
        if len(label) > LABEL_MAX_LENGTH:
            raise ValueError(f"A label can be at most {LABEL_MAX_LENGTH} characters.")
        if any(unicodedata.category(character) == "Cc" for character in label):
            raise ValueError("A label cannot contain control characters such as tabs or line breaks.")
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            owned = connection.execute(
                "SELECT 1 FROM accounts WHERE id = ? AND user_id = ?", (account_id, user_id)
            ).fetchone()
            if owned is None:
                raise NotFoundError("account not found")
            if label:
                for row in connection.execute(
                    "SELECT address, label FROM accounts WHERE user_id = ? AND id != ? AND label != ''",
                    (user_id, account_id),
                ):
                    if str(row["label"]).casefold() == label.casefold():
                        raise ValueError(
                            f'The label "{row["label"]}" is already used by {row["address"]}. '
                            "Clear it there first, or pick another label."
                        )
            connection.execute(
                "UPDATE accounts SET label = ? WHERE id = ? AND user_id = ?",
                (label, account_id, user_id),
            )

    def enable_account(self, user_id: str, account_id: str) -> None:
        with self.database.connect() as connection:
            updated = connection.execute(
                "UPDATE accounts SET enabled = 1 WHERE id = ? AND user_id = ?",
                (account_id, user_id),
            )
            if updated.rowcount == 0:
                raise NotFoundError("account not found")

    def account(self, user_id: str, account_id: str) -> Account:
        with self.database.connect() as connection:
            row = connection.execute(
                f"SELECT {ACCOUNT_COLUMNS} FROM accounts "
                "WHERE id = ? AND user_id = ? AND enabled = 1",
                (account_id, user_id),
            ).fetchone()
        if row is None:
            raise NotFoundError("account not found")
        return _account(row)

    def get_account_record(self, user_id: str, account_id: str) -> AccountRecord:
        with self.database.connect() as connection:
            row = connection.execute(
                f"SELECT {ACCOUNT_COLUMNS} FROM accounts WHERE id = ? AND user_id = ?",
                (account_id, user_id),
            ).fetchone()
        if row is None:
            raise NotFoundError("account not found")
        return _account_record(row)

    def disconnect_account(self, user_id: str, account_id: str) -> None:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT id FROM accounts WHERE id = ? AND user_id = ?",
                (account_id, user_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("account not found")
            connection.execute(
                "UPDATE accounts SET enabled = 0 WHERE id = ? AND user_id = ?",
                (account_id, user_id),
            )
            connection.execute(
                "DELETE FROM credentials WHERE account_id = ? AND user_id = ?",
                (account_id, user_id),
            )

    def delete_account(self, user_id: str, account_id: str) -> None:
        with self.database.connect() as connection:
            connection.execute(
                "DELETE FROM accounts WHERE id = ? AND user_id = ?",
                (account_id, user_id),
            )

    def prior_event(
        self, user_id: str, account_id: str, action: str, resource_id: str, request_nonce: str
    ) -> MutationEvent | None:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM mutation_events WHERE user_id = ? AND account_id = ? AND action = ? "
                "AND resource_id = ? AND request_nonce = ?",
                (user_id, account_id, action, resource_id, request_nonce),
            ).fetchone()
        return self._event(row) if row else None

    def event_for_nonce(
        self, user_id: str, account_id: str, action: str, request_nonce: str
    ) -> MutationEvent | None:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM mutation_events WHERE user_id = ? AND account_id = ? "
                "AND action = ? AND request_nonce = ? ORDER BY created_at LIMIT 1",
                (user_id, account_id, action, request_nonce),
            ).fetchone()
        return self._event(row) if row else None

    def event_for_resource(
        self, user_id: str, account_id: str, action: str, resource_id: str
    ) -> MutationEvent | None:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM mutation_events WHERE user_id = ? AND account_id = ? "
                "AND action = ? AND resource_id = ? ORDER BY created_at LIMIT 1",
                (user_id, account_id, action, resource_id),
            ).fetchone()
        return self._event(row) if row else None

    def record_seen_recipient(
        self, user_id: str, account_id: str, canonical_address: str, *, now: int | None = None
    ) -> None:
        current = int(time.time() if now is None else now)
        with self.database.connect() as connection:
            owned = connection.execute(
                "SELECT 1 FROM accounts WHERE id = ? AND user_id = ? AND enabled = 1",
                (account_id, user_id),
            ).fetchone()
            if owned is None:
                raise NotFoundError("account not found")
            connection.execute(
                "INSERT OR IGNORE INTO recipient_allowlist "
                "(user_id, account_id, canonical_address, created_at) VALUES (?, ?, ?, ?)",
                (user_id, account_id, canonical_address, current),
            )

    def recipient_seen_before(
        self, user_id: str, account_id: str, canonical_address: str
    ) -> bool:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT 1 FROM recipient_allowlist WHERE user_id = ? AND account_id = ? "
                "AND canonical_address = ?",
                (user_id, account_id, canonical_address),
            ).fetchone()
        return row is not None

    def reserve_send_event(
        self,
        user_id: str,
        account_id: str,
        action: str,
        resource_id: str,
        request_nonce: str,
        before: dict[str, Any],
        resolved_recipients: tuple[str, ...],
        now: int | None = None,
    ) -> tuple[MutationEvent | None, bool]:
        """Atomically reserve the receipt and notification before approved send HTTP."""
        current = int(time.time() if now is None else now)
        receipt_id = uuid.uuid4().hex
        notification_id = uuid.uuid4().hex
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT * FROM mutation_events WHERE user_id = ? AND account_id = ? "
                "AND action = ? AND request_nonce = ? ORDER BY created_at LIMIT 1",
                (user_id, account_id, action, request_nonce),
            ).fetchone()
            if existing is not None:
                return self._event(existing), False
            if action == "send_draft":
                existing_draft = connection.execute(
                    "SELECT * FROM mutation_events WHERE user_id = ? AND account_id = ? "
                    "AND action = 'send_draft' AND resource_id = ? ORDER BY created_at LIMIT 1",
                    (user_id, account_id, resource_id),
                ).fetchone()
                if existing_draft is not None:
                    return self._event(existing_draft), False
            connection.execute(
                "INSERT INTO mutation_events "
                "(receipt_id, user_id, account_id, action, resource_id, request_nonce, before_state, "
                "after_state, status, reversible, compensates_receipt_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, '{}', 'pending', 0, NULL, ?)",
                (
                    receipt_id,
                    user_id,
                    account_id,
                    action,
                    resource_id,
                    request_nonce,
                    json.dumps(before, separators=(",", ":"), sort_keys=True),
                    current,
                ),
            )
            connection.execute(
                "INSERT INTO outbound_notifications "
                "(notification_id, receipt_id, user_id, account_id, action, "
                "resolved_recipients_json, autonomous, status, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)",
                (
                    notification_id,
                    receipt_id,
                    user_id,
                    account_id,
                    action,
                    json.dumps(resolved_recipients),
                    0,
                    current,
                    current,
                ),
            )
            row = connection.execute(
                "SELECT * FROM mutation_events WHERE receipt_id = ?", (receipt_id,)
            ).fetchone()
        return self._event(row), True

    def complete_send_event(
        self, receipt_id: str, after: dict[str, Any], *, now: int | None = None
    ) -> MutationEvent:
        current = int(time.time() if now is None else now)
        serialized = json.dumps(after, separators=(",", ":"), sort_keys=True)
        with self.database.connect() as connection:
            updated = connection.execute(
                "UPDATE mutation_events SET after_state = ?, status = 'complete' "
                "WHERE receipt_id = ? AND status = 'pending'",
                (serialized, receipt_id),
            )
            if updated.rowcount != 1:
                raise RuntimeError("send reservation is not pending")
            event = connection.execute(
                "SELECT user_id, account_id, before_state FROM mutation_events "
                "WHERE receipt_id = ?",
                (receipt_id,),
            ).fetchone()
            if event is None:
                raise RuntimeError("send reservation is missing")
            before = json.loads(str(event["before_state"]))
            for recipient in before.get("resolved_recipients", []):
                connection.execute(
                    "INSERT OR IGNORE INTO recipient_allowlist "
                    "(user_id, account_id, canonical_address, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (
                        str(event["user_id"]),
                        str(event["account_id"]),
                        str(recipient),
                        current,
                    ),
                )
            notification = connection.execute(
                "UPDATE outbound_notifications SET status = 'delivered', updated_at = ? "
                "WHERE receipt_id = ? AND status = 'pending'",
                (current, receipt_id),
            )
            if notification.rowcount != 1:
                raise RuntimeError("send notification reservation is missing")
            row = connection.execute(
                "SELECT * FROM mutation_events WHERE receipt_id = ?", (receipt_id,)
            ).fetchone()
        return self._event(row)

    def mark_send_uncertain(self, receipt_id: str, *, now: int | None = None) -> None:
        current = int(time.time() if now is None else now)
        with self.database.connect() as connection:
            connection.execute(
                "UPDATE outbound_notifications SET status = 'uncertain', updated_at = ? "
                "WHERE receipt_id = ? AND status = 'pending'",
                (current, receipt_id),
            )

    def notification_for_receipt(self, receipt_id: str) -> OutboundNotification:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM outbound_notifications WHERE receipt_id = ?", (receipt_id,)
            ).fetchone()
        if row is None:
            raise NotFoundError("notification not found")
        return self._notification(row)

    def reserve_event(
        self,
        user_id: str,
        account_id: str,
        action: str,
        resource_id: str,
        request_nonce: str,
        before: dict[str, Any],
        *,
        reversible: bool = True,
        compensates_receipt_id: str | None = None,
    ) -> tuple[MutationEvent, bool]:
        receipt_id = uuid.uuid4().hex
        try:
            with self.database.connect() as connection:
                connection.execute(
                    "INSERT INTO mutation_events "
                    "(receipt_id, user_id, account_id, action, resource_id, request_nonce, before_state, "
                    "after_state, status, reversible, compensates_receipt_id, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, '{}', 'pending', ?, ?, ?)",
                    (
                        receipt_id,
                        user_id,
                        account_id,
                        action,
                        resource_id,
                        request_nonce,
                        json.dumps(before, separators=(",", ":"), sort_keys=True),
                        int(reversible),
                        compensates_receipt_id,
                        int(time.time()),
                    ),
                )
        except sqlite3.IntegrityError:
            existing = self.prior_event(user_id, account_id, action, resource_id, request_nonce)
            if existing is None:
                raise
            return existing, False
        return (
            MutationEvent(
                receipt_id,
                user_id,
                account_id,
                action,
                resource_id,
                request_nonce,
                before,
                {},
                "pending",
                reversible,
            ),
            True,
        )

    def complete_event(
        self, receipt_id: str, after: dict[str, Any], *, reversible: bool | None = None
    ) -> MutationEvent:
        serialized = json.dumps(after, separators=(",", ":"), sort_keys=True)
        with self.database.connect() as connection:
            if reversible is None:
                updated = connection.execute(
                    "UPDATE mutation_events SET after_state = ?, status = 'complete' "
                    "WHERE receipt_id = ? AND status = 'pending'",
                    (serialized, receipt_id),
                )
            else:
                updated = connection.execute(
                    "UPDATE mutation_events SET after_state = ?, status = 'complete', reversible = ? "
                    "WHERE receipt_id = ? AND status = 'pending'",
                    (serialized, int(reversible), receipt_id),
                )
            if updated.rowcount != 1:
                raise RuntimeError("mutation reservation is not pending")
            row = connection.execute(
                "SELECT * FROM mutation_events WHERE receipt_id = ?", (receipt_id,)
            ).fetchone()
        return self._event(row)

    def event(self, user_id: str, receipt_id: str) -> MutationEvent:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM mutation_events WHERE receipt_id = ? AND user_id = ?",
                (receipt_id, user_id),
            ).fetchone()
        if row is None:
            raise NotFoundError("receipt not found")
        return self._event(row)

    def has_compensation(self, user_id: str, receipt_id: str) -> bool:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT 1 FROM mutation_events WHERE user_id = ? AND compensates_receipt_id = ?",
                (user_id, receipt_id),
            ).fetchone()
        return row is not None

    @staticmethod
    def _event(row: Any) -> MutationEvent:
        return MutationEvent(
            receipt_id=str(row["receipt_id"]),
            user_id=str(row["user_id"]),
            account_id=str(row["account_id"]),
            action=str(row["action"]),
            resource_id=str(row["resource_id"]),
            request_nonce=str(row["request_nonce"]),
            before=json.loads(row["before_state"]),
            after=json.loads(row["after_state"]),
            status=str(row["status"]),
            reversible=bool(row["reversible"]),
        )

    @staticmethod
    def _notification(row: Any) -> OutboundNotification:
        return OutboundNotification(
            notification_id=str(row["notification_id"]),
            receipt_id=str(row["receipt_id"]),
            user_id=str(row["user_id"]),
            account_id=str(row["account_id"]),
            action=str(row["action"]),
            resolved_recipients=tuple(json.loads(row["resolved_recipients_json"])),
            autonomous=bool(row["autonomous"]),
            status=str(row["status"]),
        )
