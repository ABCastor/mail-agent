"""One-use human approval tokens that never cross the MCP boundary."""

from __future__ import annotations

from collections.abc import Callable

import hashlib
import json
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from mail_agent.actions import SEND_ACTIONS, Action
from mail_agent.database import Database


class ApprovalError(PermissionError):
    pass


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ApprovalDisplay:
    resolved_recipients: tuple[str, ...]
    subject: str
    body: str
    recipient_not_seen_before: bool
    attachments: tuple[Any, ...] = ()

    @property
    def digest(self) -> str:
        data: dict[str, Any] = {
            "resolved_recipients": self.resolved_recipients,
            "subject": self.subject,
            "body": self.body,
            "recipient_not_seen_before": self.recipient_not_seen_before,
        }
        if self.attachments:
            data["attachments"] = [
                {
                    "filename": getattr(att, "filename", att.get("filename") if isinstance(att, dict) else str(att)),
                    "size": getattr(att, "size", att.get("size") if isinstance(att, dict) else 0),
                    "sha256": getattr(att, "sha256", att.get("sha256") if isinstance(att, dict) else ""),
                }
                for att in self.attachments
            ]
        canonical = json.dumps(
            data,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class PendingApproval:
    approval_id: str
    user_id: str
    account_id: str
    action: Action
    resource: str
    display_resource: str
    nonce: str
    resolved_recipients: tuple[str, ...]
    display_subject: str | None
    display_body: str | None
    display_digest: str | None
    recipient_not_seen_before: bool | None
    expires_at: int
    needs_notification: bool = field(default=False, compare=False, repr=False)
    can_decide: bool = field(default=True, compare=False, repr=False)


class ApprovalStore:
    def __init__(self, database: Database, *, notifier: "Callable[[PendingApproval, str], None] | None" = None) -> None:
        # Called once per NEW pending request (never for a re-request on the same nonce). Failures
        # inside it are swallowed: a notification is a courtesy, the approval page is the truth.
        self.notifier = notifier
        self.database = database

    def mint(
        self,
        user_id: str,
        account_id: str,
        action: Action,
        resource: str,
        nonce: str,
        *,
        ttl_seconds: int = 300,
        now: int | None = None,
        display_resource: str | None = None,
        resolved_recipients: tuple[str, ...] = (),
    ) -> str:
        if action in SEND_ACTIONS:
            raise ApprovalError("send approvals require an exact display binding")
        current = int(time.time() if now is None else now)
        raw = secrets.token_urlsafe(32)
        approval_id = uuid.uuid4().hex
        with self.database.connect() as connection:
            existing = connection.execute(
                "SELECT resource, approved_at, rejected_at, consumed_at FROM approval_tokens "
                "WHERE user_id = ? AND account_id = ? AND action = ? AND nonce = ?",
                (user_id, account_id, action.value, nonce),
            ).fetchone()
            if existing is not None:
                if str(existing["resource"]) != resource:
                    raise ApprovalError("human confirmation nonce is bound to another intent")
                if any(
                    existing[column] is not None
                    for column in ("approved_at", "rejected_at", "consumed_at")
                ):
                    raise ApprovalError("approval already used")
                connection.execute(
                    "UPDATE approval_tokens SET token_digest = ? WHERE user_id = ? "
                    "AND account_id = ? AND action = ? AND nonce = ?",
                    (_digest(raw), user_id, account_id, action.value, nonce),
                )
                return raw
            connection.execute(
                "INSERT INTO approval_tokens "
                "(token_digest, approval_id, user_id, account_id, action, resource, "
                "display_resource, resolved_recipients_json, nonce, expires_at, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    _digest(raw),
                    approval_id,
                    user_id,
                    account_id,
                    action.value,
                    resource,
                    display_resource or resource,
                    json.dumps(resolved_recipients),
                    nonce,
                    current + ttl_seconds,
                    current,
                ),
            )
        return raw

    def request(
        self,
        user_id: str,
        account_id: str,
        action: Action,
        resource: str,
        nonce: str,
        *,
        display_resource: str,
        resolved_recipients: tuple[str, ...] = (),
        display: ApprovalDisplay | None = None,
        ttl_seconds: int = 300,
        now: int | None = None,
        notify: bool = True,
    ) -> PendingApproval:
        current = int(time.time() if now is None else now)
        if action in SEND_ACTIONS and (
            display is None or len(resolved_recipients) != 1
        ):
            raise ApprovalError("send approvals require an exact display binding")
        if display is not None and resolved_recipients != display.resolved_recipients:
            raise ApprovalError("approval display recipients do not match resolved recipients")
        display_digest = display.digest if display is not None else None
        needs_notification = False
        with self.database.connect() as connection:
            self._clear_expired_content(connection, current)
            existing = connection.execute(
                "SELECT * FROM approval_tokens WHERE user_id = ? AND account_id = ? "
                "AND action = ? AND nonce = ?",
                (user_id, account_id, action.value, nonce),
            ).fetchone()
            if existing is not None:
                if str(existing["resource"]) != resource:
                    raise ApprovalError("human confirmation nonce is bound to another intent")
                if (
                    existing["expires_at"] <= current
                    and existing["rejected_at"] is None
                    and existing["consumed_at"] is None
                ):
                    if existing["display_digest"] != display_digest:
                        raise ApprovalError("approval display is bound to another intent")
                    raw = secrets.token_urlsafe(32)
                    approval_id = uuid.uuid4().hex
                    connection.execute(
                        "UPDATE approval_tokens SET token_digest = ?, approval_id = ?, "
                        "display_resource = ?, resolved_recipients_json = ?, "
                        "display_subject = ?, display_body = ?, display_digest = ?, "
                        "recipient_not_seen_before = ?, expires_at = ?, created_at = ?, "
                        "approved_at = NULL, rejected_at = NULL, consumed_at = NULL "
                        "WHERE user_id = ? AND account_id = ? AND action = ? AND nonce = ?",
                        (
                            _digest(raw),
                            approval_id,
                            display_resource,
                            json.dumps(resolved_recipients),
                            display.subject if display is not None else None,
                            display.body if display is not None else None,
                            display_digest,
                            (
                                int(display.recipient_not_seen_before)
                                if display is not None
                                else None
                            ),
                            current + ttl_seconds,
                            current,
                            user_id,
                            account_id,
                            action.value,
                            nonce,
                        ),
                    )
                    row = connection.execute(
                        "SELECT * FROM approval_tokens WHERE approval_id = ?",
                        (approval_id,),
                    ).fetchone()
                    needs_notification = True
                else:
                    if existing["display_digest"] != display_digest:
                        raise ApprovalError("approval display is bound to another intent")
                    row = existing
            else:
                raw = secrets.token_urlsafe(32)
                approval_id = uuid.uuid4().hex
                connection.execute(
                    "INSERT INTO approval_tokens "
                    "(token_digest, approval_id, user_id, account_id, action, resource, "
                    "display_resource, resolved_recipients_json, display_subject, display_body, "
                    "display_digest, recipient_not_seen_before, nonce, expires_at, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        _digest(raw),
                        approval_id,
                        user_id,
                        account_id,
                        action.value,
                        resource,
                        display_resource,
                        json.dumps(resolved_recipients),
                        display.subject if display is not None else None,
                        display.body if display is not None else None,
                        display_digest,
                        int(display.recipient_not_seen_before) if display is not None else None,
                        nonce,
                        current + ttl_seconds,
                        current,
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM approval_tokens WHERE approval_id = ?", (approval_id,)
                ).fetchone()
                needs_notification = True
        pending = self._pending(row, needs_notification=needs_notification)
        if notify:
            self.notify(pending, user_id)
        return pending

    def notify(self, pending: PendingApproval, user_id: str) -> None:
        """Deliver the existing courtesy notification once for a newly pending row."""
        if not pending.needs_notification or self.notifier is None:
            return
        try:
            self.notifier(pending, user_id)
        except Exception:  # a notification is a courtesy; the approvals page is the truth
            pass

    def approve_from_human_channel(
        self, raw_token: str, authenticated_user_id: str, *, now: int | None = None
    ) -> None:
        current = int(time.time() if now is None else now)
        with self.database.connect() as connection:
            self._clear_expired_content(connection, current)
            row = connection.execute(
                "SELECT user_id, expires_at, approved_at, rejected_at, consumed_at FROM approval_tokens "
                "WHERE token_digest = ?",
                (_digest(raw_token),),
            ).fetchone()
            if row is None or row["user_id"] != authenticated_user_id:
                raise ApprovalError("approval not found")
            if row["expires_at"] <= current:
                raise ApprovalError("approval expired")
            if (
                row["approved_at"] is not None
                or row["rejected_at"] is not None
                or row["consumed_at"] is not None
            ):
                raise ApprovalError("approval already used")
            updated = connection.execute(
                "UPDATE approval_tokens SET approved_at = ?, display_subject = NULL, "
                "display_body = NULL "
                "WHERE token_digest = ? AND approved_at IS NULL AND rejected_at IS NULL "
                "AND consumed_at IS NULL",
                (current, _digest(raw_token)),
            )
            if updated.rowcount != 1:
                raise ApprovalError("approval already used")

    def list_pending(
        self, authenticated_user_id: str, *, now: int | None = None
    ) -> list[PendingApproval]:
        current = int(time.time() if now is None else now)
        with self.database.connect() as connection:
            self._clear_expired_content(connection, current)
            rows = connection.execute(
                "SELECT * FROM approval_tokens WHERE user_id = ? AND expires_at > ? "
                "AND approved_at IS NULL AND rejected_at IS NULL AND consumed_at IS NULL "
                "ORDER BY created_at, approval_id",
                (authenticated_user_id, current),
            ).fetchall()
        return [self._pending(row) for row in rows]

    def decide(
        self,
        approval_id: str,
        authenticated_user_id: str,
        decision: str,
        *,
        now: int | None = None,
    ) -> None:
        if decision not in {"approve", "reject"}:
            raise ApprovalError("invalid approval decision")
        current = int(time.time() if now is None else now)
        column = "approved_at" if decision == "approve" else "rejected_at"
        with self.database.connect() as connection:
            self._clear_expired_content(connection, current)
            row = connection.execute(
                "SELECT expires_at, approved_at, rejected_at, consumed_at FROM approval_tokens "
                "WHERE approval_id = ? AND user_id = ?",
                (approval_id, authenticated_user_id),
            ).fetchone()
            if row is None:
                raise ApprovalError("approval not found")
            if row["expires_at"] <= current:
                raise ApprovalError("approval expired")
            if (
                row["approved_at"] is not None
                or row["rejected_at"] is not None
                or row["consumed_at"] is not None
            ):
                raise ApprovalError("approval already decided")
            updated = connection.execute(
                f"UPDATE approval_tokens SET {column} = ?, display_subject = NULL, "
                "display_body = NULL WHERE approval_id = ? AND user_id = ? "
                "AND approved_at IS NULL AND rejected_at IS NULL AND consumed_at IS NULL",
                (current, approval_id, authenticated_user_id),
            )
            if updated.rowcount != 1:
                raise ApprovalError("approval already decided")

    def consume_server_side(
        self,
        user_id: str,
        account_id: str,
        action: Action,
        resource: str,
        nonce: str,
        *,
        display_digest: str | None = None,
        now: int | None = None,
    ) -> None:
        current = int(time.time() if now is None else now)
        if action in SEND_ACTIONS and display_digest is None:
            raise ApprovalError("send approvals require an exact display binding")
        with self.database.connect() as connection:
            self._clear_expired_content(connection, current)
            row = connection.execute(
                "SELECT token_digest, display_digest, expires_at, approved_at, rejected_at, consumed_at "
                "FROM approval_tokens WHERE user_id = ? AND account_id = ? AND action = ? "
                "AND resource = ? AND nonce = ? ORDER BY created_at DESC LIMIT 1",
                (user_id, account_id, action.value, resource, nonce),
            ).fetchone()
            if row is None:
                raise ApprovalError("server-approved human confirmation required")
            if row["display_digest"] != display_digest:
                raise ApprovalError("server-approved human confirmation required")
            if row["expires_at"] <= current:
                raise ApprovalError("approval expired")
            if row["rejected_at"] is not None:
                raise ApprovalError("approval rejected")
            if row["approved_at"] is None:
                raise ApprovalError("server-approved human confirmation required")
            if row["consumed_at"] is not None:
                raise ApprovalError("approval already consumed")
            updated = connection.execute(
                "UPDATE approval_tokens SET consumed_at = ?, display_subject = NULL, "
                "display_body = NULL "
                "WHERE token_digest = ? AND consumed_at IS NULL",
                (current, row["token_digest"]),
            )
            if updated.rowcount != 1:
                raise ApprovalError("approval already consumed")

    @staticmethod
    def _clear_expired_content(connection, current: int) -> None:
        connection.execute(
            "UPDATE approval_tokens SET display_subject = NULL, display_body = NULL "
            "WHERE expires_at <= ? AND (display_subject IS NOT NULL OR display_body IS NOT NULL)",
            (current,),
        )

    @staticmethod
    def _pending(row, *, needs_notification: bool = False) -> PendingApproval:
        if row is None or row["approval_id"] is None:
            raise ApprovalError("approval not found")
        recipients = json.loads(str(row["resolved_recipients_json"] or "[]"))
        return PendingApproval(
            approval_id=str(row["approval_id"]),
            user_id=str(row["user_id"]),
            account_id=str(row["account_id"]),
            action=Action(str(row["action"])),
            resource=str(row["resource"]),
            display_resource=str(row["display_resource"]),
            nonce=str(row["nonce"]),
            resolved_recipients=tuple(str(value) for value in recipients),
            display_subject=(
                str(row["display_subject"]) if row["display_subject"] is not None else None
            ),
            display_body=(
                str(row["display_body"]) if row["display_body"] is not None else None
            ),
            display_digest=(
                str(row["display_digest"]) if row["display_digest"] is not None else None
            ),
            recipient_not_seen_before=(
                bool(row["recipient_not_seen_before"])
                if row["recipient_not_seen_before"] is not None
                else None
            ),
            expires_at=int(row["expires_at"]),
            needs_notification=needs_notification,
            can_decide=(
                row["approved_at"] is None
                and row["rejected_at"] is None
                and row["consumed_at"] is None
            ),
        )
