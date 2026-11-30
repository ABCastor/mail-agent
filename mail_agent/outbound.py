"""Canonical single-recipient outbound intents and immutable draft snapshots."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from email.utils import getaddresses
from typing import Any, Iterable


class OutboundPolicyError(ValueError):
    pass


_LOCAL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}\Z")
_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")


def canonical_address(value: str) -> str:
    """Accept one plain ASCII addr-spec and normalize only the domain."""
    if not isinstance(value, str) or not value or len(value) > 320:
        raise OutboundPolicyError("recipient must be one plain email address")
    if "=?" in value:
        raise OutboundPolicyError("recipient must not contain an encoded-word marker")
    if not value.isascii() or value != value.strip() or any(char in value for char in "\r\n,;<> "):
        raise OutboundPolicyError("recipient must be one plain ASCII addr-spec")
    if value.count("@") != 1:
        raise OutboundPolicyError("recipient must contain one @")
    local, domain = value.rsplit("@", 1)
    if (
        not _LOCAL.fullmatch(local)
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
    ):
        raise OutboundPolicyError("recipient local-part is invalid")
    labels = domain.split(".")
    if len(domain) > 253 or len(labels) < 2 or any(not _LABEL.fullmatch(label) for label in labels):
        raise OutboundPolicyError("recipient domain is invalid")
    return f"{local}@{domain.lower()}"


def single_recipient(
    to: Iterable[str],
    cc: Iterable[str] | None = None,
    bcc: Iterable[str] | None = None,
) -> tuple[str, ...]:
    to_values = list(to)
    cc_values = list(cc or ())
    bcc_values = list(bcc or ())
    if len(to_values) != 1 or cc_values or bcc_values:
        raise OutboundPolicyError(
            "outbound delivery requires exactly one To recipient and forbids Cc/Bcc"
        )
    return (canonical_address(to_values[0]),)


def header_addresses(values: Iterable[str]) -> tuple[str, ...]:
    raw_values = list(values)
    if any("\r" in value or "\n" in value or ":" in value or ";" in value for value in raw_values):
        raise OutboundPolicyError("provider recipient header is ambiguous")
    parsed = getaddresses(raw_values)
    if any(not address for _, address in parsed):
        raise OutboundPolicyError("provider recipient header is invalid")
    return tuple(canonical_address(address) for _, address in parsed)


def intent_digest(value: dict[str, Any]) -> str:
    canonical = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class DraftAttachment:
    filename: str
    size: int
    sha256: str


@dataclass(frozen=True)
class ResolvedMessage:
    to: tuple[str, ...]
    cc: tuple[str, ...]
    bcc: tuple[str, ...]
    raw: str
    content_digest: str
    subject: str
    body: str
    attachments: tuple[DraftAttachment, ...] = ()

    @property
    def recipients(self) -> tuple[str, ...]:
        return self.to + self.cc + self.bcc

    @property
    def intent_digest(self) -> str:
        data: dict[str, Any] = {
            "to": self.to,
            "cc": self.cc,
            "bcc": self.bcc,
            "content_digest": self.content_digest,
            "subject": self.subject,
            "body": self.body,
        }
        if self.attachments:
            data["attachments"] = [
                {
                    "filename": att.filename,
                    "size": att.size,
                    "sha256": att.sha256,
                }
                for att in self.attachments
            ]
        return intent_digest(data)


@dataclass(frozen=True)
class ResolvedDraft:
    draft_id: str
    version: str
    recipients: tuple[str, ...]
    raw: str
    content_digest: str
    subject: str
    body: str
    thread_id: str | None
    attachments: tuple[DraftAttachment, ...] = ()

    @property
    def intent_digest(self) -> str:
        data: dict[str, Any] = {
            "draft_id": self.draft_id,
            "version": self.version,
            "recipients": self.recipients,
            "content_digest": self.content_digest,
            "thread_id": self.thread_id,
        }
        if self.attachments:
            data["attachments"] = [
                {
                    "filename": att.filename,
                    "size": att.size,
                    "sha256": att.sha256,
                }
                for att in self.attachments
            ]
        return intent_digest(data)
