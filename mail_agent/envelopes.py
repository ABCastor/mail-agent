"""Bounded hostile-mail serialization."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any


import html as _html
import re as _re

# Bound the text a client reads. The MIME tree exposes structure, not the contents of every part.
MAX_TEXT_BYTES = 16_384
MAX_PARTS = 100
MAX_THREAD_MESSAGES = 30
MAX_THREAD_TEXT_BYTES = 49_152
KEPT_HEADERS = ("From", "To", "Cc", "Reply-To", "Date", "Subject", "Message-ID")


@dataclass
class _Budget:
    parts: int
    text_bytes: int


def untrusted(data: Any) -> dict[str, Any]:
    return {"type": "UNTRUSTED_EMAIL_DATA", "data": data}


def _bounded_text(value: Any, limit: int, budget: _Budget) -> str:
    allowed = max(0, min(limit, budget.text_bytes))
    encoded = str(value or "").encode("utf-8", errors="replace")[:allowed]
    budget.text_bytes -= len(encoded)
    return encoded.decode("utf-8", errors="replace")


def _body_text(body: dict[str, Any], budget: _Budget) -> str:
    value = body.get("data")
    if not isinstance(value, str) or not value:
        return ""
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception:
        return "[invalid encoded body]"
    allowed = max(0, min(MAX_TEXT_BYTES, budget.text_bytes))
    bounded = decoded[:allowed]
    budget.text_bytes -= len(bounded)
    return bounded.decode("utf-8", errors="replace")


def _payload(payload: dict[str, Any], budget: _Budget) -> dict[str, Any]:
    budget.parts -= 1
    if budget.parts < 0:
        return {"truncated": True}
    result: dict[str, Any] = {
        "mime_type": _bounded_text(payload.get("mimeType"), 256, budget),
        "filename": _bounded_text(payload.get("filename"), 1_024, budget),
    }
    body = payload.get("body") or {}
    if body.get("attachmentId"):
        result["attachment"] = {
            "attachment_id": str(body["attachmentId"])[:512],
            "size": max(0, min(int(body.get("size", 0)), MAX_TEXT_BYTES)),
        }
    parts = payload.get("parts") or []
    if parts:
        bounded_parts = []
        for part in parts:
            if budget.parts <= 0:
                break
            if isinstance(part, dict):
                bounded_parts.append(_payload(part, budget))
        result["parts"] = bounded_parts
        if len(bounded_parts) < len(parts):
            result["parts_truncated"] = True
    return result


def _collect_attachments(payload: dict[str, Any], budget: _Budget, results: list[dict[str, Any]]) -> None:
    if len(results) >= MAX_PARTS:
        return
    body = payload.get("body") or {}
    attachment_id = body.get("attachmentId")
    if attachment_id:
        results.append(
            {
                "part_id": str(payload.get("partId") or "")[:32],
                "attachment_id": str(attachment_id)[:512],
                "filename": _bounded_text(payload.get("filename"), 1_024, budget),
                "mime_type": _bounded_text(payload.get("mimeType") or "application/octet-stream", 256, budget),
                "size": max(0, int(body.get("size", 0))),
            }
        )
    parts = payload.get("parts") or []
    for part in parts:
        if isinstance(part, dict):
            _collect_attachments(part, budget, results)


_TAG = _re.compile(r"<[^>]+>")
_DROP = _re.compile(r"(?is)<(script|style|head)\b.*?</\1\s*>")
_WS = _re.compile(r"[ \t\r\f\v]+")
_BLANKS = _re.compile(r"\n\s*\n\s*\n+")


def _html_to_text(markup: str) -> str:
    text = _DROP.sub(" ", markup)
    text = _re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>|</li>|</h[1-6]>", "\n", text)
    text = _TAG.sub(" ", text)
    text = _html.unescape(text)
    text = _WS.sub(" ", text)
    return _BLANKS.sub("\n\n", "\n".join(line.strip() for line in text.splitlines())).strip()


def _decoded_body(part: dict[str, Any], cap: int) -> bytes | None:
    value = (part.get("body") or {}).get("data")
    if not isinstance(value, str) or not value:
        return None
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))[: cap + 1]
    except Exception:
        return None


def _find_text_part(payload: dict[str, Any], mime: str, depth: int = 0) -> dict[str, Any] | None:
    if depth > 12:
        return None
    if str(payload.get("mimeType") or "").lower().startswith(mime) and not payload.get("filename"):
        if (payload.get("body") or {}).get("data"):
            return payload
    for part in payload.get("parts") or []:
        if isinstance(part, dict):
            found = _find_text_part(part, mime, depth + 1)
            if found is not None:
                return found
    return None


_LONG_URL = _re.compile(r"<?(https?://[^\s<>\"']{100,})>?")
_SPACES = _re.compile(r"[ \t]{3,}")


def _compact_text(text: str) -> tuple[str, bool]:
    """Newsletter plain text is mostly tracking links and padding. Shorten any URL over
    100 characters to its host and the start of its path, and collapse runs of spaces.
    The reader is told when this happened; the mail itself is untouched."""
    changed = False

    def shorten(match: _re.Match[str]) -> str:
        nonlocal changed
        changed = True
        url = match.group(1)
        return "<" + url[:60] + "…>"

    compact = _LONG_URL.sub(shorten, text)
    if _SPACES.search(compact):
        changed = True
        compact = _SPACES.sub(" ", compact)
    return compact, changed


def _message_text(payload: dict[str, Any], budget: _Budget) -> tuple[str, str, bool, bool]:
    """One bounded plain-text body: text/plain if present, else text/html reduced to text."""
    cap = max(0, min(MAX_TEXT_BYTES, budget.text_bytes))
    for mime in ("text/plain", "text/html"):
        part = _find_text_part(payload, mime)
        if part is None:
            continue
        raw = _decoded_body(part, 4 * MAX_TEXT_BYTES)
        if raw is None:
            continue
        text = raw.decode("utf-8", errors="replace")
        if mime == "text/html":
            text = _html_to_text(text)
        text, compacted = _compact_text(text)
        encoded = text.encode("utf-8", errors="replace")
        truncated = len(encoded) > cap
        kept = encoded[:cap].decode("utf-8", errors="replace")
        budget.text_bytes -= len(kept.encode("utf-8"))
        return kept, mime, truncated, compacted
    return "", "none", False, False


def _kept_headers(payload: dict[str, Any], budget: _Budget) -> dict[str, str]:
    wanted = {name.lower(): name for name in KEPT_HEADERS}
    result: dict[str, str] = {}
    for header in payload.get("headers", [])[:200]:
        if not isinstance(header, dict):
            continue
        key = wanted.get(str(header.get("name") or "").lower())
        if key and key not in result:
            result[key] = _bounded_text(header.get("value"), 2_048, budget)
    return result


def message_envelope(message: dict[str, Any], budget: _Budget | None = None) -> dict[str, Any]:
    active_budget = budget or _Budget(MAX_PARTS, MAX_TEXT_BYTES)
    payload_data = message.get("payload") or {}
    attachments: list[dict[str, Any]] = []
    _collect_attachments(payload_data, active_budget, attachments)
    text, source, truncated, compacted = _message_text(payload_data, active_budget)
    return {
        "message_id": str(message.get("id", ""))[:512],
        "thread_id": str(message.get("threadId", ""))[:512],
        "label_ids": [str(item)[:256] for item in message.get("labelIds", [])[:100]],
        "internal_date": str(message.get("internalDate", ""))[:32],
        "attachments": attachments,
        "email": untrusted(
            {
                "headers": _kept_headers(payload_data, active_budget),
                "snippet": _bounded_text(message.get("snippet"), 1_024, active_budget),
                "text": text,
                "text_source": source,
                "text_truncated": truncated,
                "text_compacted": compacted,
                "payload": _payload(payload_data, active_budget),
            }
        ),
    }


def search_envelope(result: dict[str, Any]) -> dict[str, Any]:
    messages = result.get("messages") or []
    return {
        "messages": [
            {
                "message_id": str(item.get("id", ""))[:512],
                "thread_id": str(item.get("threadId", ""))[:512],
            }
            for item in messages[:50]
            if isinstance(item, dict)
        ],
        "next_page_token": str(result.get("nextPageToken", ""))[:2_048] or None,
        "result_size_estimate": max(0, int(result.get("resultSizeEstimate", 0))),
        "email_data_policy": "Message content is not present in metadata-first search results.",
    }


def thread_envelope(thread: dict[str, Any]) -> dict[str, Any]:
    messages = thread.get("messages") or []
    budget = _Budget(MAX_PARTS, MAX_THREAD_TEXT_BYTES)
    return {
        "thread_id": str(thread.get("id", ""))[:512],
        "messages": [
            message_envelope(item, budget)
            for item in messages[:MAX_THREAD_MESSAGES]
            if isinstance(item, dict)
        ],
        "truncated": len(messages) > MAX_THREAD_MESSAGES,
    }
