"""Attachments in both directions: bounded, hostile-data downloads and outbox-only uploads
whose identity is bound into the draft snapshot."""

from __future__ import annotations

import base64
import dataclasses
import email
import hashlib
import json
import os
from email import policy

import httpx
import pytest

from mail_agent.actions import Action
from mail_agent.gmail import (
    ENDPOINTS,
    GmailAdapter,
    _OutboxAttachment,
    _resolve_attachments,
    _resolved_message,
)
from mail_agent.envelopes import message_envelope
from mail_agent.outbound import OutboundPolicyError

BIG = 26_214_400


def _client(handler):
    return httpx.AsyncClient(base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler))


def _full_message(filename: str, attachment_id: str = "att-1", size: int = 5, mime: str = "text/plain"):
    return {
        "id": "m1", "threadId": "t1", "labelIds": ["INBOX"], "internalDate": "1", "snippet": "hi",
        "payload": {
            "mimeType": "multipart/mixed",
            "parts": [
                {"partId": "0", "mimeType": "text/plain", "body": {"size": 2, "data": "aGk"}},
                {"partId": "1", "mimeType": mime, "filename": filename, "body": {"attachmentId": attachment_id, "size": size}},
            ],
        },
    }


def _download_handler(filename: str, data: bytes, *, reported_size: int | None = None, calls: list[str] | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(request.url.path)
        if request.url.path == "/gmail/v1/users/me/messages/m1":
            return httpx.Response(200, json=_full_message(filename, size=reported_size if reported_size is not None else len(data)))
        if request.url.path == "/gmail/v1/users/me/messages/m1/attachments/att-1":
            return httpx.Response(200, json={"size": len(data), "data": base64.urlsafe_b64encode(data).decode().rstrip("=")})
        raise AssertionError(f"unexpected call {request.url.path}")
    return handler


@pytest.fixture
def dirs(tmp_path, monkeypatch):
    down = tmp_path / "downloads"; out = tmp_path / "outbox"; out.mkdir()
    monkeypatch.setenv("MAIL_AGENT_ATTACHMENT_DIR", str(down))
    monkeypatch.setenv("MAIL_AGENT_UPLOAD_DIR", str(out))
    monkeypatch.delenv("MAIL_AGENT_ATTACHMENT_MAX_BYTES", raising=False)
    return down, out


def test_endpoint_allowlist_gained_exactly_the_attachment_read() -> None:
    assert "messages.attachments.get" in ENDPOINTS
    assert ENDPOINTS["messages.attachments.get"].method == "GET"
    assert ENDPOINTS["messages.attachments.get"].actions == frozenset({Action.GET_ATTACHMENT})
    assert Action.GET_ATTACHMENT in __import__("mail_agent.actions", fromlist=["READ_ACTIONS"]).READ_ACTIONS


@pytest.mark.anyio
@pytest.mark.parametrize("hostile", ["../../etc/passwd", ".hidden", "..", "a/b.txt", ""])
async def test_download_lands_inside_the_base_dir_under_a_safe_name(dirs, hostile) -> None:
    down, _ = dirs
    adapter = GmailAdapter("sentinel", {Action.GET_ATTACHMENT}, _client(_download_handler(hostile, b"hello")))
    result = await adapter.get_attachment("acct", "m1", "1")
    path = result["path"]
    assert path.startswith(str(down.resolve())), path
    assert os.path.relpath(path, down.resolve()).startswith(os.path.join("acct", "m1"))
    name = os.path.basename(path)
    assert "/" not in name and not name.startswith(".") and name
    assert open(path, "rb").read() == b"hello"
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    assert result["warning"].startswith("UNTRUSTED_EMAIL_DATA")
    assert result["bytes"] == 5


@pytest.mark.anyio
async def test_download_never_returns_bytes_inline_and_never_overwrites(dirs) -> None:
    adapter = GmailAdapter("sentinel", {Action.GET_ATTACHMENT}, _client(_download_handler("a.txt", b"first")))
    first = await adapter.get_attachment("acct", "m1", "1")
    assert "data" not in first and "first" not in json.dumps(first)
    again = GmailAdapter("sentinel", {Action.GET_ATTACHMENT}, _client(_download_handler("a.txt", b"second")))
    second = await again.get_attachment("acct", "m1", "1")
    assert second["path"] == first["path"] and open(first["path"], "rb").read() == b"first"


@pytest.mark.anyio
async def test_size_cap_rejects_before_http_when_reported_size_exceeds_it(dirs, monkeypatch) -> None:
    monkeypatch.setenv("MAIL_AGENT_ATTACHMENT_MAX_BYTES", "10")
    calls: list[str] = []
    adapter = GmailAdapter("sentinel", {Action.GET_ATTACHMENT}, _client(_download_handler("a.bin", b"x" * 5, reported_size=50, calls=calls)))
    with pytest.raises(ValueError):
        await adapter.get_attachment("acct", "m1", "1")
    assert calls == ["/gmail/v1/users/me/messages/m1"], calls


@pytest.mark.anyio
async def test_size_cap_rejects_after_decode_when_the_data_lies(dirs, monkeypatch) -> None:
    monkeypatch.setenv("MAIL_AGENT_ATTACHMENT_MAX_BYTES", "10")
    adapter = GmailAdapter("sentinel", {Action.GET_ATTACHMENT}, _client(_download_handler("a.bin", b"x" * 40, reported_size=5)))
    with pytest.raises(ValueError):
        await adapter.get_attachment("acct", "m1", "1")


def test_message_envelope_lists_attachments_with_four_fields() -> None:
    env = message_envelope(_full_message("report.pdf", size=1234, mime="application/pdf"))
    assert env["attachments"] == [{"part_id": "1", "attachment_id": "att-1", "filename": "report.pdf", "mime_type": "application/pdf", "size": 1234}]


def _draft_capture():
    captured: dict = {}
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/gmail/v1/users/me/drafts", request.url.path
        captured["raw"] = json.loads(request.content)["message"]["raw"]
        return httpx.Response(200, json={"id": "d1", "message": {"id": "m9", "threadId": "t9"}})
    return handler, captured


@pytest.mark.anyio
async def test_draft_with_outbox_file_is_multipart_and_snapshot_carries_sha256(dirs) -> None:
    _, out = dirs
    payload = b"%PDF-1.4 fake"
    (out / "doc.pdf").write_bytes(payload)
    handler, captured = _draft_capture()
    adapter = GmailAdapter("sentinel", {Action.CREATE_DRAFT}, _client(handler))
    await adapter.create_draft({"to": ["a@example.test"], "subject": "s", "body": "b", "attachments": ["doc.pdf"]})
    raw = captured["raw"]; decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    parsed = email.message_from_bytes(decoded, policy=policy.default)
    assert parsed.get_content_type() == "multipart/mixed"
    parts = list(parsed.iter_parts())
    assert parts[0].get_content_type() == "text/plain" and parts[1].get_filename() == "doc.pdf"
    assert parts[1].get_payload(decode=True) == payload
    snapshot = _resolved_message(to=["a@example.test"], cc=[], bcc=[], subject="s", body="b", attachments=_resolve_attachments(["doc.pdf"]))
    assert [(a.filename, a.size, a.sha256) for a in snapshot.attachments] == [("doc.pdf", len(payload), hashlib.sha256(payload).hexdigest())]
    assert snapshot.intent_digest != _resolved_message(to=["a@example.test"], cc=[], bcc=[], subject="s", body="b").intent_digest


@pytest.mark.anyio
@pytest.mark.parametrize("names", [["../x.txt"], ["/etc/passwd"], ["missing.txt"], ["sub"], ["escape.txt"]])
async def test_bad_outbox_references_are_rejected_before_http(dirs, tmp_path, names) -> None:
    _, out = dirs
    (out / "sub").mkdir()
    outside = tmp_path / "outside.txt"; outside.write_text("secret")
    (out / "escape.txt").symlink_to(outside)
    called: list[str] = []
    def handler(request):
        called.append(request.url.path); return httpx.Response(200, json={})
    adapter = GmailAdapter("sentinel", {Action.CREATE_DRAFT}, _client(handler))
    with pytest.raises((OutboundPolicyError, ValueError)):
        await adapter.create_draft({"to": ["a@example.test"], "subject": "s", "body": "b", "attachments": names})
    assert called == []


@pytest.mark.anyio
async def test_oversize_total_is_rejected_before_http(dirs, monkeypatch) -> None:
    _, out = dirs
    monkeypatch.setenv("MAIL_AGENT_ATTACHMENT_MAX_BYTES", "10")
    (out / "a.bin").write_bytes(b"x" * 8); (out / "b.bin").write_bytes(b"y" * 8)
    called: list[str] = []
    adapter = GmailAdapter("sentinel", {Action.CREATE_DRAFT}, _client(lambda r: (called.append(r.url.path), httpx.Response(200, json={}))[1]))
    with pytest.raises(OutboundPolicyError):
        await adapter.create_draft({"to": ["a@example.test"], "subject": "s", "body": "b", "attachments": ["a.bin", "b.bin"]})
    assert called == []


def test_tampered_attachment_identity_is_rejected_by_the_binding(dirs) -> None:
    _, out = dirs
    (out / "n.txt").write_bytes(b"note")
    good = _resolve_attachments(["n.txt"])[0]
    forged = dataclasses.replace(good, sha256="0" * 64)
    with pytest.raises(OutboundPolicyError):
        _resolved_message(to=["a@example.test"], cc=[], bcc=[], subject="s", body="b", attachments=[forged])


def test_approval_display_names_each_attachment_with_size_and_digest(dirs) -> None:
    from mail_agent.core import attachment_display_summary
    _, out = dirs
    (out / "n.txt").write_bytes(b"note")
    text = attachment_display_summary({"attachments": ["n.txt"]})
    assert text == f"attachments: n.txt (4 bytes, sha256:{hashlib.sha256(b'note').hexdigest()[:12]})"
    assert attachment_display_summary({}) == ""


@pytest.mark.anyio
async def test_download_uses_the_current_attachment_id_from_this_fetch(dirs) -> None:
    """Gmail regenerates attachmentId on every fetch; the part number is the stable handle."""
    seen: list[str] = []
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/gmail/v1/users/me/messages/m1":
            return httpx.Response(200, json=_full_message("a.txt", attachment_id="fresh-id-from-this-fetch"))
        seen.append(request.url.path)
        return httpx.Response(200, json={"size": 2, "data": base64.urlsafe_b64encode(b"hi").decode().rstrip("=")})
    adapter = GmailAdapter("sentinel", {Action.GET_ATTACHMENT}, _client(handler))
    await adapter.get_attachment("acct", "m1", "1")
    assert seen == ["/gmail/v1/users/me/messages/m1/attachments/fresh-id-from-this-fetch"]
    with pytest.raises(ValueError):
        await adapter.get_attachment("acct", "m1", "0")  # the body part is not an attachment
