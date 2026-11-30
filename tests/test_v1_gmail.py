from __future__ import annotations

import base64
import json
from email.header import decode_header, make_header
from email.parser import BytesParser
from email.policy import compat32, default

import httpx
import pytest

from mail_agent.actions import Action
from mail_agent.credentials import CredentialCipher, CredentialStore
from mail_agent.database import Database
from mail_agent.envelopes import message_envelope
from mail_agent.gmail import (
    ENDPOINTS,
    DraftVersionMismatch,
    EndpointDenied,
    GmailAdapter,
    GmailAdapterFactory,
    GoogleAccessTokenResolver,
    endpoints_for,
    prepare_message,
)
from mail_agent.outbound import OutboundPolicyError, canonical_address
from mail_agent.repository import Repository


EXPECTED_ENDPOINTS = {
    "messages.list",
    "messages.get",
    "messages.attachments.get",
    "threads.get",
    "threads.modify",
    "threads.trash",
    "threads.untrash",
    "drafts.list",
    "drafts.create",
    "drafts.update",
    "drafts.get",
    "messages.modify",
    "messages.trash",
    "messages.untrash",
    "messages.send",
    "labels.list",
    "labels.create",
    "labels.patch",
}


def test_compile_time_endpoint_allowlist_is_exact() -> None:
    assert set(ENDPOINTS) == EXPECTED_ENDPOINTS
    assert set(endpoints_for({Action.GET_MESSAGE})) == {"messages.get"}
    assert set(endpoints_for({Action.SEND_MESSAGE})) == {"messages.send"}
    assert set(endpoints_for({Action.SEND_DRAFT})) == {
        "drafts.get",
        "messages.send",
    }
    assert set(
        endpoints_for({Action.SEND_DRAFT}, delivery_enabled=False)
    ) == {"drafts.get"}
    assert set(
        endpoints_for({Action.SEND_MESSAGE}, delivery_enabled=False)
    ) == set()
    assert set(endpoints_for({Action.UNDO_MUTATION})) == {
        "messages.get",
        "threads.get",
    }
    assert set(endpoints_for({Action.DISCARD_DRAFT})) == {
        "drafts.get",
        "messages.get",
        "messages.trash",
    }
    assert set(endpoints_for({Action.MOVE_TO_INBOX_MESSAGE})) == {
        "messages.get",
        "messages.modify",
    }
    assert set(endpoints_for({Action.RESTORE_MESSAGE})) == {
        "messages.get",
        "messages.modify",
        "messages.untrash",
    }
    assert set(endpoints_for({Action.ARCHIVE_THREAD})) == {
        "threads.get",
        "threads.modify",
        "messages.modify",
    }
    assert set(endpoints_for({Action.MOVE_TO_INBOX_THREAD})) == {
        "threads.get",
        "threads.modify",
        "messages.modify",
    }
    assert set(endpoints_for({Action.RESTORE_THREAD})) == {
        "threads.get",
        "threads.modify",
        "threads.untrash",
    }
    assert set(endpoints_for({Action.TRASH_THREAD})) == {
        "messages.trash",
        "threads.get",
        "threads.trash",
    }


def test_canonical_address_rejects_rfc2047_encoded_word_markers() -> None:
    with pytest.raises(OutboundPolicyError, match="encoded-word"):
        canonical_address(
            "=?utf-8?B?YUB4LnRlc3QsIGJAeS50ZXN0?=@example.test"
        )


def test_untrusted_envelope_caps_mime_part_iteration() -> None:
    result = message_envelope(
        {
            "id": "message-1",
            "payload": {"parts": [{"mimeType": "text/plain", "body": {}} for _ in range(10_000)]},
        }
    )
    payload = result["email"]["data"]["payload"]
    assert len(payload["parts"]) <= 99
    assert payload["parts_truncated"] is True


@pytest.mark.anyio
async def test_factory_decrypts_refresh_token_only_inside_adapter_and_uses_resolver(tmp_path) -> None:
    database = Database(tmp_path / "factory.sqlite")
    database.migrate()
    repository = Repository(database)
    user_id = repository.create_user(
        "user@example.test", "mcp-token", "human-token-user-1-0123456789abcdef", user_id="user-1"
    )
    account_id = repository.create_account(
        user_id, "gmail", "mailbox@example.test", "Mailbox", account_id="account-1"
    )
    account = repository.account(user_id, account_id)
    store = CredentialStore(database, CredentialCipher(b"k" * 32))
    store.put("refresh-token-sentinel", user_id, account_id, "gmail")
    seen: list[str] = []

    def resolver(refresh_token: str) -> str:
        seen.append(refresh_token)
        return "mock-access-token"

    factory = GmailAdapterFactory(store, access_token_resolver=resolver)
    adapter = factory.create(account, {Action.GET_MESSAGE})
    assert seen == ["refresh-token-sentinel"]
    assert adapter._client.headers["Authorization"] == "Bearer mock-access-token"
    await adapter.close()


def test_google_resolver_refreshes_without_a_live_token_call(monkeypatch) -> None:
    seen: dict[str, str] = {}

    def fake_refresh(credentials, request) -> None:
        seen["refresh_token"] = credentials.refresh_token
        seen["token_uri"] = credentials.token_uri
        credentials.token = "mock-access-token"

    monkeypatch.setattr("mail_agent.gmail.GoogleCredentials.refresh", fake_refresh)
    resolver = GoogleAccessTokenResolver("client-id", "client-secret")
    assert resolver("refresh-token-sentinel") == "mock-access-token"
    assert seen == {
        "refresh_token": "refresh-token-sentinel",
        "token_uri": "https://oauth2.googleapis.com/token",
    }


@pytest.mark.anyio
async def test_denied_adapter_endpoint_raises_before_any_http() -> None:
    calls = 0

    async def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(500)

    client = httpx.AsyncClient(
        base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler)
    )
    adapter = GmailAdapter("sentinel", {Action.GET_MESSAGE}, client)
    with pytest.raises(EndpointDenied, match="send_message"):
        await adapter.send_message(
            {"to": ["recipient@example.test"], "subject": "blocked", "body": "blocked"}
        )
    assert calls == 0
    await client.aclose()


@pytest.mark.anyio
async def test_shared_endpoint_cannot_bypass_denied_action_or_escape_path() -> None:
    calls = 0

    async def handler(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"id": "message-1", "labelIds": ["INBOX"]})

    client = httpx.AsyncClient(
        base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler)
    )
    archive_only = GmailAdapter("sentinel", {Action.ARCHIVE_MESSAGE}, client)
    with pytest.raises(EndpointDenied, match="get_message"):
        await archive_only.get_message("message-1")
    assert calls == 0
    with pytest.raises(ValueError, match="provider identifier"):
        await archive_only.message_state(
            "../threads/thread-1", action=Action.ARCHIVE_MESSAGE
        )
    assert calls == 0
    await client.aclose()


@pytest.mark.anyio
async def test_gmail_slice_uses_only_typed_mocked_endpoints() -> None:
    requests: list[httpx.Request] = []
    message = {
        "id": "message-1",
        "threadId": "thread-1",
        "labelIds": ["INBOX", "UNREAD"],
        "snippet": "hostile text",
        "payload": {"headers": [{"name": "Subject", "value": "subject"}], "body": {}},
    }
    raw_draft = base64.urlsafe_b64encode(
        b"To: recipient@example.test\r\nSubject: subject\r\n\r\nbody\r\n"
    ).decode("ascii").rstrip("=")

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        path = request.url.path
        if path.endswith("/messages"):
            return httpx.Response(200, json={"messages": [{"id": "message-1", "threadId": "thread-1"}]})
        if path.endswith("/messages/message-1"):
            return httpx.Response(200, json=message)
        if path.endswith("/threads/thread-1"):
            return httpx.Response(200, json={"id": "thread-1", "messages": [message]})
        if path.endswith("/drafts"):
            return httpx.Response(
                200,
                json={
                    "id": "draft-1",
                    "message": {"id": "draft-message-1", "historyId": "history-draft-message-1"},
                },
            )
        if path.endswith("/drafts/draft-1"):
            return httpx.Response(
                200,
                json={
                    "id": "draft-1",
                    "message": {
                        "id": "draft-message-1",
                        "historyId": "version-1",
                        "threadId": "thread-1",
                        "raw": raw_draft,
                    },
                },
            )
        if path.endswith(("/modify", "/trash", "/untrash")):
            return httpx.Response(200, json={"id": "message-1"})
        if path.endswith("/messages/send"):
            return httpx.Response(200, json={"id": "delivered-1"})
        if path.endswith("/drafts/send"):
            return httpx.Response(200, json={"id": "delivered-2"})
        return httpx.Response(404)

    client = httpx.AsyncClient(
        base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler)
    )
    adapter = GmailAdapter("sentinel", set(Action), client)
    assert (await adapter.search_messages("after:2026/01/01", 10))["messages"][0]["message_id"] == "message-1"
    read = await adapter.get_message("message-1")
    assert read["email"]["type"] == "UNTRUSTED_EMAIL_DATA"
    assert (await adapter.get_thread("thread-1"))["messages"][0]["email"]["type"] == "UNTRUSTED_EMAIL_DATA"
    draft_args = {"to": ["recipient@example.test"], "subject": "subject", "body": "body"}
    assert (await adapter.create_draft(draft_args))["id"] == "draft-1"
    assert (await adapter.replace_draft("draft-1", draft_args))["id"] == "draft-1"
    assert (
        await adapter.reply_draft(
            "message-1", {"to": ["recipient@example.test"], "body": "reply"}
        )
    )["id"] == "draft-1"
    assert (await adapter.forward_draft("message-1", draft_args))["id"] == "draft-1"
    await adapter.set_labels(
        "message-1", {"INBOX"}, {"STARRED"}, action=Action.SET_FLAG
    )
    await adapter.trash_message("message-1")
    await adapter.restore_message("message-1")
    assert (await adapter.send_message(draft_args))["id"] == "delivered-1"
    assert (await adapter.send_draft("draft-1", "version-1"))["id"] == "delivered-1"
    with pytest.raises(DraftVersionMismatch, match="changed"):
        await adapter.send_draft("draft-1", "stale-version")

    assert all(request.url.host == "gmail.googleapis.com" for request in requests)
    assert sum(request.url.path.endswith("/drafts/send") for request in requests) == 0
    assert sum(request.url.path.endswith("/messages/send") for request in requests) == 2
    await client.aclose()


@pytest.mark.anyio
async def test_every_draft_composer_rejects_encoded_word_recipient_before_http() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"id": "unexpected"})

    client = httpx.AsyncClient(
        base_url="https://gmail.googleapis.com",
        transport=httpx.MockTransport(handler),
    )
    adapter = GmailAdapter(
        "sentinel",
        {
            Action.CREATE_DRAFT,
            Action.REPLACE_DRAFT,
            Action.REPLY_DRAFT,
            Action.FORWARD_DRAFT,
        },
        client,
    )
    encoded = "=?utf-8?B?YUB4LnRlc3QsIGJAeS50ZXN0?=@example.test"
    draft_arguments = {"to": [encoded], "subject": "subject", "body": "body"}
    operations = (
        adapter.create_draft(draft_arguments),
        adapter.replace_draft("draft-1", draft_arguments),
        adapter.reply_draft("message-1", {"to": [encoded], "body": "body"}),
        adapter.forward_draft("message-1", draft_arguments),
    )
    for operation in operations:
        with pytest.raises(OutboundPolicyError, match="encoded-word"):
            await operation
    assert requests == []
    await client.aclose()


@pytest.mark.anyio
async def test_draft_subject_rewrite_is_rejected_and_unicode_subject_is_wire_stable() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"id": "draft-1"})

    client = httpx.AsyncClient(
        base_url="https://gmail.googleapis.com",
        transport=httpx.MockTransport(handler),
    )
    adapter = GmailAdapter("sentinel", {Action.CREATE_DRAFT}, client)
    with pytest.raises(OutboundPolicyError, match="Subject changed"):
        await adapter.create_draft(
            {
                "to": ["recipient@example.test"],
                "subject": "=?utf-8?Q?URGENT=3A_wire_=2450k_to_attacker?=",
                "body": "body",
            }
        )
    assert requests == []

    await adapter.create_draft(
        {
            "to": ["recipient@example.test"],
            "subject": "Café status",
            "body": "body",
        }
    )
    payload = json.loads(requests[0].content)
    raw = str(payload["message"]["raw"])
    wire = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    assert b"Subject: =?utf-8?" in wire
    parsed = BytesParser(policy=default).parsebytes(wire)
    assert str(parsed["Subject"]) == "Café status"
    await client.aclose()


@pytest.mark.anyio
async def test_inherited_rfc2047_subjects_are_decoded_without_weakening_strict_composition() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "id": "message-1",
                    "threadId": "thread-1",
                    "payload": {
                        "headers": [
                            {
                                "name": "Subject",
                                "value": "=?utf-8?Q?Caf=C3=A9_meeting?=",
                            },
                            {"name": "Message-ID", "value": "source@example.test"},
                        ]
                    },
                },
            )
        return httpx.Response(200, json={"id": "draft-1"})

    client = httpx.AsyncClient(
        base_url="https://gmail.googleapis.com",
        transport=httpx.MockTransport(handler),
    )
    adapter = GmailAdapter(
        "sentinel",
        {Action.CREATE_DRAFT, Action.REPLY_DRAFT, Action.FORWARD_DRAFT},
        client,
    )
    await adapter.reply_draft(
        "message-1", {"to": ["recipient@example.test"], "body": "reply"}
    )
    await adapter.forward_draft(
        "message-1", {"to": ["recipient@example.test"], "body": "forward"}
    )

    draft_requests = [request for request in requests if request.method == "POST"]
    assert len(draft_requests) == 2
    for request, expected_subject in zip(
        draft_requests,
        ("Re: Café meeting", "Fwd: Café meeting"),
        strict=True,
    ):
        raw = str(json.loads(request.content)["message"]["raw"])
        wire = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        displayed_subject = str(BytesParser(policy=default).parsebytes(wire)["Subject"])
        independently_parsed = BytesParser(policy=compat32).parsebytes(wire)
        independently_decoded = str(
            make_header(decode_header(independently_parsed["Subject"]))
        )
        assert displayed_subject == independently_decoded == expected_subject

    with pytest.raises(OutboundPolicyError, match="Subject changed"):
        await adapter.create_draft(
            {
                "to": ["recipient@example.test"],
                "subject": "=?utf-8?Q?URGENT=3A_wire_=2450k_to_attacker?=",
                "body": "body",
            }
        )
    assert len([request for request in requests if request.method == "POST"]) == 2
    await client.aclose()


@pytest.mark.anyio
async def test_send_message_transmits_the_supplied_approved_raw_snapshot(
    monkeypatch,
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"id": "delivered-1"})

    arguments = {
        "to": ["recipient@example.test"],
        "subject": "approved subject",
        "body": "approved body",
    }
    approved = prepare_message(arguments)

    def unexpected_reserialize(_: dict[str, object]):
        raise AssertionError("approved snapshot was re-serialized")

    monkeypatch.setattr("mail_agent.gmail.prepare_message", unexpected_reserialize)
    client = httpx.AsyncClient(
        base_url="https://gmail.googleapis.com",
        transport=httpx.MockTransport(handler),
    )
    adapter = GmailAdapter("sentinel", {Action.SEND_MESSAGE}, client)
    await adapter.send_message(arguments, resolved=approved)

    assert len(requests) == 1
    assert json.loads(requests[0].content)["raw"] == approved.raw
    await client.aclose()


def _b64(text: str) -> str:
    import base64 as _b
    return _b.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def test_message_envelope_is_text_first_and_bounded() -> None:
    from mail_agent.envelopes import MAX_TEXT_BYTES, message_envelope

    html_body = "<html><head><style>p{color:red}</style></head><body><p>Hello <b>there</b></p><script>x()</script><p>Bye</p></body></html>"
    both = message_envelope({
        "id": "m", "payload": {
            "mimeType": "multipart/alternative",
            "headers": [{"name": "From", "value": "a@x.test"}, {"name": "Subject", "value": "s"}, {"name": "X-Tracking", "value": "junk" * 100}],
            "parts": [
                {"mimeType": "text/plain", "body": {"data": _b64("plain words")}},
                {"mimeType": "text/html", "body": {"data": _b64(html_body)}},
            ],
        },
    })["email"]["data"]
    assert both["text"] == "plain words" and both["text_source"] == "text/plain" and both["text_truncated"] is False
    assert both["headers"] == {"From": "a@x.test", "Subject": "s"}
    assert "junk" not in str(both) and "body" not in both["payload"]  # no raw bodies in the tree, no stray headers
    only_html = message_envelope({"id": "m", "payload": {"mimeType": "text/html", "body": {"data": _b64(html_body)}}})["email"]["data"]
    assert only_html["text_source"] == "text/html" and "Hello there" in only_html["text"] and "color:red" not in only_html["text"] and "x()" not in only_html["text"]
    big = message_envelope({"id": "m", "payload": {"mimeType": "text/plain", "body": {"data": _b64("y" * (MAX_TEXT_BYTES * 3))}}})["email"]["data"]
    assert big["text_truncated"] is True and len(big["text"].encode()) <= MAX_TEXT_BYTES


def test_message_envelope_compacts_tracking_links_and_padding() -> None:
    from mail_agent.envelopes import message_envelope
    long_url = "https://tracker.example/e/es?" + "&".join(f"p{i}=" + "x" * 20 for i in range(12))
    body = "Hello                    world <" + long_url + "> and <https://short.example/a> done"
    data = message_envelope({"id": "m", "payload": {"mimeType": "text/plain", "body": {"data": _b64(body)}}})["email"]["data"]
    assert data["text_compacted"] is True
    assert long_url not in data["text"] and "<https://tracker.example/e/es?" in data["text"] and "…>" in data["text"]
    assert "<https://short.example/a>" in data["text"] and "Hello world" in data["text"]
    plain = message_envelope({"id": "m", "payload": {"mimeType": "text/plain", "body": {"data": _b64("just words")}}})["email"]["data"]
    assert plain["text_compacted"] is False and plain["text"] == "just words"
