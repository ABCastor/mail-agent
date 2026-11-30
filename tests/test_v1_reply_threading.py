import base64
import json

import httpx
import pytest

from mail_agent.actions import Action
from mail_agent.gmail import GmailAdapter, OutboundPolicyError, _resolved_message

OUTLOOK_ID = "<" + "A1B2" * 15 + "@east.mail.example.test>"
GMAIL_ID = "<" + "entry=part+" * 5 + "@mail.example.test>"


def _header_lines(raw: str, name: str) -> str:
    text = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)).decode("ascii")
    head = text.split("\r\n\r\n", 1)[0]
    unfolded = head.replace("\r\n ", " ").replace("\r\n\t", " ")
    return next(line for line in unfolded.split("\r\n") if line.startswith(name + ":"))


@pytest.mark.parametrize("chain", [1, 2, 6, 20])
def test_reply_to_long_outlook_ids_keeps_threading_headers_verbatim(chain):
    references = " ".join([OUTLOOK_ID, GMAIL_ID] * chain)
    snapshot = _resolved_message(
        to=["guest@example.test"],
        cc=["organizer@example.test"],
        subject="RE: Workshop invitation",
        body="Hello,\n\nThank you.\n",
        in_reply_to=OUTLOOK_ID,
        references=references,
    )
    assert _header_lines(snapshot.raw, "In-Reply-To") == f"In-Reply-To: {OUTLOOK_ID}"
    assert "=?" not in _header_lines(snapshot.raw, "References")
    assert _header_lines(snapshot.raw, "References").split()[1:] == references.split()


@pytest.mark.anyio
async def test_create_draft_refuses_a_reply_posing_as_a_new_email():
    client = httpx.AsyncClient(
        base_url="https://gmail.googleapis.com",
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"id": "x"})),
    )
    adapter = GmailAdapter("sentinel", {Action.CREATE_DRAFT}, client)
    with pytest.raises(OutboundPolicyError, match="reply_draft"):
        await adapter.create_draft(
            {"to": ["a@example.test"], "subject": "RE: workshop", "body": "hi"}
        )
    await client.aclose()


@pytest.mark.anyio
async def test_replace_draft_keeps_a_reply_threaded():
    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={"id": "d1", "message": {
                "threadId": "thread-9",
                "payload": {"headers": [
                    {"name": "In-Reply-To", "value": OUTLOOK_ID},
                    {"name": "References", "value": f"{GMAIL_ID} {OUTLOOK_ID}"},
                ]},
            }})
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"id": "d1"})

    client = httpx.AsyncClient(
        base_url="https://gmail.googleapis.com", transport=httpx.MockTransport(handler)
    )
    adapter = GmailAdapter("sentinel", {Action.REPLACE_DRAFT}, client)
    await adapter.replace_draft(
        "d1", {"to": ["a@example.test"], "subject": "Re: workshop", "body": "new text"}
    )
    message = sent[0]["message"]
    assert message["threadId"] == "thread-9"
    assert _header_lines(message["raw"], "In-Reply-To") == f"In-Reply-To: {OUTLOOK_ID}"
    await client.aclose()
