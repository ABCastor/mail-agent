from __future__ import annotations

import asyncio
import copy
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote

import httpx
import pytest

from mail_agent.actions import Action
from mail_agent.gmail import EndpointDenied
from mail_agent.graph import (
    ENDPOINTS, IMMUTABLE_ID_HEADER, MICROSOFT_SCOPES, GraphAdapter,
    GraphAdapterFactory, MicrosoftAccessTokenResolver, _category_handle, _handle,
    _raw, endpoints_for,
)
from mail_agent.outbound import OutboundPolicyError


def run(coroutine):
    return asyncio.run(coroutine)


class Mailbox:
    def __init__(self):
        self.folders = {name: f"folder-{name}" for name in ("inbox", "archive", "deleteditems", "junkemail", "drafts")}
        self.messages = {"message/with=padding": self.message("message/with=padding")}
        self.requests = []
        self.attachments = []
        self.content = b"hello"
        self.messages_next_link = None

    def message(self, identifier, folder="inbox", **values):
        return {"id": identifier, "conversationId": "thread/with=padding", "changeKey": "v1", "parentFolderId": self.folders.get(folder, folder),
                "isDraft": False, "isRead": True, "flag": {"flagStatus": "notFlagged"}, "categories": [],
                "subject": "Subject", "bodyPreview": "Preview", "receivedDateTime": "2026-09-02T10:00:00Z",
                "body": {"contentType": "Text", "content": "Message text"}, **values}

    def transport(self, request):
        self.requests.append(request)
        assert request.headers["Prefer"] == IMMUTABLE_ID_HEADER
        assert request.headers["Authorization"] == "Bearer access-sentinel"
        path = unquote(request.url.path)
        body = json.loads(request.content) if request.content else {}
        if path.startswith("/v1.0/me/mailFolders/") and not path.endswith("/messages"):
            return httpx.Response(200, json={"id": self.folders[path.rsplit("/", 1)[-1]]})
        if path == "/v1.0/me/mailFolders/drafts/messages":
            return httpx.Response(200, json={"value": [m for m in self.messages.values() if m["isDraft"] and m["parentFolderId"] == self.folders["drafts"]]})
        if path == "/v1.0/me/messages":
            if request.method == "GET":
                result = {"value": list(self.messages.values())}
                if self.messages_next_link:
                    result["@odata.nextLink"] = self.messages_next_link
                return httpx.Response(200, json=result)
            identifier = f"draft-{len(self.messages)}"
            self.messages[identifier] = self.message(identifier, "drafts", isDraft=True, **body)
            return httpx.Response(201, json=self.messages[identifier])
        tail = path.removeprefix("/v1.0/me/messages/")
        for suffix in ("/createReply", "/createForward"):
            if tail.endswith(suffix):
                source = self.messages[tail.removesuffix(suffix)]
                identifier = f"draft-{len(self.messages)}"
                self.messages[identifier] = self.message(identifier, "drafts", isDraft=True, subject="Re: " + source["subject"])
                return httpx.Response(201, json=self.messages[identifier])
        if "/attachments" in tail:
            if tail.endswith("/$value"):
                return httpx.Response(200, content=self.content)
            if request.method == "GET":
                return httpx.Response(200, json={"value": self.attachments})
            return httpx.Response(201, json={"id": "attachment-created"})
        identifier = tail.removesuffix("/move")
        if identifier not in self.messages:
            return httpx.Response(404, json={"error": {"code": "ErrorItemNotFound"}})
        message = self.messages[identifier]
        if tail.endswith("/move"):
            message["parentFolderId"] = body["destinationId"]
        elif request.method == "PATCH":
            message.update(body)
        if request.method in {"PATCH", "POST"}:
            message["changeKey"] = "v" + str(int(message["changeKey"][1:]) + 1)
        return httpx.Response(200, json=copy.deepcopy(message))

    def adapter(self, actions=None):
        return GraphAdapter("access-sentinel", actions if actions is not None else set(Action),
            httpx.AsyncClient(base_url="https://graph.microsoft.com", transport=httpx.MockTransport(self.transport)))


def test_compile_time_endpoint_allowlist_is_exact_and_send_free():
    expected = {
        "folders.get": ("GET", "/v1.0/me/mailFolders/{folder_id}"),
        "messages.list": ("GET", "/v1.0/me/messages"),
        "messages.get": ("GET", "/v1.0/me/messages/{message_id}"),
        "threads.list": ("GET", "/v1.0/me/messages"),
        "messages.patch": ("PATCH", "/v1.0/me/messages/{message_id}"),
        "messages.move": ("POST", "/v1.0/me/messages/{message_id}/move"),
        "drafts.list": ("GET", "/v1.0/me/mailFolders/drafts/messages"),
        "drafts.create": ("POST", "/v1.0/me/messages"),
        "drafts.reply": ("POST", "/v1.0/me/messages/{message_id}/createReply"),
        "drafts.forward": ("POST", "/v1.0/me/messages/{message_id}/createForward"),
        "attachments.list": ("GET", "/v1.0/me/messages/{message_id}/attachments"),
        "attachments.value": ("GET", "/v1.0/me/messages/{message_id}/attachments/{attachment_id}/$value"),
        "attachments.create": ("POST", "/v1.0/me/messages/{message_id}/attachments"),
    }
    for endpoint in ENDPOINTS.values():
        assert not any(word in endpoint.path.lower() for word in ("send", "sendmail", "permanentdelete"))
        assert endpoint.actions
        assert not endpoint.actions & {Action.SEND_MESSAGE, Action.SEND_DRAFT}
    assert {name: (e.method, e.path) for name, e in ENDPOINTS.items()} == expected
    assert endpoints_for({Action.SEND_MESSAGE, Action.SEND_DRAFT}) == {}
    assert set(endpoints_for({Action.UNDO_MUTATION})) == {"folders.get", "messages.get", "threads.list"}
    assert set(MICROSOFT_SCOPES) == {"Mail.ReadWrite", "User.Read", "offline_access"}


@pytest.mark.parametrize("folder,values,expected", [
    ("inbox", {}, {"INBOX"}), ("deleteditems", {}, {"TRASH"}), ("junkemail", {}, {"SPAM"}),
    ("drafts", {"isDraft": True}, {"DRAFT"}), ("archive", {"isRead": False}, {"UNREAD"}),
    ("archive", {"flag": {"flagStatus": "flagged"}}, {"STARRED"}),
    ("custom-folder", {"categories": ["Study notes", "INBOX"]}, {_category_handle("Study notes"), _category_handle("INBOX")}),
])
def test_state_labels_and_folder_cache(folder, values, expected):
    mailbox = Mailbox()
    identifier = next(iter(mailbox.messages))
    mailbox.messages[identifier] = mailbox.message(identifier, folder, **values)
    adapter = mailbox.adapter({Action.UNDO_MUTATION})
    state = run(adapter.message_state(_handle(identifier), action=Action.UNDO_MUTATION))
    assert set(state["label_ids"]) == expected
    assert state["parent_folder_id"] == mailbox.folders.get(folder, folder)
    assert state["history_id"] == "v1"
    assert _raw(state["thread_id"]) == "thread/with=padding"
    run(adapter.message_state(_handle(identifier), action=Action.UNDO_MUTATION))
    assert sum("/mailFolders/" in r.url.path for r in mailbox.requests) == 5


@pytest.mark.parametrize("action,before_folder,after_labels,target", [
    (Action.ARCHIVE_MESSAGE, "inbox", [], "archive"),
    (Action.ARCHIVE_MESSAGE, "custom-folder", [], "archive"),
    (Action.MOVE_TO_INBOX_MESSAGE, "archive", ["INBOX"], "inbox"),
    (Action.SET_SPAM, "custom-folder", ["SPAM"], "junkemail"),
    (Action.SET_SPAM, "junkemail", ["INBOX"], "inbox"),
])
def test_folder_mutations_restore_original_folder_and_immutable_id(action, before_folder, after_labels, target):
    mailbox = Mailbox()
    raw = next(iter(mailbox.messages))
    mailbox.messages[raw]["parentFolderId"] = mailbox.folders.get(before_folder, before_folder)
    identifier, adapter = _handle(raw), mailbox.adapter()
    before = run(adapter.message_state(identifier, action=action))
    run(adapter.set_labels(identifier, before["label_ids"], after_labels, action=action))
    after = run(adapter.message_state(identifier, action=action))
    assert after["parent_folder_id"] == mailbox.folders[target]
    assert before["history_id"] != after["history_id"]
    assert before["message_id"] == after["message_id"] == identifier
    run(adapter.restore_state(identifier, before, required_actions={Action.RESTORE_MESSAGE, Action.SET_SPAM}))
    restored = run(adapter.message_state(identifier, action=Action.UNDO_MUTATION))
    assert restored["parent_folder_id"] == before["parent_folder_id"]
    assert restored["label_ids"] == before["label_ids"]


@pytest.mark.parametrize("action,label,field", [(Action.SET_FLAG, "STARRED", "flag"), (Action.SET_READ_STATE, "UNREAD", "isRead"), (Action.SET_LABELS, _category_handle("Study notes"), "categories")])
def test_patch_mutations_and_undo(action, label, field):
    mailbox, identifier = Mailbox(), _handle("message/with=padding")
    adapter = mailbox.adapter({action, Action.UNDO_MUTATION})
    before = run(adapter.message_state(identifier, action=action))
    run(adapter.modify_labels(identifier, [label], [], action=action))
    after = run(adapter.message_state(identifier, action=action))
    assert label in after["label_ids"]
    assert any(field in json.loads(r.content) for r in mailbox.requests if r.method == "PATCH")
    run(adapter.set_labels_for_undo(identifier, after["label_ids"], before["label_ids"], required_actions={action}))
    assert run(adapter.message_state(identifier, action=action))["label_ids"] == before["label_ids"]


def test_trash_restore_exact_folder_and_draft_discard():
    mailbox, identifier = Mailbox(), _handle("message/with=padding")
    mailbox.messages[_raw(identifier)].update(isDraft=True, parentFolderId=mailbox.folders["drafts"])
    adapter = mailbox.adapter()
    before = run(adapter.draft_state(identifier, action=Action.DISCARD_DRAFT))
    run(adapter.trash_message(identifier, action=Action.DISCARD_DRAFT))
    assert "TRASH" in run(adapter.message_state(identifier, action=Action.DISCARD_DRAFT))["label_ids"]
    run(adapter.restore_message(identifier, target_folder_id=before["parent_folder_id"]))
    restored = run(adapter.draft_state(identifier, action=Action.DISCARD_DRAFT))
    assert restored["parent_folder_id"] == before["parent_folder_id"]
    assert restored["message_id"] == before["message_id"]


def test_thread_mutations_and_exact_receipt_restore_excludes_newcomers():
    mailbox = Mailbox()
    mailbox.messages["second"] = mailbox.message("second", "custom-folder")
    adapter, thread = mailbox.adapter(), _handle("thread/with=padding")
    before = run(adapter.thread_state(thread, action=Action.TRASH_THREAD))
    run(adapter.trash_thread(thread))
    assert all(m["parentFolderId"] == mailbox.folders["deleteditems"] for m in mailbox.messages.values())
    mailbox.messages["newcomer"] = mailbox.message("newcomer", "deleteditems")
    run(adapter.restore_thread(thread, target_folder_ids={m["message_id"]: m["parent_folder_id"] for m in before["messages"]}))
    assert mailbox.messages["second"]["parentFolderId"] == "custom-folder"
    assert mailbox.messages["newcomer"]["parentFolderId"] == mailbox.folders["deleteditems"]
    run(adapter.modify_thread_labels(thread, [_category_handle("Study")], [], action=Action.SET_THREAD_LABELS))
    assert all(m["categories"] == ["Study"] for m in mailbox.messages.values())
    run(adapter.modify_thread_labels(thread, [], ["INBOX"], action=Action.ARCHIVE_THREAD))
    assert mailbox.messages["message/with=padding"]["parentFolderId"] == mailbox.folders["archive"]
    assert mailbox.messages["second"]["parentFolderId"] == "custom-folder"
    assert mailbox.messages["newcomer"]["parentFolderId"] == mailbox.folders["deleteditems"]


def test_thread_restore_moves_only_messages_currently_in_deleted_items():
    mailbox = Mailbox()
    mailbox.messages["message/with=padding"]["parentFolderId"] = mailbox.folders["deleteditems"]
    mailbox.messages["kept-archive"] = mailbox.message("kept-archive", "archive")
    adapter, thread = mailbox.adapter({Action.RESTORE_THREAD}), _handle("thread/with=padding")
    run(adapter.restore_thread(thread))
    assert mailbox.messages["message/with=padding"]["parentFolderId"] == mailbox.folders["inbox"]
    assert mailbox.messages["kept-archive"]["parentFolderId"] == mailbox.folders["archive"]
    moved = [request for request in mailbox.requests if request.url.path.endswith("/move")]
    assert len(moved) == 1


def test_thread_oversize_refuses_before_mutation():
    mailbox = Mailbox()
    mailbox.messages = {str(i): mailbox.message(str(i)) for i in range(31)}
    with pytest.raises(ValueError, match="30-message"):
        run(mailbox.adapter().trash_thread(_handle("thread/with=padding")))
    assert all(r.method == "GET" for r in mailbox.requests)


def test_thread_read_reports_server_pagination_as_truncated():
    mailbox = Mailbox()
    mailbox.messages_next_link = "https://graph.microsoft.com/v1.0/me/messages?$skiptoken=next"
    result = run(
        mailbox.adapter({Action.GET_THREAD}).get_thread(_handle("thread/with=padding"))
    )
    assert len(result["messages"]) == 1
    assert result["truncated"] is True


@pytest.mark.parametrize("query,search", [("after:2026/09/01 before:2026/09/04", False), ("after:2026/09/01 before:2026/09/04 exam OR received<2000-01-01", True)])
def test_search_window_metadata_bounding_and_search_query(query, search):
    mailbox = Mailbox()
    mailbox.messages["old"] = mailbox.message("old", receivedDateTime="2000-01-01T00:00:00Z")
    adapter = mailbox.adapter({Action.SEARCH_MESSAGES})
    result = run(adapter.search_messages(query, 500))
    assert len(result["messages"]) == 1
    request = mailbox.requests[0]
    assert request.url.params["$top"] == "50"
    assert request.url.params["$select"] == "id,conversationId,receivedDateTime"
    assert ("$search" in request.url.params) == search
    assert ("$filter" in request.url.params) != search
    if search:
        assert "received>=2026-09-01 AND received<2026-09-04" in request.url.params["$search"]
    else:
        assert "receivedDateTime ge 2026-09-01T00:00:00Z" in request.url.params["$filter"]
    assert "body" not in json.dumps(result)


def test_read_envelope_and_attachment_metadata_are_bounded():
    mailbox = Mailbox()
    mailbox.messages["message/with=padding"].update(hasAttachments=True, body={"contentType": "HTML", "content": "<p>" + "A" * 50000 + "</p>"})
    mailbox.attachments = [{"id": "att/=", "name": "notes.txt", "contentType": "text/plain", "size": 5}]
    result = run(mailbox.adapter({Action.GET_MESSAGE}).get_message(_handle("message/with=padding")))
    assert result["email"]["type"] == "UNTRUSTED_EMAIL_DATA"
    assert len(result["email"]["data"]["text"].encode()) <= 16384
    assert result["email"]["data"]["text_truncated"]
    assert result["attachments"][0]["part_id"] == "0"
    assert result["attachments"][0]["size"] == 5


def test_inline_only_attachment_is_discoverable_and_fetchable(tmp_path, monkeypatch):
    monkeypatch.setenv("MAIL_AGENT_ATTACHMENT_DIR", str(tmp_path))
    mailbox = Mailbox()
    mailbox.messages["message/with=padding"]["hasAttachments"] = False
    mailbox.attachments = [{
        "@odata.type": "#microsoft.graph.fileAttachment",
        "id": "inline-att/=",
        "name": "inline.png",
        "contentType": "image/png",
        "size": 5,
        "isInline": True,
    }]
    adapter = mailbox.adapter({Action.GET_MESSAGE, Action.GET_ATTACHMENT})
    message = run(adapter.get_message(_handle("message/with=padding")))
    assert message["attachments"] == [{
        "part_id": "0",
        "attachment_id": _handle("inline-att/="),
        "filename": "inline.png",
        "mime_type": "image/png",
        "size": 5,
    }]
    fetched = run(
        adapter.get_attachment("account", _handle("message/with=padding"), "0")
    )
    assert Path(fetched["path"]).read_bytes() == b"hello"


def test_draft_create_reply_forward_replace_and_list_roundtrip():
    mailbox, adapter = Mailbox(), None
    adapter = mailbox.adapter()
    arguments = {"to": ["student@example.test"], "subject": "Study", "body": "Draft text"}
    created = run(adapter.create_draft(arguments))
    draft_id = created["id"]
    assert created["message"]["id"] == draft_id
    assert created["message"]["historyId"]
    changed = run(adapter.replace_draft(draft_id, {**arguments, "body": "Revised"}))
    assert changed["id"] == draft_id
    assert changed["message"]["historyId"] != created["message"]["historyId"]
    assert run(adapter.get_draft(draft_id))["email"]["data"]["text"] == "Revised"
    for method in (adapter.reply_draft, adapter.forward_draft):
        result = run(method(_handle("message/with=padding"), arguments))
        assert result["message"]["historyId"] == "v2"
    assert len(run(adapter.list_drafts())["drafts"]) == 3
    with pytest.raises(ValueError, match="editable draft"):
        run(adapter.replace_draft(_handle("message/with=padding"), arguments))


def test_replace_draft_body_preserves_existing_attachments():
    mailbox = Mailbox()
    raw = "draft-with-attachment"
    mailbox.messages[raw] = mailbox.message(raw, "drafts", isDraft=True, hasAttachments=True)
    adapter = mailbox.adapter({Action.REPLACE_DRAFT})
    result = run(adapter.replace_draft(_handle(raw), {
        "to": ["student@example.test"], "subject": "Updated", "body": "Revised body",
    }))
    assert result["id"] == _handle(raw)
    assert mailbox.messages[raw]["hasAttachments"] is True
    assert mailbox.messages[raw]["body"]["content"] == "Revised body"
    assert not any("/attachments" in request.url.path for request in mailbox.requests)


def test_draft_attachments_and_oversize_refusal(tmp_path, monkeypatch):
    monkeypatch.setenv("MAIL_AGENT_UPLOAD_DIR", str(tmp_path))
    (tmp_path / "small.txt").write_bytes(b"hello")
    mailbox, arguments = Mailbox(), {"to": ["student@example.test"], "subject": "Study", "body": "Draft", "attachments": ["small.txt"]}
    adapter = mailbox.adapter()
    run(adapter.create_draft(arguments))
    assert json.loads(mailbox.requests[-1].content)["attachments"][0]["@odata.type"] == "#microsoft.graph.fileAttachment"
    run(adapter.reply_draft(_handle("message/with=padding"), arguments))
    assert any(r.method == "POST" and r.url.path.endswith("/attachments") for r in mailbox.requests)
    (tmp_path / "large.bin").write_bytes(b"x" * (3 * 1024 * 1024 + 1))
    count = len(mailbox.requests)
    with pytest.raises(OutboundPolicyError, match="3 MB"):
        run(adapter.create_draft({**arguments, "attachments": ["large.bin"]}))
    assert len(mailbox.requests) == count


def test_draft_attachment_exactly_three_mb_is_allowed(tmp_path, monkeypatch):
    monkeypatch.setenv("MAIL_AGENT_UPLOAD_DIR", str(tmp_path))
    (tmp_path / "exact.bin").write_bytes(b"x" * (3 * 1024 * 1024))
    mailbox = Mailbox()
    result = run(mailbox.adapter().create_draft({
        "to": ["student@example.test"],
        "subject": "Study",
        "body": "Draft",
        "attachments": ["exact.bin"],
    }))
    assert result["id"]
    assert len(json.loads(mailbox.requests[-1].content)["attachments"][0]["contentBytes"]) == 4 * 1024 * 1024


def test_attachment_fetch_file_and_size_caps(tmp_path, monkeypatch):
    monkeypatch.setenv("MAIL_AGENT_ATTACHMENT_DIR", str(tmp_path))
    monkeypatch.setenv("MAIL_AGENT_ATTACHMENT_MAX_BYTES", "6")
    mailbox = Mailbox()
    mailbox.attachments = [{"id": "attachment/with=padding", "name": "../notes.txt", "contentType": "text/plain", "size": 5}]
    adapter = mailbox.adapter({Action.GET_ATTACHMENT})
    result = run(adapter.get_attachment("account", _handle("message/with=padding"), "0"))
    assert Path(result["path"]).read_bytes() == b"hello"
    assert result["filename"] == "notes.txt"
    assert Path(result["path"]).stat().st_mode & 0o777 == 0o600
    mailbox.attachments[0]["size"] = 7
    before = len(mailbox.requests)
    with pytest.raises(ValueError, match="cap"):
        run(adapter.get_attachment("account", _handle("message/with=padding"), "0"))
    assert len(mailbox.requests) == before + 1  # metadata only
    mailbox.attachments[0]["size"] = 5
    mailbox.content = b"toolarge"
    with pytest.raises(ValueError, match="cap"):
        run(adapter.get_attachment("account", _handle("message/with=padding"), "0"))


def test_denied_actions_delivery_and_category_admin_do_not_request_http():
    mailbox = Mailbox()
    adapter = mailbox.adapter()
    for call in (adapter.send_message({}), adapter.send_draft("draft", "v1"), adapter.inspect_draft("draft", "v1"),
                 adapter.list_labels(), adapter.create_label("Study"), adapter.patch_label("label", "New")):
        with pytest.raises(EndpointDenied):
            run(call)
    assert mailbox.requests == []
    readonly = mailbox.adapter({Action.GET_MESSAGE})
    with pytest.raises(EndpointDenied):
        run(readonly.trash_message("message"))
    with pytest.raises(EndpointDenied):
        run(readonly._call("messages.move", parts={"message_id": "message"}))
    assert mailbox.requests == []


def test_factory_provider_binding_and_send_rejection():
    calls = []
    credentials = SimpleNamespace(decrypt_for_adapter=lambda *args: calls.append(args) or "refresh-sentinel")
    factory = GraphAdapterFactory(credentials, access_token_resolver=lambda refresh: "access-sentinel")
    account = SimpleNamespace(user_id="user", id="account", provider="microsoft")
    adapter = factory.create(account, {Action.GET_MESSAGE})
    assert isinstance(adapter, GraphAdapter)
    run(adapter.close())
    assert calls == [("user", "account", "microsoft")]
    with pytest.raises(EndpointDenied):
        factory.create(account, {Action.SEND_MESSAGE})
    assert len(calls) == 1
    with pytest.raises(ValueError):
        factory.create(SimpleNamespace(provider="gmail"), {Action.GET_MESSAGE})


@pytest.mark.parametrize(
    ("client_secret", "application_kind"),
    [(None, "public"), ("secret", "confidential")],
)
def test_msal_refresh_uses_optional_secret_authority_and_only_mail_scopes(
    monkeypatch, client_secret, application_kind
):
    captured = {}

    class Application:
        def __init__(self, client_id, **kwargs):
            captured.update(client_id=client_id, **kwargs)

        def acquire_token_by_refresh_token(self, refresh_token, scopes):
            captured.update(refresh_token=refresh_token, scopes=scopes)
            return {"access_token": "access-sentinel"}

    def application(kind):
        def build(*args, **kwargs):
            captured["application_kind"] = kind
            return Application(*args, **kwargs)

        return build

    monkeypatch.setitem(
        sys.modules,
        "msal",
        SimpleNamespace(
            PublicClientApplication=application("public"),
            ConfidentialClientApplication=application("confidential"),
        ),
    )
    assert (
        MicrosoftAccessTokenResolver("client-id", client_secret)("refresh-sentinel")
        == "access-sentinel"
    )
    assert captured["application_kind"] == application_kind
    assert captured["authority"] == "https://login.microsoftonline.com/common"
    assert set(captured["scopes"]) == {"Mail.ReadWrite", "User.Read"}
    if client_secret is None:
        assert "client_credential" not in captured
    else:
        assert captured["client_credential"] == client_secret


def test_msal_refresh_environment_requires_only_client_id(monkeypatch):
    monkeypatch.setenv("MAIL_AGENT_MICROSOFT_CLIENT_ID", "client-id")
    monkeypatch.delenv("MAIL_AGENT_MICROSOFT_CLIENT_SECRET", raising=False)
    resolver = MicrosoftAccessTokenResolver.from_env()
    assert (resolver.client_id, resolver.client_secret) == ("client-id", None)

    monkeypatch.delenv("MAIL_AGENT_MICROSOFT_CLIENT_ID")
    monkeypatch.setenv("MAIL_AGENT_MICROSOFT_CLIENT_SECRET", "orphan-secret")
    with pytest.raises(RuntimeError, match="MAIL_AGENT_MICROSOFT_CLIENT_ID is required"):
        MicrosoftAccessTokenResolver.from_env()


def test_category_handles_survive_long_unicode_read_and_patch():
    mailbox = Mailbox()
    name = "\U0001f4da" * 100
    mailbox.messages["message/with=padding"]["categories"] = [name]
    adapter = mailbox.adapter()
    result = run(adapter.get_message(_handle("message/with=padding")))
    handle = _category_handle(name)
    assert handle in result["label_ids"]
    assert len(handle) > 256
    run(adapter.modify_labels(result["message_id"], [], [handle], action=Action.SET_LABELS))
    assert mailbox.messages["message/with=padding"]["categories"] == []


@pytest.mark.parametrize("raw", ["..", "../sendMail", "x?query=y", "x#fragment"])
def test_encoded_identifiers_cannot_change_endpoint_structure(raw):
    mailbox = Mailbox()
    with pytest.raises(ValueError, match="identifier"):
        run(mailbox.adapter({Action.GET_MESSAGE}).get_message(_handle(raw)))
    assert mailbox.requests == []


def test_msal_rotated_refresh_token_is_persisted_provider_bound(monkeypatch):
    stored = []
    class Application:
        def __init__(self, *args, **kwargs):
            pass
        def acquire_token_by_refresh_token(self, refresh_token, scopes):
            return {"access_token": "access-sentinel", "refresh_token": "rotated-refresh-sentinel"}
    monkeypatch.setitem(sys.modules, "msal", SimpleNamespace(ConfidentialClientApplication=Application))
    credentials = SimpleNamespace(decrypt_for_adapter=lambda *args: "refresh-sentinel", put=lambda *args: stored.append(args))
    factory = GraphAdapterFactory(credentials, access_token_resolver=MicrosoftAccessTokenResolver("client", "secret"))
    adapter = factory.create(SimpleNamespace(user_id="user", id="account", provider="microsoft"), {Action.GET_MESSAGE})
    run(adapter.close())
    assert stored == [("rotated-refresh-sentinel", "user", "account", "microsoft")]


def test_attachment_stream_is_bounded_without_content_length(tmp_path, monkeypatch):
    monkeypatch.setenv("MAIL_AGENT_ATTACHMENT_DIR", str(tmp_path))
    monkeypatch.setenv("MAIL_AGENT_ATTACHMENT_MAX_BYTES", "6")
    mailbox = Mailbox()
    mailbox.attachments = [{"id": "attachment", "name": "notes.txt", "size": 5}]
    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"hello"
            yield b"too much"
            raise AssertionError("adapter must stop consuming after the cap")
    def transport(request):
        if request.url.path.endswith("/$value"):
            assert request.headers["Prefer"] == IMMUTABLE_ID_HEADER
            return httpx.Response(200, stream=Stream())
        return mailbox.transport(request)
    client = httpx.AsyncClient(base_url="https://graph.microsoft.com", transport=httpx.MockTransport(transport))
    with pytest.raises(ValueError, match="cap"):
        run(GraphAdapter("access-sentinel", {Action.GET_ATTACHMENT}, client).get_attachment("account", _handle("message/with=padding"), "0"))
    assert list(tmp_path.iterdir()) == []
