from __future__ import annotations

import asyncio
import logging
import sqlite3
from collections import deque

import anyio
import pytest
from starlette.testclient import TestClient

from mail_agent.app import create_app
from mail_agent.redaction import RUNTIME_REDACTOR
from test_v1_mcp import _initialize


@pytest.fixture
def service(tmp_path, monkeypatch):
    # Other OAuth fixtures register literal "code" as a secret globally. This
    # isolated service has different credentials; keep its redaction registry
    # independent without weakening any diagnostic or secret-leak assertions.
    monkeypatch.setattr(RUNTIME_REDACTOR, "_secrets", set())
    monkeypatch.setattr(RUNTIME_REDACTOR, "_order", deque())
    app = create_app(tmp_path / "service.sqlite", master_key=b"k" * 32, allowed_hosts=["testserver"])
    app.state.repository.create_user("user@example.test", "test-token", "h" * 40)
    headers = {
        "tailscale-user-login": "user@example.test",
        "authorization": "Bearer test-token",
        "accept": "application/json",
        "content-type": "application/json",
    }
    with TestClient(app) as client:
        yield app, client, headers


def test_incomplete_post_is_not_a_500_or_a_new_session(service, caplog):
    app, client, headers = service
    caplog.set_level(logging.INFO)

    async def disconnected():
        messages = []
        incoming = iter([
            {"type": "http.request", "body": b'{"jsonrpc":', "more_body": True},
            {"type": "http.disconnect"},
        ])

        async def receive():
            return next(incoming)

        async def send(message):
            messages.append(message)

        await app({
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": "POST", "scheme": "http", "path": "/mcp", "raw_path": b"/mcp",
            "query_string": b"", "root_path": "", "server": ("testserver", 80),
            "client": ("127.0.0.1", 1234),
            "headers": [(key.encode(), value.encode()) for key, value in {**headers, "host": "testserver"}.items()],
        }, receive, send)
        return messages

    messages = client.portal.call(disconnected)
    assert [m["status"] for m in messages if m["type"] == "http.response.start"] == [499]
    assert not app.state.mcp_sessions._server_instances
    assert "Error handling POST request" not in caplog.text
    assert "disconnected before request body completed" in caplog.text
    # A fresh client is unaffected.
    _initialize(client, headers)


@pytest.mark.parametrize("method", ["tools/list", "notifications/initialized"])
def test_writer_closes_during_post_returns_one_404_not_500(service, monkeypatch, method):
    app, client, headers = service
    session_id, session_headers = _initialize(client, headers)
    transport = app.state.mcp_sessions._server_instances[session_id]
    writer = transport._read_stream_writer
    original_send = writer.send

    async def close_then_send(message):
        await writer.aclose()
        await original_send(message)

    monkeypatch.setattr(writer, "send", close_then_send)
    message = {"jsonrpc": "2.0", "method": method}
    if method == "tools/list":
        message.update(id=2, params={})
    response = client.post("/mcp", headers=session_headers, json=message)
    assert response.status_code == 404
    assert response.json()["error"]["message"] == "Session not found"
    _initialize(client, headers)


def test_sdk_queued_cancellation_is_nonfatal(service, monkeypatch, caplog):
    from mcp.shared.session import RequestResponder
    import httpx

    app, client, headers = service
    _, session_headers = _initialize(client, headers)
    original = app.state.mcp_server._handle_message

    async def run():
        queued = anyio.Event()
        release = anyio.Event()

        async def delay(message, *args, **kwargs):
            if isinstance(message, RequestResponder) and message.request_id == 2:
                queued.set()
                await release.wait()
            return await original(message, *args, **kwargs)

        monkeypatch.setattr(app.state.mcp_server, "_handle_message", delay)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as http:
            pending = asyncio.create_task(http.post("/mcp", headers=session_headers, json={"jsonrpc": "2.0", "id": 2, "method": "ping"}))
            with anyio.fail_after(5):
                await queued.wait()
                cancelled = await http.post("/mcp", headers=session_headers, json={"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}})
                assert cancelled.status_code == 202
                while "RequestResponder must be used as a context manager" not in caplog.text:
                    await anyio.sleep(0.001)
                release.set()
                assert (await pending).status_code == 200
                assert (await http.post("/mcp", headers=session_headers, json={"jsonrpc": "2.0", "id": 3, "method": "ping"})).status_code == 200
    client.portal.call(run)


def test_expected_delete_and_later_posts_do_not_fail(service):
    app, client, headers = service
    _, session_headers = _initialize(client, headers)
    assert client.delete("/mcp", headers=session_headers).status_code == 200
    assert client.delete("/mcp", headers=session_headers).status_code == 404
    assert client.post("/mcp", headers=session_headers, json={"jsonrpc": "2.0", "id": 2, "method": "ping"}).status_code == 404
    _initialize(client, headers)


def test_delete_racing_inflight_post_returns_404(service, monkeypatch):
    from mcp.shared.session import RequestResponder
    import httpx

    app, client, headers = service
    _, session_headers = _initialize(client, headers)
    original = app.state.mcp_server._handle_message

    async def run():
        queued = anyio.Event()
        release = anyio.Event()

        async def delay(message, *args, **kwargs):
            if isinstance(message, RequestResponder) and message.request_id == 2:
                queued.set()
                await release.wait()
            return await original(message, *args, **kwargs)

        monkeypatch.setattr(app.state.mcp_server, "_handle_message", delay)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as http:
            pending = asyncio.create_task(http.post("/mcp", headers=session_headers, json={"jsonrpc": "2.0", "id": 2, "method": "ping"}))
            with anyio.fail_after(5):
                await queued.wait()
                assert (await http.delete("/mcp", headers=session_headers)).status_code == 200
                release.set()
                assert (await pending).status_code == 404
    client.portal.call(run)


def test_parallel_sessions_have_independent_lifecycles(service):
    _, client, headers = service
    sessions = [_initialize(client, headers)[1] for _ in range(5)]

    async def run():
        import httpx
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=client.app), base_url="http://testserver") as http:
            responses = await asyncio.gather(*[
                http.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                for h in sessions
            ])
            assert all(response.status_code == 200 for response in responses)
            assert (await http.delete("/mcp", headers=sessions[0])).status_code == 200
            alive = await http.post("/mcp", headers=sessions[1], json={"jsonrpc": "2.0", "id": 3, "method": "ping"})
            assert alive.status_code == 200
    client.portal.call(run)


@pytest.mark.parametrize("code", [sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_FULL, sqlite3.SQLITE_READONLY])
def test_storage_fault_at_auth_is_503_with_diagnostics_and_recovers(service, monkeypatch, caplog, code):
    app, client, headers = service
    original = app.state.repository.authenticate
    error = sqlite3.OperationalError("private storage detail")
    error.sqlite_errorcode = code
    error.sqlite_errorname = "SQLITE_TEST_STORAGE"

    def unavailable(*args, **kwargs):
        raise error

    monkeypatch.setattr(app.state.repository, "authenticate", unavailable)
    response = client.post("/mcp", headers=headers, json={})
    assert response.status_code == 503
    assert response.text == "Mail storage temporarily unavailable"
    assert "free_bytes=" in caplog.text
    assert f"code={code}" in caplog.text
    assert "private storage detail" not in caplog.text
    monkeypatch.setattr(app.state.repository, "authenticate", original)
    _initialize(client, headers)


def test_real_missing_database_directory_is_503_and_recovers(service, monkeypatch, tmp_path, caplog):
    app, client, headers = service
    original = app.state.database.path
    monkeypatch.setattr(app.state.database, "path", tmp_path / "absent" / "store.sqlite")
    response = client.post("/mcp", headers=headers, json={})
    assert response.status_code == 503
    assert "name=SQLITE_CANTOPEN" in caplog.text
    monkeypatch.setattr(app.state.database, "path", original)
    _initialize(client, headers)


def test_unexpected_sqlite_bug_is_not_disguised_as_storage_unavailability(service, monkeypatch):
    app, client, headers = service
    def broken(*args):
        raise sqlite3.OperationalError("no such table: users")
    monkeypatch.setattr(app.state.repository, "authenticate", broken)
    with pytest.raises(sqlite3.OperationalError, match="no such table"):
        client.post("/mcp", headers=headers, json={})


def test_unknown_stream_failure_still_raises(service, monkeypatch):
    app, client, headers = service
    _initialize(client, headers)
    async def broken(*args):
        raise anyio.ClosedResourceError
    monkeypatch.setattr(app.state.mcp_sessions, "handle_request", broken)
    with pytest.raises(anyio.ClosedResourceError):
        client.post("/mcp", headers=headers, json={})
