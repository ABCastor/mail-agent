"""HTTP failure boundaries around the MCP SDK and SQLite-backed authentication."""

from __future__ import annotations

import logging
import shutil
import sqlite3
from pathlib import Path

import anyio
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.streamable_http import StreamableHTTPServerTransport
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send


logger = logging.getLogger(__name__)


class McpHttpBoundary:
    def __init__(self, sessions: StreamableHTTPSessionManager) -> None:
        self.sessions = sessions

    @staticmethod
    def _closed(transport: StreamableHTTPServerTransport | None) -> bool:
        # SDK 1.x has no public transport factory/closed-session probe. Keep this
        # compatibility check here, and exercise it against the real SDK in tests.
        if transport is None:
            return False
        if transport.is_terminated:
            return True
        writer = transport._read_stream_writer
        if writer is None:
            return False
        stats = writer.statistics()
        return stats.open_send_streams == 0 or stats.open_receive_streams == 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive)
        session_id = request.headers.get("mcp-session-id")
        transport = self.sessions._server_instances.get(session_id)
        if self._closed(transport):
            await self._expired(scope, receive, send)
            return

        if request.method == "POST":
            # The SDK catches ClientDisconnect as an internal error, emits a 500,
            # and forwards it into the session. Read before dispatch instead: an
            # incomplete body must not create or poison a session.
            try:
                body = await request.body()
            except ClientDisconnect:
                logger.info("MCP client disconnected before request body completed")
                await Response(status_code=499)(scope, receive, send)
                return
            original_receive = receive
            delivered = False

            async def replay() -> Message:
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await original_receive()

            receive = replay

        if request.method not in {"POST", "DELETE"}:
            # GET may be a long-lived SSE stream: never buffer it.
            await self.sessions.handle_request(scope, receive, send)
            return

        # JSON mode POST/DELETE responses are not streams. Delay sending until the
        # SDK returns: it can send a 202/500 and *then* raise on a closed writer.
        messages: list[Message] = []

        async def capture(message: Message) -> None:
            messages.append(message)

        try:
            await self.sessions.handle_request(scope, receive, capture)
        except (anyio.ClosedResourceError, anyio.BrokenResourceError):
            if not self._closed(transport):
                raise
            await self._expired(scope, receive, send)
            return
        if self._closed(transport) and any(
            message["type"] == "http.response.start" and message["status"] == 500
            for message in messages
        ):
            await self._expired(scope, receive, send)
            return
        for message in messages:
            await send(message)

    async def _expired(self, scope: Scope, receive: Receive, send: Send) -> None:
        logger.info("MCP request reached a closed session; client must initialize again")
        await JSONResponse(
            {"jsonrpc": "2.0", "id": "server-error", "error": {"code": -32600, "message": "Session not found"}},
            status_code=404,
        )(scope, receive, send)


class StorageFailureMiddleware:
    def __init__(self, app: ASGIApp, database_path: Path | str) -> None:
        self.app = app
        self.database_path = Path(database_path)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        started = False

        async def track(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, track)
        except sqlite3.OperationalError as error:
            code = getattr(error, "sqlite_errorcode", 0)
            if scope["type"] != "http" or started or code & 0xFF not in {
                sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_FULL,
                sqlite3.SQLITE_READONLY,
            }:
                raise
            try:
                free = shutil.disk_usage(self.database_path.parent).free
            except OSError:
                free = "unknown"
            logger.error(
                "SQLite storage unavailable code=%s name=%s free_bytes=%s; check disk space, permissions and volume availability",
                code, getattr(error, "sqlite_errorname", "unknown"), free,
            )
            # No retry: a mutation may already have reached the provider. The
            # caller must retain its original idempotency nonce when retrying.
            await PlainTextResponse("Mail storage temporarily unavailable", status_code=503)(scope, receive, send)
