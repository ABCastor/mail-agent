"""One bounded, timestamped log for the service (not the host-management CLI)."""

from __future__ import annotations

import logging
import time
from pathlib import Path

import anyio
from starlette.requests import ClientDisconnect

from mail_agent.redaction import RUNTIME_REDACTOR


class McpNoiseFilter(logging.Filter):
    """Keep expected SDK transport/cancellation events, without alarming tracebacks."""

    def filter(self, record: logging.LogRecord) -> bool:
        if record.name == "mcp.server.streamable_http" and (
            record.getMessage() == "No response message received before stream closed"
            or record.exc_info and isinstance(
                record.exc_info[1], (ClientDisconnect, anyio.ClosedResourceError, anyio.BrokenResourceError)
            )
        ):
            record.msg = "MCP connection closed during request"
            record.args = ()
            record.exc_info = None
            record.exc_text = None
            record.levelno = logging.INFO
            record.levelname = "INFO"
        elif record.name == "root" and record.getMessage().startswith(
            "Failed to validate notification: RequestResponder must be used as a context manager. "
            "Message was: method='notifications/cancelled' "
        ):
            # SDK 1.27/1.28: cancellation can race the handler entering its context.
            # Cancellation is best effort; do not log the client's free-text reason.
            record.msg = "MCP cancellation arrived outside an active request handler (SDK race)"
            record.args = ()
            record.levelno = logging.INFO
            record.levelname = "INFO"
        return True


class ServiceFormatter(logging.Formatter):
    converter = time.gmtime

    def format(self, record: logging.LogRecord) -> str:
        # Prefix *every* physical line, including traceback lines, in UTC.
        prefix = f"{self.formatTime(record, '%Y-%m-%dT%H:%M:%SZ')} {record.levelname} {record.name}: "
        message = super().format(record)
        lines = message[:65_536].splitlines() or [""]
        truncated = len(message) > 65_536 or len(lines) > 256
        lines = lines[:256]
        if truncated:
            lines.append("[log record truncated]")
        return "\n".join(prefix + line for line in lines)


def logging_config(path: Path | None = None) -> dict:
    path = path or Path.home() / "Library" / "Logs" / "mail-agent.log"
    path.parent.mkdir(parents=True, exist_ok=True)
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "filters": {
            "mcp_noise": {"()": McpNoiseFilter},
            "redaction": {"()": lambda: RUNTIME_REDACTOR},
        },
        "formatters": {"service": {"()": ServiceFormatter, "fmt": "%(message)s"}},
        "handlers": {
            "service": {
                "class": "logging.handlers.RotatingFileHandler",
                "filename": str(path),
                "maxBytes": 2 * 1024 * 1024,
                "backupCount": 3,
                "encoding": "utf-8",
                "formatter": "service",
                "filters": ["mcp_noise", "redaction"],
            },
        },
        "root": {"handlers": ["service"], "level": "INFO"},
        "loggers": {
            "uvicorn": {"handlers": [], "level": "INFO", "propagate": True},
            "uvicorn.error": {"handlers": [], "level": "INFO", "propagate": True},
            "uvicorn.access": {"handlers": [], "level": "INFO", "propagate": True},
            # Avoid HTTP client URLs (OAuth query strings) and per-request SDK chatter.
            "httpx": {"handlers": [], "level": "WARNING", "propagate": True},
            "httpcore": {"handlers": [], "level": "WARNING", "propagate": True},
            "mcp": {"handlers": [], "level": "WARNING", "propagate": True},
        },
    }
