from __future__ import annotations

import logging
import re
import subprocess
import sys
from pathlib import Path

import anyio
import pytest
from starlette.requests import ClientDisconnect

from mail_agent.redaction import RUNTIME_REDACTOR
from mail_agent.service_logging import McpNoiseFilter, ServiceFormatter


@pytest.mark.parametrize("error", [ClientDisconnect(), anyio.ClosedResourceError(), anyio.BrokenResourceError()])
def test_only_known_mcp_connection_errors_lose_tracebacks(error):
    record = logging.LogRecord("mcp.server.streamable_http", logging.ERROR, __file__, 1, "Error handling POST request", (), (type(error), error, None))
    assert McpNoiseFilter().filter(record)
    assert record.levelno == logging.INFO
    assert record.exc_info is None
    assert record.getMessage() == "MCP connection closed during request"


def test_sdk_end_of_response_stream_is_an_informational_connection_event():
    record = logging.LogRecord("mcp.server.streamable_http", logging.ERROR, __file__, 1, "No response message received before stream closed", (), None)
    McpNoiseFilter().filter(record)
    assert record.levelno == logging.INFO
    assert record.getMessage() == "MCP connection closed during request"


def test_real_exception_remains_an_error_with_timestamped_traceback():
    try:
        raise RuntimeError("actual server bug")
    except RuntimeError:
        record = logging.LogRecord("mcp.server.streamable_http", logging.ERROR, __file__, 1, "Error handling POST request", (), sys.exc_info())
    McpNoiseFilter().filter(record)
    RUNTIME_REDACTOR.filter(record)
    result = ServiceFormatter("%(message)s").format(record)
    assert "RuntimeError: actual server bug" in result
    assert "Traceback" in result
    assert record.levelno == logging.ERROR
    assert all(re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ERROR mcp.server.streamable_http:", line) for line in result.splitlines())


@pytest.mark.parametrize("message", ["x" * 200_000, "\n" * 1000])
def test_one_oversized_record_cannot_bypass_the_rotation_bound(message):
    record = logging.LogRecord("test", logging.ERROR, __file__, 1, message, (), None)
    formatted = ServiceFormatter("%(message)s").format(record)
    assert "[log record truncated]" in formatted
    assert len(formatted) < 128 * 1024
    assert len(formatted.splitlines()) <= 257


def test_cancellation_race_is_one_safe_informational_line():
    record = logging.LogRecord("root", logging.WARNING, __file__, 1,
        "Failed to validate notification: RequestResponder must be used as a context manager. "
        "Message was: method='notifications/cancelled' params={'reason': 'private-client-detail'}", (), None)
    McpNoiseFilter().filter(record)
    assert record.levelno == logging.INFO
    assert "private-client-detail" not in record.getMessage()
    unexpected = logging.LogRecord("root", logging.WARNING, __file__, 1, "Failed to validate notification: something else", (), None)
    McpNoiseFilter().filter(unexpected)
    assert unexpected.levelno == logging.WARNING


def test_access_log_redaction_remains_valid_after_multiple_handlers():
    from uvicorn.logging import AccessFormatter
    record = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1,
        '%s - "%s %s HTTP/%s" %d', ("127.0.0.1:1", "POST", "/mcp", "1.1", 200), None)
    for _ in range(3):
        RUNTIME_REDACTOR.filter(record)
        assert "POST /mcp" in ServiceFormatter("%(message)s").format(record)
        assert "POST /mcp" in AccessFormatter("%(request_line)s").format(record)
        assert len(record.args) == 5


def test_real_logging_configuration_rotates_and_captures_all_loggers(tmp_path):
    path = tmp_path / "mail-agent.log"
    script = r'''
import logging
import logging.config
import sys
from pathlib import Path
from mail_agent.redaction import register_runtime_secret
from mail_agent.service_logging import logging_config
logging.config.dictConfig(logging_config(Path(sys.argv[1])))
for i in range(17000):
    logging.info("rotation load %s %s", i, "x" * 600)
register_runtime_secret("provider-sentinel")
register_runtime_secret("link-sentinel")
logging.getLogger("uvicorn.access").info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:1", "GET", "/login?token=link-sentinel", "1.1", 200)
logging.getLogger("uvicorn.error").info("server started")
logging.getLogger("mcp.server.lowlevel.server").error("real SDK failure")
try:
    raise RuntimeError("Bearer bearer-sentinel provider-sentinel")
except RuntimeError:
    logging.exception("application failure")
logging.shutdown()
'''
    result = subprocess.run([sys.executable, "-c", script, str(path)], capture_output=True, text=True, check=True)
    assert result.stdout == result.stderr == ""
    files = sorted(tmp_path.glob("mail-agent.log*"))
    assert {file.name for file in files} == {"mail-agent.log", "mail-agent.log.1", "mail-agent.log.2", "mail-agent.log.3"}
    assert all(file.stat().st_size <= 2 * 1024 * 1024 for file in files)
    text = path.read_text()
    for sentinel in ["provider-sentinel", "bearer-sentinel", "link-sentinel"]:
        assert sentinel not in text
    for expected in ["uvicorn.access", "uvicorn.error", "real SDK failure", "Traceback", "RuntimeError", "[REDACTED]"]:
        assert expected in text
    assert all(re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ (INFO|ERROR) [\w.]+: ", line) for line in text.splitlines())


def test_serve_keeps_logging_config_instead_of_uvicorn_defaults(monkeypatch, tmp_path):
    from mail_agent import cli
    configured = []
    calls = []
    monkeypatch.setattr(cli.logging.config, "dictConfig", configured.append)
    monkeypatch.setattr(cli, "logging_config", lambda: {"test": "config"})
    app = object()
    monkeypatch.setattr(cli, "create_app", lambda *args, **kwargs: app)
    monkeypatch.setattr(cli.uvicorn, "run", lambda *args, **kwargs: calls.append((args, kwargs)))
    args = cli.parser().parse_args(["serve", "--database", str(tmp_path / "unused.sqlite")])
    assert cli.run_serve(args) == 0
    assert configured == [{"test": "config"}]
    assert calls == [((app,), {"host": "127.0.0.1", "port": 8766, "log_config": None})]
