"""Redaction at the logging boundary."""

from __future__ import annotations

import logging
import re
import traceback
from collections import deque
from collections.abc import Iterable
from threading import Lock


_BEARER = re.compile(r"(?i)(Bearer\s+)[^\s]+")


def redact_text(value: str, secrets_to_hide: Iterable[str] = ()) -> str:
    cleaned = _BEARER.sub(r"\1[REDACTED]", value)
    for secret in secrets_to_hide:
        if secret:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


class SecretRedactionFilter(logging.Filter):
    def __init__(self, secrets_to_hide: Iterable[str] = ()) -> None:
        super().__init__()
        self._secrets = tuple(secrets_to_hide)

    def filter(self, record: logging.LogRecord) -> bool:
        if record.name == "uvicorn.access" and isinstance(record.args, tuple):
            # uvicorn's AccessFormatter unpacks five positional args; collapsing them
            # into msg (the branch below) made every access line a logging error.
            record.args = tuple(
                redact_text(item, self._secrets) if isinstance(item, str) else item
                for item in record.args
            )
            record.msg = redact_text(str(record.msg), self._secrets)
            return True
        message = redact_text(record.getMessage(), self._secrets)
        if record.exc_info:
            detail = "".join(traceback.format_exception(*record.exc_info))
            message = f"{message}\n{redact_text(detail, self._secrets)}"
            record.exc_info = None
        record.exc_text = None
        record.msg = message
        record.args = ()
        return True


class RuntimeRedactionFilter(logging.Filter):
    MAX_SECRETS = 512

    def __init__(self) -> None:
        super().__init__()
        self._secrets: set[str] = set()
        self._order: deque[str] = deque()
        self._lock = Lock()

    def register(self, secret: str) -> None:
        if secret:
            with self._lock:
                if secret in self._secrets:
                    return
                self._secrets.add(secret)
                self._order.append(secret)
                while len(self._order) > self.MAX_SECRETS:
                    self._secrets.discard(self._order.popleft())

    def filter(self, record: logging.LogRecord) -> bool:
        with self._lock:
            secrets = tuple(self._secrets)
        delegate = SecretRedactionFilter(secrets)
        return delegate.filter(record)


RUNTIME_REDACTOR = RuntimeRedactionFilter()


def register_runtime_secret(secret: str) -> None:
    RUNTIME_REDACTOR.register(secret)


def install_runtime_redaction() -> None:
    seen: set[int] = set()
    loggers = [logging.getLogger()]
    loggers.extend(
        logger
        for logger in logging.Logger.manager.loggerDict.values()
        if isinstance(logger, logging.Logger)
    )
    for logger in loggers:
        for handler in logger.handlers:
            if id(handler) in seen:
                continue
            seen.add(id(handler))
            if RUNTIME_REDACTOR not in handler.filters:
                handler.addFilter(RUNTIME_REDACTOR)
