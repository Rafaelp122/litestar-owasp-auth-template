from __future__ import annotations

import json
import logging
import re
import sys
import time
import uuid
from collections.abc import Mapping
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, TextIO, cast

from litestar.datastructures import MutableScopeHeaders
from litestar.logging import LoggingConfig

if TYPE_CHECKING:
    from litestar.types import ASGIApp, Message, Receive, Scope, Send

request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)

_SENSITIVE_KEY_PARTS = (
    "password",
    "token",
    "secret",
    "cookie",
    "authorization",
    "csrf",
    "session_id",
)
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_STANDARD_LOG_ATTRS = frozenset(
    {
        *logging.LogRecord("", 0, "", 0, "", (), None).__dict__.keys(),
        "asctime",
        "message",
        "taskName",
    }
)


def get_request_id() -> str | None:
    """Return the active correlation request_id bound to the current context."""
    return request_id_var.get()


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(part in lowered for part in _SENSITIVE_KEY_PARTS)


def _sanitize_value(value: Any, *, key: str = "") -> Any:
    if key and _is_sensitive_key(key):
        return "[REDACTED]"
    if isinstance(value, Mapping):
        mapping = cast("Mapping[object, object]", value)
        return {str(k): _sanitize_value(v, key=str(k)) for k, v in mapping.items()}
    if isinstance(value, list | tuple):
        items = cast("list[object] | tuple[object, ...]", value)
        return [_sanitize_value(item) for item in items]
    return value


def _json_default(value: Any) -> str:
    return str(value)


class JsonFormatter(logging.Formatter):
    """Emit structured single-line JSON logs with request correlation and redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "request_id": getattr(record, "request_id", None) or request_id_var.get(),
        }

        for attr_key, attr_val in record.__dict__.items():
            if attr_key in _STANDARD_LOG_ATTRS or attr_key.startswith("_") or attr_key in payload:
                continue
            payload[attr_key] = _sanitize_value(attr_val, key=attr_key)

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, default=_json_default, ensure_ascii=False)


class _AppJsonStreamHandler(logging.StreamHandler[TextIO]):
    """Stdout StreamHandler tracking active sys.stdout so dictConfig/capsys compose cleanly."""

    def __init__(self, stream: TextIO | None = None) -> None:
        super().__init__(stream or sys.stdout)

    def emit(self, record: logging.LogRecord) -> None:
        self.stream = sys.stdout
        super().emit(record)


_BASE_RECORD_FACTORY = logging.getLogRecordFactory()


def _request_id_record_factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
    record = _BASE_RECORD_FACTORY(*args, **kwargs)
    if not hasattr(record, "request_id"):
        record.request_id = request_id_var.get()
    return record


def install_request_id_record_factory() -> None:
    """Install the LogRecord factory once to enrich all log records with request_id."""
    if logging.getLogRecordFactory() is not _request_id_record_factory:
        logging.setLogRecordFactory(_request_id_record_factory)


def build_logging_config(level: str = "INFO") -> LoggingConfig:
    """Return Litestar LoggingConfig for structured JSON logs on the app logger."""
    normalized = level.upper()
    if not isinstance(getattr(logging, normalized, None), int):
        normalized = "INFO"
    install_request_id_record_factory()
    return LoggingConfig(
        configure_root_logger=False,
        log_exceptions="never",
        exception_logging_handler=None,
        formatters={
            "json": {
                "()": "app.logging.JsonFormatter",
            }
        },
        handlers={
            "app_json": {
                "class": "app.logging._AppJsonStreamHandler",
                "formatter": "json",
                "level": normalized,
            }
        },
        loggers={
            "app": {
                "handlers": ["app_json"],
                "level": normalized,
                "propagate": True,
            }
        },
    )


def configure_logging(level: str = "INFO") -> None:
    """Configure stdlib JSON logging on the app logger while preserving pytest caplog."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    if not isinstance(numeric_level, int):
        numeric_level = logging.INFO

    install_request_id_record_factory()

    app_logger = logging.getLogger("app")
    for existing in list(app_logger.handlers):
        if isinstance(existing, _AppJsonStreamHandler):
            app_logger.removeHandler(existing)

    handler = _AppJsonStreamHandler()
    handler.setFormatter(JsonFormatter())
    handler.setLevel(numeric_level)
    app_logger.addHandler(handler)
    app_logger.setLevel(numeric_level)
    app_logger.propagate = True


def _resolve_request_id(scope: Scope) -> str:
    for raw_name, raw_value in scope["headers"]:
        if raw_name.lower() == b"x-request-id":
            candidate = raw_value.decode("latin-1").strip()
            if _REQUEST_ID_RE.fullmatch(candidate):
                return candidate
            break
    return str(uuid.uuid4())


class RequestLoggingMiddleware:
    """ASGI middleware binding X-Request-ID and logging completed HTTP requests."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self._logger = logging.getLogger("app.http")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = _resolve_request_id(scope)
        token = request_id_var.set(request_id)
        start = time.perf_counter()
        status_code = 500

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                headers = MutableScopeHeaders.from_message(message=message)
                headers["X-Request-ID"] = request_id
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            self._logger.info(
                "http.request.completed",
                extra={
                    "event": "http.request.completed",
                    "method": scope["method"],
                    "path": scope["path"],
                    "status_code": status_code,
                    "duration_ms": duration_ms,
                },
            )
            request_id_var.reset(token)
