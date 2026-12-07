from __future__ import annotations

import logging
from http import HTTPStatus
from typing import Any

from litestar import Request, Response
from litestar.exceptions import HTTPException, ValidationException
from litestar.status_codes import (
    HTTP_400_BAD_REQUEST,
    HTTP_401_UNAUTHORIZED,
    HTTP_403_FORBIDDEN,
    HTTP_404_NOT_FOUND,
    HTTP_409_CONFLICT,
    HTTP_429_TOO_MANY_REQUESTS,
    HTTP_500_INTERNAL_SERVER_ERROR,
)

logger = logging.getLogger("app.errors")
_SAFE_RESPONSE_HEADERS = frozenset({"retry-after", "allow"})


class DomainError(Exception):
    """Base domain exception separating internal context from safe client messages."""

    status_code: int = HTTP_500_INTERNAL_SERVER_ERROR
    problem_type: str = "urn:problem:domain-error"
    title: str = "Internal Server Error"
    default_public_detail: str = "An unexpected error occurred."

    def __init__(
        self,
        internal_message: str,
        *,
        public_detail: str | None = None,
    ) -> None:
        super().__init__(internal_message)
        self.internal_message = internal_message
        self.public_detail = public_detail or self.default_public_detail


class ValidationDomainError(DomainError):
    """Raised when domain input validation fails."""

    status_code = HTTP_400_BAD_REQUEST
    problem_type = "urn:problem:validation-error"
    title = "Bad Request"
    default_public_detail = "Invalid input."


class AuthError(DomainError):
    """Raised on authentication failure without leaking account existence."""

    status_code = HTTP_401_UNAUTHORIZED
    problem_type = "urn:problem:authentication-error"
    title = "Unauthorized"
    default_public_detail = "Invalid credentials."


class ForbiddenError(DomainError):
    """Raised when an authenticated caller lacks permission."""

    status_code = HTTP_403_FORBIDDEN
    problem_type = "urn:problem:forbidden"
    title = "Forbidden"
    default_public_detail = "You do not have permission to perform this action."


class NotFoundError(DomainError):
    """Raised when a requested resource does not exist or is not visible to the caller."""

    status_code = HTTP_404_NOT_FOUND
    problem_type = "urn:problem:not-found"
    title = "Not Found"
    default_public_detail = "Resource not found."


class ConflictError(DomainError):
    """Raised on uniqueness or state conflicts."""

    status_code = HTTP_409_CONFLICT
    problem_type = "urn:problem:conflict"
    title = "Conflict"
    default_public_detail = "Resource conflict."


class RateLimitError(DomainError):
    """Raised when rate limit or temporary account lockout is triggered."""

    status_code = HTTP_429_TOO_MANY_REQUESTS
    problem_type = "urn:problem:rate-limit"
    title = "Too Many Requests"
    default_public_detail = "Too many requests. Try again later."

    def __init__(
        self,
        internal_message: str,
        *,
        retry_after: int,
        public_detail: str | None = None,
    ) -> None:
        super().__init__(internal_message, public_detail=public_detail)
        self.retry_after = max(1, retry_after)


def _safe_http_phrase(status_code: int) -> str:
    try:
        return HTTPStatus(status_code).phrase
    except ValueError:
        return "Error"


def _extract_safe_headers(headers: dict[str, str] | None) -> dict[str, str] | None:
    if not headers:
        return None
    safe = {k: v for k, v in headers.items() if k.lower() in _SAFE_RESPONSE_HEADERS}
    return safe or None


def _problem_response(
    *,
    status_code: int,
    problem_type: str,
    title: str,
    detail: str,
    headers: dict[str, str] | None = None,
) -> Response[dict[str, Any]]:
    return Response(
        content={
            "type": problem_type,
            "title": title,
            "status": status_code,
            "detail": detail,
        },
        status_code=status_code,
        media_type="application/problem+json",
        headers=headers,
    )


def domain_error_to_problem(
    _request: Request[Any, Any, Any],
    exc: DomainError,
) -> Response[dict[str, Any]]:
    """Log internal context and translate DomainError into a sanitized RFC 7807 response."""
    log_fn = logger.error if exc.status_code >= HTTP_500_INTERNAL_SERVER_ERROR else logger.warning
    log_fn(
        exc.internal_message,
        extra={
            "event": "domain.error",
            "error_type": type(exc).__name__,
            "status_code": exc.status_code,
        },
    )
    headers = {"Retry-After": str(exc.retry_after)} if isinstance(exc, RateLimitError) else None
    return _problem_response(
        status_code=exc.status_code,
        problem_type=exc.problem_type,
        title=exc.title,
        detail=exc.public_detail,
        headers=headers,
    )


def validation_exception_to_problem(
    _request: Request[Any, Any, Any],
    exc: ValidationException,
) -> Response[dict[str, Any]]:
    """Log validation internals at WARNING and return a sanitized RFC 7807 response."""
    logger.warning(
        "http.validation_error",
        extra={
            "event": "http.validation_error",
            "error_type": type(exc).__name__,
            "status_code": exc.status_code,
            "internal_detail": exc.detail,
            "validation_errors": exc.extra,
        },
    )
    return _problem_response(
        status_code=exc.status_code,
        problem_type="urn:problem:validation-error",
        title=_safe_http_phrase(exc.status_code),
        detail="Request validation failed.",
    )


def http_exception_to_problem(
    _request: Request[Any, Any, Any],
    exc: HTTPException,
) -> Response[dict[str, Any]]:
    """Log HTTPException internals and return a sanitized RFC 7807 response."""
    is_server_error = exc.status_code >= HTTP_500_INTERNAL_SERVER_ERROR
    log_fn = logger.error if is_server_error else logger.warning
    log_fn(
        "http.exception",
        extra={
            "event": "http.exception",
            "error_type": type(exc).__name__,
            "status_code": exc.status_code,
            "internal_detail": exc.detail,
            "extra_details": exc.extra,
        },
    )
    phrase = _safe_http_phrase(exc.status_code)
    detail = "An unexpected error occurred." if is_server_error else phrase
    return _problem_response(
        status_code=exc.status_code,
        problem_type=f"urn:problem:http-{exc.status_code}",
        title=phrase,
        detail=detail,
        headers=_extract_safe_headers(exc.headers),
    )


def unhandled_exception_to_problem(
    _request: Request[Any, Any, Any],
    exc: Exception,
) -> Response[dict[str, Any]]:
    """Log full traceback internally and return a generic 500 RFC 7807 response."""
    logger.exception(
        "unhandled.exception",
        exc_info=exc,
        extra={
            "event": "unhandled.exception",
            "error_type": type(exc).__name__,
            "status_code": HTTP_500_INTERNAL_SERVER_ERROR,
        },
    )
    return _problem_response(
        status_code=HTTP_500_INTERNAL_SERVER_ERROR,
        problem_type="urn:problem:internal-server-error",
        title="Internal Server Error",
        detail="An unexpected error occurred.",
    )


def build_exception_handlers() -> dict[Any, Any]:
    """Build native Litestar exception_handlers returning sanitized RFC 7807 responses."""
    return {
        DomainError: domain_error_to_problem,
        ValidationException: validation_exception_to_problem,
        HTTPException: http_exception_to_problem,
        Exception: unhandled_exception_to_problem,
    }
