from __future__ import annotations

from litestar.plugins.problem_details import (
    ProblemDetailsConfig,
    ProblemDetailsException,
    ProblemDetailsPlugin,
)
from litestar.status_codes import (
    HTTP_400_BAD_REQUEST,
    HTTP_401_UNAUTHORIZED,
    HTTP_403_FORBIDDEN,
    HTTP_404_NOT_FOUND,
    HTTP_409_CONFLICT,
    HTTP_429_TOO_MANY_REQUESTS,
    HTTP_500_INTERNAL_SERVER_ERROR,
)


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


def domain_error_to_problem(exc: DomainError) -> ProblemDetailsException:
    """Translate any DomainError into an RFC 7807 / RFC 9457 ProblemDetailsException."""
    headers = {"Retry-After": str(exc.retry_after)} if isinstance(exc, RateLimitError) else None
    return ProblemDetailsException(
        status_code=exc.status_code,
        type_=exc.problem_type,
        title=exc.title,
        detail=exc.public_detail,
        headers=headers,
    )


def build_problem_details_plugin() -> ProblemDetailsPlugin:
    """Configure ProblemDetailsPlugin for domain and Litestar HTTP exceptions."""
    return ProblemDetailsPlugin(
        ProblemDetailsConfig(
            enable_for_all_http_exceptions=True,
            exception_to_problem_detail_map={
                DomainError: domain_error_to_problem,
                ValidationDomainError: domain_error_to_problem,
                AuthError: domain_error_to_problem,
                ForbiddenError: domain_error_to_problem,
                NotFoundError: domain_error_to_problem,
                ConflictError: domain_error_to_problem,
                RateLimitError: domain_error_to_problem,
            },
        )
    )
