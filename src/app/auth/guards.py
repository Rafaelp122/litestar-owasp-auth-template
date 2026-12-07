from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from litestar import Request
from litestar.connection import ASGIConnection
from litestar.datastructures import State
from litestar.handlers import BaseRouteHandler
from litestar.middleware.authentication import (
    AbstractAuthenticationMiddleware,
    AuthenticationResult,
)

from app.auth import sessions
from app.auth.models import Role, User
from app.errors import ForbiddenError

if TYPE_CHECKING:
    from advanced_alchemy.extensions.litestar import SQLAlchemyAsyncConfig

    from app.config import Settings

logger = logging.getLogger("app.auth.guards")


class SessionAuthenticationMiddleware(AbstractAuthenticationMiddleware):
    """Resolve authenticated User from opaque Valkey session cookie."""

    def __init__(
        self,
        app: Any,
        *,
        db_config: SQLAlchemyAsyncConfig,
        settings: Settings,
        exclude: str | list[str] | None = None,
        exclude_from_auth_key: str = "exclude_from_auth",
        exclude_http_methods: Any = None,
        scopes: Any = None,
    ) -> None:
        super().__init__(
            app=app,
            exclude=exclude,
            exclude_from_auth_key=exclude_from_auth_key,
            exclude_http_methods=exclude_http_methods,
            scopes=scopes,
        )
        self.db_config = db_config
        self.settings = settings

    async def authenticate_request(
        self,
        connection: ASGIConnection[Any, Any, Any, Any],
    ) -> AuthenticationResult:
        raw_token = connection.cookies.get(self.settings.session_cookie_name)
        db_session = self.db_config.provide_session(connection.app.state, connection.scope)
        session_store = connection.app.stores.get("sessions")
        user = await sessions.authenticate_session(
            db_session,
            session_store,
            raw_token=raw_token,
            renew_for=self.settings.session_renew_seconds,
        )
        return AuthenticationResult(user=user, auth=raw_token)


async def provide_current_user(request: Request[User, str, State]) -> User:
    """Inject the authenticated User resolved by SessionAuthenticationMiddleware."""
    return request.user


async def require_admin(
    connection: ASGIConnection[Any, User, Any, State],
    _: BaseRouteHandler,
) -> None:
    """Guard enforcing ADMIN role (OWASP API5 BFLA protection)."""
    if "user" not in connection.scope:
        logger.warning(
            "authz.admin_forbidden",
            extra={"event": "authz.admin_forbidden", "reason": "missing_user"},
        )
        raise ForbiddenError("Missing authenticated user in scope.")
    user = connection.user
    if user.role != Role.ADMIN:
        logger.warning(
            "authz.admin_forbidden",
            extra={
                "event": "authz.admin_forbidden",
                "user_id": str(user.id),
                "role": str(user.role),
            },
        )
        raise ForbiddenError(
            f"User {user.id} with role '{user.role}' lacks required role '{Role.ADMIN}'."
        )
