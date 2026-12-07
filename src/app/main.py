from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from urllib.parse import urlparse

from advanced_alchemy.extensions.litestar import SQLAlchemyAsyncConfig, SQLAlchemyPlugin
from litestar import Litestar, get
from litestar.config.csrf import CSRFConfig
from litestar.datastructures import MutableScopeHeaders
from litestar.di import Provide
from litestar.middleware import DefineMiddleware
from litestar.stores.redis import RedisStore
from litestar.types import Message, Scope
from redis.asyncio import Redis

from app.auth.guards import (
    SessionAuthenticationMiddleware,
    provide_current_user,
)
from app.auth.routes import (
    AdminController,
    AuthController,
)
from app.config import Settings
from app.errors import build_problem_details_plugin
from app.items.routes import ItemController
from app.logging import RequestLoggingMiddleware, configure_logging


async def _add_security_headers(message: Message, scope: Scope) -> None:
    if message["type"] == "http.response.start":
        headers = MutableScopeHeaders.from_message(message=message)
        headers["X-Content-Type-Options"] = "nosniff"
        headers["X-Frame-Options"] = "DENY"
        headers["Referrer-Policy"] = "no-referrer"
        if scope["path"].startswith("/api/v1/auth"):
            headers["Cache-Control"] = "no-store"


@get("/api/v1/health", exclude_from_auth=True, exclude_from_csrf=True)
async def health() -> dict[str, str]:
    """Liveness check endpoint."""
    return {"status": "ok"}


def _create_valkey_client(url: str) -> Redis:
    parsed = urlparse(url)
    db_str = parsed.path.lstrip("/")
    return Redis(
        host=parsed.hostname or "localhost",
        port=parsed.port or 6379,
        db=int(db_str) if db_str else 0,
        username=parsed.username,
        password=parsed.password,
        ssl=parsed.scheme in {"rediss", "valkeys"},
        decode_responses=False,
    )


def create_app(settings: Settings | None = None) -> Litestar:
    """Create the configured Litestar application using native batteries."""
    active_settings = settings or Settings()
    configure_logging()
    db_config = SQLAlchemyAsyncConfig(
        connection_string=active_settings.database_url,
        before_send_handler="autocommit",
    )

    @asynccontextmanager
    async def app_lifespan(app: Litestar) -> AsyncGenerator[None]:
        valkey = _create_valkey_client(active_settings.valkey_url)
        app.state.valkey = valkey
        app.stores.register(
            "sessions",
            RedisStore(redis=valkey, namespace="auth:sess", handle_client_shutdown=False),
            allow_override=True,
        )
        try:
            yield
        finally:
            await valkey.aclose()

    csrf_config = CSRFConfig(
        secret=active_settings.secret_key,
        cookie_name="csrftoken",
        header_name="x-csrftoken",
        cookie_secure=active_settings.cookie_secure,
        cookie_httponly=False,
        cookie_samesite="lax",
    )

    auth_middleware = DefineMiddleware(
        SessionAuthenticationMiddleware,
        db_config=db_config,
        settings=active_settings,
        exclude=["^/api/v1/health$", "^/schema"],
    )

    litestar_app = Litestar(
        route_handlers=[health, AuthController, AdminController, ItemController],
        lifespan=[app_lifespan],
        csrf_config=csrf_config,
        middleware=[auth_middleware],
        before_send=[_add_security_headers],
        dependencies={
            "current_user": Provide(provide_current_user),
            "settings": Provide(lambda: active_settings, sync_to_thread=False),
        },
        plugins=[
            SQLAlchemyPlugin(config=db_config),
            build_problem_details_plugin(),
        ],
        debug=False,
        logging_config=None,
    )
    litestar_app.asgi_handler = RequestLoggingMiddleware(litestar_app.asgi_handler)
    return litestar_app


app = create_app()
