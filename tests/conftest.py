from __future__ import annotations

import logging
from collections.abc import AsyncGenerator, Callable
from urllib.parse import urlparse

import pytest
from litestar import Litestar
from litestar.logging import LoggingConfig
from litestar.testing import AsyncTestClient
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from app.config import Settings
from app.main import create_app


def _noop_logging_configure(_self: LoggingConfig) -> Callable[[str | None], logging.Logger]:
    return logging.getLogger


def pytest_configure(config: pytest.Config) -> None:
    """Prevent Litestar LoggingConfig from binding QueueListener to closed pytest stdout."""
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(LoggingConfig, "configure", _noop_logging_configure)
    config.add_cleanup(monkeypatch.undo)


@pytest.fixture(scope="session")
def anyio_backend() -> str:
    return "asyncio"


def _make_valkey(url: str) -> Redis:
    parsed = urlparse(url)
    db_str = parsed.path.lstrip("/")
    return Redis(
        host=parsed.hostname or "localhost",
        port=parsed.port or 6379,
        db=int(db_str) if db_str else 0,
        username=parsed.username,
        password=parsed.password,
        decode_responses=False,
    )


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        environment="development",
        cookie_secure=False,
        rate_limit_window_seconds=60,
        rate_limit_ip_max=50,
        rate_limit_login_max=20,
        lockout_threshold=5,
        lockout_duration_seconds=300,
    )


@pytest.fixture
async def db_engine(test_settings: Settings) -> AsyncGenerator[AsyncEngine]:
    engine = create_async_engine(test_settings.database_url)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def valkey_client(test_settings: Settings) -> AsyncGenerator[Redis]:
    client = _make_valkey(test_settings.valkey_url)
    try:
        yield client
    finally:
        await client.aclose()


@pytest.fixture
async def clean_state(db_engine: AsyncEngine, valkey_client: Redis) -> None:
    """Reset Postgres tables and Valkey keys before an integration test."""
    async with db_engine.begin() as conn:
        await conn.execute(text("TRUNCATE TABLE items, users CASCADE"))
    await valkey_client.flushdb()  # pyright: ignore[reportUnknownMemberType]


@pytest.fixture
async def async_client(
    test_settings: Settings,
    clean_state: None,
) -> AsyncGenerator[AsyncTestClient[Litestar]]:
    _ = clean_state
    app = create_app(test_settings)
    async with AsyncTestClient(app=app, base_url="http://testserver.local") as client:
        yield client
