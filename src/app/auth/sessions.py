from __future__ import annotations

import logging
import secrets
import time
from typing import TYPE_CHECKING

import msgspec

from app.auth.domain import (
    SessionPayload,
    evaluate_rate_limit,
    hash_session_token,
)
from app.auth.models import User
from app.errors import AuthError, RateLimitError

if TYPE_CHECKING:
    from uuid import UUID

    from litestar.stores.base import Store
    from redis.asyncio import Redis
    from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger("app.auth.sessions")

_INCR_WITH_EXPIRE_LUA = """
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
local ttl = redis.call('TTL', KEYS[1])
return {current, ttl}
"""


async def record_counter_window(
    valkey: Redis,
    key: str,
    *,
    window_seconds: int,
) -> tuple[int, int]:
    """Atomically increment a fixed-window counter in Valkey and return (count, ttl)."""
    result = await valkey.eval(_INCR_WITH_EXPIRE_LUA, 1, key, str(window_seconds))  # type: ignore[misc]
    count_raw, ttl_raw = result  # type: ignore[misc]
    return int(count_raw), int(ttl_raw)


async def check_rate_limit(
    valkey: Redis,
    key: str,
    *,
    limit: int,
    window_seconds: int,
) -> None:
    """Enforce atomic fixed-window rate limiting in Valkey."""
    count, ttl_seconds = await record_counter_window(
        valkey,
        key,
        window_seconds=window_seconds,
    )
    decision = evaluate_rate_limit(
        count=count,
        ttl_seconds=ttl_seconds,
        limit=limit,
        window_seconds=window_seconds,
    )
    if not decision.allowed:
        logger.warning(
            "auth.rate_limited",
            extra={
                "event": "auth.rate_limited",
                "rate_limit_key": key,
                "count": count,
                "limit": limit,
                "retry_after": decision.retry_after,
            },
        )
        msg = (
            f"Rate limit exceeded for key '{key}': count={count}, "
            f"limit={limit}, retry_after={decision.retry_after}s."
        )
        raise RateLimitError(msg, retry_after=decision.retry_after)


async def create_session(
    session_store: Store,
    *,
    user: User,
    ttl_seconds: int,
) -> str:
    """Issue an opaque session token and persist only its SHA-256 digest in Valkey."""
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_session_token(raw_token)
    payload = SessionPayload(
        user_id=user.id,
        role=user.role,
        session_version=user.session_version,
        issued_at=int(time.time()),
    )
    await session_store.set(
        token_hash,
        msgspec.json.encode(payload),
        expires_in=ttl_seconds,
    )
    return raw_token


async def authenticate_session(
    db: AsyncSession,
    session_store: Store,
    *,
    raw_token: str | None,
    renew_for: int | None,
) -> User:
    """Resolve and validate an active user from an opaque session cookie."""
    if not raw_token:
        raise AuthError("Missing session cookie.", public_detail="Authentication required.")

    token_hash = hash_session_token(raw_token)
    raw_payload = await session_store.get(token_hash, renew_for=renew_for)
    if raw_payload is None:
        raise AuthError(
            f"Session hash '{token_hash[:12]}...' not found or expired.",
            public_detail="Authentication required.",
        )

    try:
        payload = msgspec.json.decode(raw_payload, type=SessionPayload)
    except msgspec.DecodeError as exc:
        await session_store.delete(token_hash)
        raise AuthError(
            f"Corrupt session payload for hash '{token_hash[:12]}...'.",
            public_detail="Authentication required.",
        ) from exc

    user = await db.get(User, payload.user_id)
    if user is None or not user.is_active or user.session_version != payload.session_version:
        await session_store.delete(token_hash)
        actual_version = user.session_version if user is not None else None
        msg = (
            f"Session invalidated for user {payload.user_id}: "
            f"payload_version={payload.session_version}, expected={actual_version}."
        )
        raise AuthError(msg, public_detail="Authentication required.")

    return user


async def logout_session(
    session_store: Store,
    *,
    raw_token: str | None,
    user_id: UUID | None = None,
    emit_log: bool = True,
) -> None:
    """Revoke the current session from Valkey."""
    if raw_token:
        await session_store.delete(hash_session_token(raw_token))
        if emit_log:
            extra: dict[str, object] = {"event": "auth.logout"}
            if user_id is not None:
                extra["user_id"] = str(user_id)
            logger.info("auth.logout", extra=extra)


async def logout_all_sessions(
    db: AsyncSession,
    session_store: Store,
    *,
    user: User,
    raw_token: str | None,
) -> None:
    """Invalidate all sessions for a user by bumping session_version."""
    user.session_version += 1
    await db.flush()
    if raw_token:
        await session_store.delete(hash_session_token(raw_token))
    logger.info(
        "auth.logout_all",
        extra={"event": "auth.logout_all", "user_id": str(user.id)},
    )
