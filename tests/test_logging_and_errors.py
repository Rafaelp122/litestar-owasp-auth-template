from __future__ import annotations

import json
import logging
from io import StringIO
from typing import Any
from uuid import uuid4

import pytest
from litestar import Litestar, get
from litestar.exceptions import HTTPException, ValidationException
from litestar.testing import AsyncTestClient

from app.config import Settings
from app.logging import JsonFormatter, configure_logging, request_id_var
from app.main import create_app

_LEAK_MARKERS = (
    "postgres",
    "valkey",
    "auth:rl:",
    "session_version",
    "token_hash",
    "Validation failed for",
    "forbid_unknown_fields",
    "Extra inputs",
    "Object contains unknown field",
)


def _assert_no_leaks(payload_text: str) -> None:
    lowered = payload_text.lower()
    for marker in _LEAK_MARKERS:
        assert marker.lower() not in lowered, f"Leaked internal marker {marker!r} in {payload_text}"


def _parse_json_lines(records: list[logging.LogRecord]) -> list[dict[str, Any]]:
    formatter = JsonFormatter()
    return [json.loads(formatter.format(record)) for record in records]


def test_json_formatter_includes_request_id_and_redacts_sensitive_extras() -> None:
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())

    test_logger = logging.getLogger("app.test.redaction")
    test_logger.setLevel(logging.INFO)
    test_logger.addHandler(handler)
    test_logger.propagate = False

    token = request_id_var.set("req-abc-123")
    try:
        test_logger.warning(
            "sensitive test",
            extra={
                "event": "test.redaction",
                "password": "my-raw-password",
                "raw_token": "my-raw-token",
                "client_secret": "my-secret",
                "cookie": "session_id=raw",
                "authorization": "Bearer abc",
                "csrf_token": "csrf-val",
                "session_id": "sess-raw",
                "nested": {"password": "inner", "user_id": "u-1"},
                "email_hash": "sha256-safe",
            },
        )
    finally:
        request_id_var.reset(token)
        test_logger.removeHandler(handler)

    line = stream.getvalue().strip()
    parsed = json.loads(line)
    assert parsed["level"] == "WARNING"
    assert parsed["logger"] == "app.test.redaction"
    assert parsed["message"] == "sensitive test"
    assert parsed["request_id"] == "req-abc-123"
    assert parsed["event"] == "test.redaction"
    assert parsed["email_hash"] == "sha256-safe"

    for secret_val in (
        "my-raw-password",
        "my-raw-token",
        "my-secret",
        "session_id=raw",
        "Bearer abc",
        "csrf-val",
        "sess-raw",
        "inner",
    ):
        assert secret_val not in line

    assert parsed["password"] == "[REDACTED]"
    assert parsed["raw_token"] == "[REDACTED]"
    assert parsed["client_secret"] == "[REDACTED]"
    assert parsed["cookie"] == "[REDACTED]"
    assert parsed["authorization"] == "[REDACTED]"
    assert parsed["csrf_token"] == "[REDACTED]"
    assert parsed["session_id"] == "[REDACTED]"
    assert parsed["nested"] == {"password": "[REDACTED]", "user_id": "u-1"}


def test_configure_logging_preserves_caplog_propagation(
    caplog: pytest.LogCaptureFixture,
) -> None:
    configure_logging("INFO")
    with caplog.at_level(logging.INFO, logger="app"):
        logging.getLogger("app.test.caplog").info(
            "caplog check",
            extra={"event": "test.caplog"},
        )
    assert any(r.message == "caplog check" for r in caplog.records)


@pytest.mark.anyio
async def test_request_id_propagation_and_http_completion_log(
    async_client: AsyncTestClient[Litestar],
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    configure_logging("INFO")
    with caplog.at_level(logging.INFO, logger="app"):
        resp = await async_client.get("/api/v1/health", headers={"X-Request-ID": "trace-42"})
        assert resp.status_code == 200
        assert resp.headers.get("x-request-id") == "trace-42"

        # Unsafe header value with newline must be ignored and replaced.
        resp_unsafe = await async_client.get(
            "/api/v1/health",
            headers={"X-Request-ID": "bad\nvalue"},
        )
        assert resp_unsafe.status_code == 200
        generated_id = resp_unsafe.headers.get("x-request-id")
        assert generated_id is not None
        assert generated_id != "bad\nvalue"

    stdout_lines = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line]
    assert any(
        line.get("event") == "http.request.completed" and line.get("request_id") == "trace-42"
        for line in stdout_lines
    )

    entries = _parse_json_lines(caplog.records)
    completed = [
        e
        for e in entries
        if e.get("event") == "http.request.completed" and e.get("request_id") == "trace-42"
    ]
    assert len(completed) == 1
    assert completed[0]["method"] == "GET"
    assert completed[0]["path"] == "/api/v1/health"
    assert completed[0]["status_code"] == 200
    assert isinstance(completed[0]["duration_ms"], float)


@pytest.mark.anyio
async def test_security_events_and_internal_error_logging_without_secret_leaks(
    clean_state: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _ = clean_state
    settings = Settings(
        environment="development",
        cookie_secure=False,
        rate_limit_window_seconds=60,
        rate_limit_ip_max=20,
        rate_limit_login_max=20,
        lockout_threshold=2,
        lockout_duration_seconds=120,
    )
    app = create_app(settings)

    with caplog.at_level(logging.INFO, logger="app"):
        async with AsyncTestClient(app=app, base_url="http://testserver.local") as client:
            password = "super-secret-password-123"
            reg = await client.post(
                "/api/v1/auth/register",
                json={"email": "events@example.com", "password": password},
                headers={"X-Request-ID": "req-reg-1"},
            )
            assert reg.status_code == 202

            # Login succeed + logout
            login = await client.post(
                "/api/v1/auth/login",
                json={"email": "events@example.com", "password": password},
                headers={"X-Request-ID": "req-login-1"},
            )
            assert login.status_code == 200
            raw_session_cookie = client.cookies.get("session_id")
            assert raw_session_cookie is not None

            me = await client.get("/api/v1/auth/me")
            assert me.status_code == 200
            csrf = client.cookies.get("csrftoken")
            assert csrf is not None

            # BFLA 403 -> authz.admin_forbidden + sanitized 403
            forbidden = await client.get(
                "/api/v1/admin/users",
                headers={"X-Request-ID": "req-bfla-1"},
            )
            assert forbidden.status_code == 403
            assert forbidden.headers["content-type"].startswith("application/problem+json")
            _assert_no_leaks(forbidden.text)

            # IDOR / missing item 404 -> authz.idor_not_found + sanitized 404
            missing_id = uuid4()
            not_found = await client.get(
                f"/api/v1/items/{missing_id}",
                headers={"X-Request-ID": "req-idor-1"},
            )
            assert not_found.status_code == 404
            assert not_found.headers["content-type"].startswith("application/problem+json")
            _assert_no_leaks(not_found.text)

            # Password change -> auth.password_changed
            new_password = "changed-secret-password-456"
            pw_resp = await client.post(
                "/api/v1/auth/password",
                json={"current_password": password, "new_password": new_password},
                headers={"x-csrftoken": csrf, "X-Request-ID": "req-pw-1"},
            )
            assert pw_resp.status_code == 200
            rotated_cookie = client.cookies.get("session_id")
            assert rotated_cookie is not None

            # Logout -> auth.logout
            await client.get("/api/v1/auth/me")
            csrf_after_pw = client.cookies.get("csrftoken")
            assert csrf_after_pw is not None
            out = await client.post(
                "/api/v1/auth/logout",
                headers={"x-csrftoken": csrf_after_pw, "X-Request-ID": "req-out-1"},
            )
            assert out.status_code == 200

            # Login again & logout-all -> auth.logout_all
            login2 = await client.post(
                "/api/v1/auth/login",
                json={"email": "events@example.com", "password": new_password},
            )
            assert login2.status_code == 200
            await client.get("/api/v1/auth/me")
            csrf2 = client.cookies.get("csrftoken")
            assert csrf2 is not None
            out_all = await client.post(
                "/api/v1/auth/logout-all",
                headers={"x-csrftoken": csrf2, "X-Request-ID": "req-outall-1"},
            )
            assert out_all.status_code == 200

            # Failed logins -> auth.login.failed then auth.login.locked (429 + Retry-After)
            bad1 = await client.post(
                "/api/v1/auth/login",
                json={"email": "events@example.com", "password": "wrong-password-123"},
                headers={"X-Request-ID": "req-fail-1"},
            )
            assert bad1.status_code == 401
            _assert_no_leaks(bad1.text)

            locked = await client.post(
                "/api/v1/auth/login",
                json={"email": "events@example.com", "password": "wrong-password-123"},
                headers={"X-Request-ID": "req-lock-1"},
            )
            assert locked.status_code == 429
            assert int(locked.headers["retry-after"]) > 0
            _assert_no_leaks(locked.text)

    # Also verify no raw secrets anywhere in formatted JSON logs.
    formatter = JsonFormatter()
    formatted_lines = [formatter.format(r) for r in caplog.records]
    all_log_text = "\n".join(formatted_lines)
    for forbidden_secret in (
        password,
        new_password,
        raw_session_cookie,
        rotated_cookie,
        "events@example.com",
    ):
        assert forbidden_secret not in all_log_text

    entries = [json.loads(line) for line in formatted_lines]
    events = {e.get("event") for e in entries}
    for expected_event in (
        "auth.register.accepted",
        "auth.login.succeeded",
        "auth.login.failed",
        "auth.login.locked",
        "auth.logout",
        "auth.logout_all",
        "auth.password_changed",
        "authz.admin_forbidden",
        "authz.idor_not_found",
        "domain.error",
    ):
        assert expected_event in events

    # Domain errors must log internal_message with matching request_id.
    domain_logs = [e for e in entries if e.get("event") == "domain.error"]
    assert any(
        e.get("request_id") == "req-bfla-1" and "lacks required role" in e.get("message", "")
        for e in domain_logs
    )
    assert any(
        e.get("request_id") == "req-idor-1" and str(missing_id) in e.get("message", "")
        for e in domain_logs
    )
    assert any(
        e.get("request_id") == "req-lock-1" and "locked after" in e.get("message", "")
        for e in domain_logs
    )


@pytest.mark.anyio
async def test_rate_limit_logs_internal_key_but_sanitizes_429_response(
    clean_state: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _ = clean_state
    settings = Settings(
        environment="development",
        cookie_secure=False,
        rate_limit_window_seconds=60,
        rate_limit_ip_max=1,
        rate_limit_login_max=1,
        lockout_threshold=10,
    )
    app = create_app(settings)

    with caplog.at_level(logging.INFO, logger="app"):
        async with AsyncTestClient(app=app, base_url="http://testserver.local") as client:
            first = await client.post(
                "/api/v1/auth/register",
                json={"email": "rl1@example.com", "password": "strong-password-123"},
            )
            assert first.status_code == 202

            throttled = await client.post(
                "/api/v1/auth/register",
                json={"email": "rl2@example.com", "password": "strong-password-123"},
                headers={"X-Request-ID": "req-rl-429"},
            )
            assert throttled.status_code == 429
            assert throttled.headers["content-type"].startswith("application/problem+json")
            assert int(throttled.headers["retry-after"]) > 0
            _assert_no_leaks(throttled.text)

    entries = _parse_json_lines(caplog.records)
    rl_logs = [e for e in entries if e.get("event") == "auth.rate_limited"]
    assert len(rl_logs) == 1
    assert rl_logs[0]["request_id"] == "req-rl-429"
    assert rl_logs[0]["rate_limit_key"].startswith("auth:rl:register:")

    domain_rl = [
        e
        for e in entries
        if e.get("event") == "domain.error" and e.get("request_id") == "req-rl-429"
    ]
    assert len(domain_rl) == 1
    assert "auth:rl:register:" in domain_rl[0]["message"]


@pytest.mark.anyio
async def test_sanitized_http_validation_401_404_422_and_500_responses(
    test_settings: Settings,
    clean_state: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _ = clean_state
    app = create_app(test_settings)

    @get("/api/v1/test-boom-500", exclude_from_auth=True, exclude_from_csrf=True)
    async def boom_500() -> dict[str, str]:
        raise RuntimeError("postgres connection refused at valkey token_hash session_version")

    @get("/api/v1/test-val-422", exclude_from_auth=True, exclude_from_csrf=True)
    async def val_422() -> dict[str, str]:
        raise ValidationException(
            detail="Internal msgspec failure on auth:rl:key",
            status_code=422,
            extra=[{"message": "postgres token_hash leaked", "key": "token_hash"}],
        )

    @get("/api/v1/test-http-503", exclude_from_auth=True, exclude_from_csrf=True)
    async def http_503() -> dict[str, str]:
        raise HTTPException(
            status_code=503,
            detail="valkey cluster unreachable",
            headers={"Retry-After": "15", "X-Internal-Secret": "do-not-expose"},
            extra={"node": "valkey-1"},
        )

    app.register(boom_500)
    app.register(val_422)
    app.register(http_503)

    with caplog.at_level(logging.INFO, logger="app"):
        async with AsyncTestClient(app=app, base_url="http://testserver.local") as client:
            # 1. 401 unauthenticated (also verify no session_version / token_hash leak)
            r_401 = await client.get("/api/v1/auth/me", headers={"X-Request-ID": "req-401"})
            assert r_401.status_code == 401
            assert r_401.headers["content-type"].startswith("application/problem+json")
            _assert_no_leaks(r_401.text)
            assert r_401.json()["detail"] == "Authentication required."

            # 2. Stale/corrupt session cookie -> 401 without token_hash leak
            client.cookies.set("session_id", "invalid-raw-session-token")
            r_401_bad_cookie = await client.get("/api/v1/auth/me")
            assert r_401_bad_cookie.status_code == 401
            _assert_no_leaks(r_401_bad_cookie.text)
            client.cookies.clear()

            # 3. Invalid JSON body -> sanitized RFC 7807 (no raw parser details)
            r_bad_json = await client.post(
                "/api/v1/auth/login",
                content=b"{broken-json",
                headers={"content-type": "application/json", "X-Request-ID": "req-bad-json"},
            )
            assert r_bad_json.status_code in (400, 422)
            assert r_bad_json.headers["content-type"].startswith("application/problem+json")
            assert r_bad_json.json()["detail"] == "Bad Request"
            assert "JSON is malformed" not in r_bad_json.text
            assert "extra" not in r_bad_json.json()
            _assert_no_leaks(r_bad_json.text)

            # 4. Extra unknown field -> sanitized RFC 7807
            r_extra = await client.post(
                "/api/v1/auth/login",
                json={"email": "a@b.com", "password": "strong-password-123", "unexpected": 1},
                headers={"X-Request-ID": "req-extra-field"},
            )
            assert r_extra.status_code in (400, 422)
            assert r_extra.headers["content-type"].startswith("application/problem+json")
            assert r_extra.json()["detail"] == "Request validation failed."
            assert "unexpected" not in r_extra.text
            assert "extra" not in r_extra.json()
            _assert_no_leaks(r_extra.text)

            # 5. Non-UUID path segment -> 404 Not Found; invalid query type -> ValidationException
            await client.post(
                "/api/v1/auth/register",
                json={"email": "uuid@example.com", "password": "strong-password-123"},
            )
            await client.post(
                "/api/v1/auth/login",
                json={"email": "uuid@example.com", "password": "strong-password-123"},
            )
            r_bad_uuid = await client.get(
                "/api/v1/items/not-a-uuid",
                headers={"X-Request-ID": "req-bad-uuid"},
            )
            assert r_bad_uuid.status_code == 404
            assert r_bad_uuid.headers["content-type"].startswith("application/problem+json")
            assert r_bad_uuid.json()["detail"] == "Not Found"
            _assert_no_leaks(r_bad_uuid.text)

            r_bad_query = await client.get(
                "/api/v1/items?limit=not-an-int",
                headers={"X-Request-ID": "req-bad-query"},
            )
            assert r_bad_query.status_code in (400, 422)
            assert r_bad_query.headers["content-type"].startswith("application/problem+json")
            assert r_bad_query.json()["detail"] == "Request validation failed."
            assert "extra" not in r_bad_query.json()
            _assert_no_leaks(r_bad_query.text)

            # 6. Explicit 422 ValidationException -> sanitized RFC 7807
            r_422 = await client.get("/api/v1/test-val-422", headers={"X-Request-ID": "req-422"})
            assert r_422.status_code == 422
            assert r_422.headers["content-type"].startswith("application/problem+json")
            assert r_422.json()["detail"] == "Request validation failed."
            assert "extra" not in r_422.json()
            _assert_no_leaks(r_422.text)

            # 7. Unmatched route 404 -> sanitized RFC 7807
            r_404 = await client.get("/api/v1/nonexistent-path")
            assert r_404.status_code == 404
            assert r_404.headers["content-type"].startswith("application/problem+json")
            assert r_404.json()["detail"] == "Not Found"
            _assert_no_leaks(r_404.text)

            # 8. 503 HTTPException -> sanitized detail, keeps Retry-After, strips internal headers
            r_503 = await client.get("/api/v1/test-http-503", headers={"X-Request-ID": "req-503"})
            assert r_503.status_code == 503
            assert r_503.headers["content-type"].startswith("application/problem+json")
            assert r_503.headers["retry-after"] == "15"
            assert "x-internal-secret" not in r_503.headers
            assert r_503.json()["detail"] == "An unexpected error occurred."
            _assert_no_leaks(r_503.text)

            # 9. Unhandled 500 RuntimeError -> sanitized RFC 7807, traceback logged internally
            r_500 = await client.get("/api/v1/test-boom-500", headers={"X-Request-ID": "req-500"})
            assert r_500.status_code == 500
            assert r_500.headers["content-type"].startswith("application/problem+json")
            assert r_500.json()["detail"] == "An unexpected error occurred."
            assert "RuntimeError" not in r_500.text
            assert "Traceback" not in r_500.text
            _assert_no_leaks(r_500.text)

    entries = _parse_json_lines(caplog.records)
    err_500_logs = [
        e
        for e in entries
        if e.get("event") == "unhandled.exception" and e.get("request_id") == "req-500"
    ]
    assert len(err_500_logs) == 1
    assert err_500_logs[0]["level"] == "ERROR"
    assert "postgres connection refused" in err_500_logs[0]["exception"]

    val_logs = [
        e
        for e in entries
        if e.get("event") == "http.validation_error" and e.get("request_id") == "req-422"
    ]
    assert len(val_logs) == 1
    assert val_logs[0]["level"] == "WARNING"
    assert val_logs[0]["internal_detail"] == "Internal msgspec failure on auth:rl:key"
