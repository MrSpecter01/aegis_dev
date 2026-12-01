"""Regression tests for Review 2 P2 operability, CI, and strict halt-epoch hardening."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import pytest

from services.api_server.main import create_app
from services.api_server.middleware import PayloadSizeLimitMiddleware
from shared.sag.halt import (
    GLOBAL_HALT_EPOCH_KEY,
    bump_halt_epoch,
    get_halt_epoch,
    get_halt_epoch_sync,
)
from tests.unit.test_correlator import CorrelatorFakeRedis


# ---------------------------------------------------------------------------
# P2-1: Pre-parse payload size enforcement
# ---------------------------------------------------------------------------


def test_p2_1_oversized_invalid_json_rejected_413_before_parsing(mocker):
    fake_redis = CorrelatorFakeRedis()
    fake_redis.xlen = lambda _k: 1
    mocker.patch("redis.from_url", return_value=fake_redis)

    app = create_app()
    app.state.config.system.ingestion.max_payload_bytes = 256
    headers = {
        "X-API-Key": app.state.config.system.system.api_key,
        "Content-Type": "application/json",
    }

    with TestClient(app) as client:
        app.state.redis = fake_redis
        # Invalid JSON that exceeds 256 bytes must return 413 (rejected before JSON parsing), not 400/422
        oversized_malformed = b"{" + (b"x" * 1024)
        resp = client.post("/v1/alerts/ingest", content=oversized_malformed, headers=headers)
        assert resp.status_code == 413
        assert "exceeds maximum allowed 256 bytes" in resp.json()["detail"]

        # Valid JSON within limit succeeds
        valid_payload = {"alerts": [{"labels": {"alertname": "A", "service": "cart", "namespace": "boutique"}}]}
        ok_resp = client.post("/v1/alerts/ingest", json=valid_payload, headers=headers)
        assert ok_resp.status_code == 200


@pytest.mark.asyncio
async def test_p2_1_streaming_body_without_content_length_rejected_413_at_asgi_layer():
    called = False

    async def inner_app(_scope, _receive, _send):
        nonlocal called
        called = True

    mw = PayloadSizeLimitMiddleware(inner_app, default_max_bytes=100)
    app_stub = SimpleNamespace(
        state=SimpleNamespace(
            config=SimpleNamespace(system=SimpleNamespace(ingestion=SimpleNamespace(max_payload_bytes=100)))
        )
    )
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/v1/alerts/ingest",
        "headers": [],  # No Content-Length (chunked transfer simulation)
        "app": app_stub,
    }
    messages = iter([
        {"type": "http.request", "body": b"{" + b"a" * 60, "more_body": True},
        {"type": "http.request", "body": b"b" * 60, "more_body": False},
    ])
    sent: list[dict] = []

    async def receive():
        return next(messages)

    async def send(msg):
        sent.append(msg)

    await mw(scope, receive, send)
    assert called is False
    assert sent[0]["type"] == "http.response.start"
    assert sent[0]["status"] == 413


# ---------------------------------------------------------------------------
# P2-2: Full CI test suite & expanded Ruff rules
# ---------------------------------------------------------------------------


def test_p2_2_ci_runs_full_unit_suite():
    ci_text = Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "pytest tests/unit -q" in ci_text

    pyproject_text = Path("pyproject.toml").read_text(encoding="utf-8")
    assert '"E711"' in pyproject_text
    assert '"F811"' in pyproject_text


# ---------------------------------------------------------------------------
# P2-3: Strict halt epoch reads & atomic-only bump_halt_epoch
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p2_3_halt_epoch_reads_default_strict_and_fail_closed():
    # None client raises by default (strict=True)
    with pytest.raises(PermissionError, match="unavailable"):
        get_halt_epoch_sync(None)
    with pytest.raises(PermissionError, match="unavailable"):
        await get_halt_epoch(None)

    # Corrupt epoch raises
    fake_redis = CorrelatorFakeRedis()
    fake_redis.set(GLOBAL_HALT_EPOCH_KEY, "corrupt-epoch")
    with pytest.raises(PermissionError, match="Invalid halt epoch"):
        get_halt_epoch_sync(fake_redis)
    with pytest.raises(PermissionError, match="Invalid halt epoch"):
        await get_halt_epoch(fake_redis)

    # Redis error raises
    bad_redis = MagicMock()
    bad_redis.get.side_effect = RuntimeError("redis timeout")
    with pytest.raises(PermissionError, match="Failed to read global halt epoch"):
        get_halt_epoch_sync(bad_redis)
    with pytest.raises(PermissionError, match="Failed to read global halt epoch"):
        await get_halt_epoch(bad_redis)


@pytest.mark.asyncio
async def test_p2_3_bump_halt_epoch_requires_atomic_incr_no_fallback():
    with pytest.raises(PermissionError, match="unavailable"):
        await bump_halt_epoch(None)

    no_incr = SimpleNamespace(get=lambda _k: "0", set=lambda _k, _v: True)
    with pytest.raises(PermissionError, match="atomic INCR"):
        await bump_halt_epoch(no_incr)

    bad_incr = MagicMock()
    bad_incr.incr.side_effect = RuntimeError("redis readonly")
    with pytest.raises(PermissionError, match="Failed to atomically increment"):
        await bump_halt_epoch(bad_incr)
    bad_incr.set.assert_not_called()

    fake_redis = CorrelatorFakeRedis()
    assert await bump_halt_epoch(fake_redis) == 1
    assert await bump_halt_epoch(fake_redis) == 2


def test_p2_3_system_endpoints_fail_closed_on_epoch_error(mocker):
    fake_redis = CorrelatorFakeRedis()
    mocker.patch("redis.from_url", return_value=fake_redis)
    app = create_app()
    headers = {"X-API-Key": app.state.config.system.system.api_key}

    with TestClient(app) as client:
        # Corrupt epoch causes /system/status to fail closed as unavailable + paused
        fake_redis.set(GLOBAL_HALT_EPOCH_KEY, "bad-int")
        app.state.redis = fake_redis
        status_resp = client.get("/v1/system/status", headers=headers)
        assert status_resp.status_code == 200
        assert status_resp.json()["status"] == "unavailable"
        assert status_resp.json()["paused"] is True

        # Redis unavailable on /system/pause and /system/resume returns 503
        app.state.redis = None
        assert client.post("/v1/system/pause", json={"reason": "test"}, headers=headers).status_code == 503
        assert client.post("/v1/system/resume", json={}, headers=headers).status_code == 503

        # Failed INCR returns 503
        bad_redis = MagicMock()
        bad_redis.incr.side_effect = RuntimeError("incr failed")
        app.state.redis = bad_redis
        assert client.post("/v1/system/pause", json={"reason": "test"}, headers=headers).status_code == 503
        assert client.post("/v1/system/resume", json={}, headers=headers).status_code == 503
