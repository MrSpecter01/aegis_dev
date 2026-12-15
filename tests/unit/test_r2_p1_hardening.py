"""Regression tests for Review 2 P1 reliability and security hardening."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient
import httpx
import pytest
import redis
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from services.api_server.incident_store import archive_incident_to_disk
from services.api_server.ingestion.correlator import AlertCorrelator
from services.api_server.main import create_app
from services.mcp.auth import MCPAuthMiddleware
from services.mcp.tools.kubernetes_write import drain_node, restart_pod
from services.phase3_worker.delivery import deliver_report
from shared.config.schemas import IngestionConfig, LedgerArchiveConfig
from shared.ledger.archive import LocalWormArchiver
from shared.ledger.writer import (
    GENESIS_HASH,
    append_ledger_entry,
    append_ledger_entry_async,
    compute_entry_hash,
    get_ledger_entries,
    verify_ledger_chain,
)
from shared.models.enums import IncidentState
from shared.models.ledger import IncidentReport, LedgerEntry
from shared.sag.validator import (
    _RELEASE_LEASE_LUA,
    _VERIFY_LEASE_LUA,
    release_execution_lease,
    verify_execution_lease,
)
from tests.unit.test_correlator import CorrelatorFakeRedis


def _future_iso(minutes: int = 15) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()


def _make_entry(incident_id: str, idx: int) -> LedgerEntry:
    return LedgerEntry(
        entry_id=f"led-{idx}",
        incident_id=incident_id,
        timestamp=datetime(2026, 11, 30, 12, 0, idx % 60, tzinfo=timezone.utc),
        state=IncidentState.TRIAGE,
        event_type=f"evt_{idx}",
        source="unit_test",
        details={"idx": idx},
    )


# ---------------------------------------------------------------------------
# P1-1: Atomic ledger hash-chain append & fail-loud tail validation
# ---------------------------------------------------------------------------


def test_p1_1_concurrent_ledger_appends_do_not_fork_chain():
    fake_redis = CorrelatorFakeRedis()
    inc_id = "inc-concurrent-chain"

    def _worker(idx: int) -> None:
        append_ledger_entry(fake_redis, inc_id, _make_entry(inc_id, idx))

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(_worker, i) for i in range(16)]
        for fut in futures:
            fut.result()

    entries = get_ledger_entries(fake_redis, inc_id)
    assert len(entries) == 16
    assert entries[0].prev_hash == GENESIS_HASH
    ok, errs = verify_ledger_chain(entries)
    assert ok is True and errs == []


@pytest.mark.asyncio
async def test_p1_1_corrupt_tail_fails_loud_instead_of_genesis_reset():
    fake_redis = CorrelatorFakeRedis()
    inc_id = "inc-corrupt-tail"
    fake_redis.rpush(f"incident:{inc_id}:ledger", "{corrupt-json")

    with pytest.raises(ValueError, match="Corrupted ledger tail"):
        append_ledger_entry(fake_redis, inc_id, _make_entry(inc_id, 1))

    with pytest.raises(ValueError, match="Corrupted ledger tail"):
        await append_ledger_entry_async(fake_redis, inc_id, _make_entry(inc_id, 2))


def test_p1_1_real_redis_watch_multi_exec_retries_on_watch_error():
    client = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)
    attempts = {"count": 0}
    appended: list[str] = []

    class _FakePipe:
        def __init__(self) -> None:
            self.multi_called = False
            self.queued: list[tuple] = []

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def watch(self, _key):
            return True

        def unwatch(self):
            return True

        def lindex(self, _key, _idx):
            return None

        def llen(self, _key):
            return 0

        def multi(self):
            self.multi_called = True

        def rpush(self, key, val):
            self.queued.append((key, val))

        def execute(self):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise redis.WatchError("concurrent write")
            for _k, val in self.queued:
                appended.append(val)
            return [len(appended)]

    client.pipeline = lambda: _FakePipe()  # type: ignore[method-assign]
    append_ledger_entry(client, "inc-watch", _make_entry("inc-watch", 1))
    assert attempts["count"] == 2
    assert len(appended) == 1


# ---------------------------------------------------------------------------
# P1-2 & P1-5: Atomic local archive staging & fail-closed required archive
# ---------------------------------------------------------------------------


def test_p1_2_5_atomic_archive_staging_cleans_up_on_failure_and_blocks_partial(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("AEGIS_ENV", raising=False)
    e1 = _make_entry("inc-arch-1", 1)
    e1.prev_hash = GENESIS_HASH
    e1.entry_hash = compute_entry_hash(e1, GENESIS_HASH)

    cfg = LedgerArchiveConfig(
        enabled=True,
        backend="local",
        local_path=str(tmp_path),
        signing_key="test-key",
        enforce_readonly=True,
    )
    archiver = LocalWormArchiver(cfg)

    # Simulate failure mid-export during manifest generation -> no partial inc_dir, no leftover staging dir
    with patch("shared.ledger.archive.build_archive_manifest", side_effect=RuntimeError("disk full")):
        with pytest.raises(RuntimeError, match="disk full"):
            archiver.export("inc-arch-1", [e1])

    assert not (tmp_path / "inc-arch-1").exists()
    assert not list(tmp_path.glob(".staging-*"))

    # Retry succeeds cleanly
    res = archiver.export("inc-arch-1", [e1])
    assert res["storage_semantics"] == "tamper_evident_local"
    assert (tmp_path / "inc-arch-1" / "manifest.json").exists()

    # Pre-existing partial/corrupt dir blocks overwrite with explicit RuntimeError
    partial_dir = tmp_path / "inc-partial"
    partial_dir.mkdir()
    (partial_dir / "ledger_full.json").write_text("[]", encoding="utf-8")
    with pytest.raises(RuntimeError, match="partial or corrupt"):
        archiver.export("inc-partial", [e1])


def test_p1_2_production_requires_signing_key(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AEGIS_ENV", "production")
    e1 = _make_entry("inc-prod-arch", 1)
    e1.prev_hash = GENESIS_HASH
    e1.entry_hash = compute_entry_hash(e1, GENESIS_HASH)

    cfg = LedgerArchiveConfig(enabled=True, backend="local", local_path=str(tmp_path), signing_key="")
    with pytest.raises(ValueError, match="signing_key is required"):
        LocalWormArchiver(cfg).export("inc-prod-arch", [e1])


def test_p1_2_archive_incident_to_disk_propagates_failure_without_setting_dumped_at(tmp_path: Path):
    fake_redis = CorrelatorFakeRedis()
    inc_id = "inc-fail-dump"
    e1 = _make_entry(inc_id, 1)
    e1.prev_hash = GENESIS_HASH
    e1.entry_hash = compute_entry_hash(e1, GENESIS_HASH)
    fake_redis.rpush(f"incident:{inc_id}:ledger", e1.model_dump_json())

    mock_cfg = MagicMock()
    mock_cfg.system.ledger.archive = LedgerArchiveConfig(
        enabled=True,
        backend="local",
        local_path=str(tmp_path),
        signing_key="k",
    )
    bad_archiver = MagicMock()
    bad_archiver.export.side_effect = RuntimeError("archive storage unreachable")

    with (
        patch("services.api_server.incident_store.ConfigManager", return_value=mock_cfg),
        patch("shared.ledger.archive.build_archiver", return_value=bad_archiver),
    ):
        with pytest.raises(RuntimeError, match="archive storage unreachable"):
            archive_incident_to_disk(fake_redis, inc_id, storage_path=str(tmp_path / "dump"))

    assert fake_redis.get(f"incident:{inc_id}:dumped_at") is None


@pytest.mark.asyncio
async def test_p1_2_phase3_delivery_blocks_closure_when_required_archive_fails(tmp_path: Path):
    inc_id = "inc-p3-fail"
    e1 = _make_entry(inc_id, 1)
    e1.prev_hash = GENESIS_HASH
    e1.entry_hash = compute_entry_hash(e1, GENESIS_HASH)
    report = IncidentReport(
        incident_id=inc_id,
        title="Test",
        severity="P2",
        affected_service="cartservice",
        affected_namespace="boutique",
        start_time=datetime.now(timezone.utc),
        end_time=datetime.now(timezone.utc),
        duration_seconds=10.0,
        root_cause_summary="OOM",
        remediation_summary="Restart",
        preventative_recommendations=[],
    )

    mock_cfg = MagicMock()
    mock_cfg.system.ledger.storage_path = str(tmp_path / "dump")
    mock_cfg.system.ledger.archive = LedgerArchiveConfig(
        enabled=True,
        backend="local",
        local_path=str(tmp_path / "archive"),
        signing_key="k",
    )
    mock_cfg.system.system.api_url = "http://api.test"
    mock_cfg.system.system.api_key = "k"

    bad_archiver = MagicMock()
    bad_archiver.export.side_effect = RuntimeError("archive backend down")

    with (
        patch("services.phase3_worker.delivery.get_config", return_value=mock_cfg),
        patch("shared.ledger.archive.build_archiver", return_value=bad_archiver),
        patch("services.phase3_worker.delivery.notify_api_state_transition", new_callable=AsyncMock) as mock_notify,
    ):
        res = await deliver_report(
            incident_id=inc_id,
            report=report,
            ledger_entries=[e1],
            storage_path=str(tmp_path / "dump"),
        )

    assert res["transition_successful"] is False
    assert "archive backend down" in res["archive_error"]
    mock_notify.assert_not_called()


# ---------------------------------------------------------------------------
# P1-3: Fail-closed 503 ingestion rate limiting
# ---------------------------------------------------------------------------


def test_p1_3_ingest_rate_limit_fails_closed_503_on_redis_unavailable_or_error(mocker):
    fake_redis = CorrelatorFakeRedis()
    mocker.patch("redis.from_url", return_value=fake_redis)
    app = create_app()
    headers = {"X-API-Key": app.state.config.system.system.api_key}
    payload = {"alerts": [{"labels": {"alertname": "HighCPU", "service": "cart", "namespace": "boutique"}}]}

    with TestClient(app) as client:
        # 1. Redis missing -> 503
        app.state.redis = None
        r_none = client.post("/v1/alerts/ingest", json=payload, headers=headers)
        assert r_none.status_code == 503
        assert "Redis is not connected" in r_none.json()["detail"]

        # 2. Redis incr raises -> 503 (does NOT fail open)
        bad_redis = MagicMock()
        bad_redis.connection_pool = None
        bad_redis.incr.side_effect = RuntimeError("connection reset")
        app.state.redis = bad_redis
        r_err = client.post("/v1/alerts/ingest", json=payload, headers=headers)
        assert r_err.status_code == 503
        assert "rate-limit store error" in r_err.json()["detail"]


# ---------------------------------------------------------------------------
# P1-4: Atomic correlator idempotency claim & crash recovery
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p1_4_correlator_atomic_idempotency_and_release_on_failure():
    fake_redis = CorrelatorFakeRedis()
    corr = AlertCorrelator(fake_redis, IngestionConfig(), topology_store=None)

    payload = {
        "groupKey": "atomic-idem",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": "HighLatency",
                    "service": "cartservice",
                    "namespace": "boutique",
                    "severity": "warning",
                },
                "fingerprint": "fp-atomic-1",
            }
        ],
    }

    # Pre-existing in_progress claim blocks concurrent duplicate worker
    fake_redis.set("alert:idempotency:evt-race-1", "in_progress:other-worker", nx=True, ex=120)
    dup_res = await corr.process(payload, event_id="evt-race-1")
    assert dup_res is None

    # Unhandled exception releases claim so retry succeeds
    with patch.object(corr, "_process_claimed", side_effect=RuntimeError("boom")):
        with pytest.raises(RuntimeError, match="boom"):
            await corr.process(payload, event_id="evt-retry-1")
    assert fake_redis.get("alert:idempotency:evt-retry-1") is None

    inc_id = await corr.process(payload, event_id="evt-retry-1")
    assert inc_id is not None
    assert fake_redis.get("alert:idempotency:evt-retry-1") == inc_id

    # Concurrent calls with same fresh event_id only create one incident
    fresh_payload = {
        "groupKey": "atomic-idem-concurrent",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": "MemoryPressure",
                    "service": "paymentservice",
                    "namespace": "boutique",
                    "severity": "warning",
                },
                "fingerprint": "fp-atomic-concurrent",
            }
        ],
    }
    with patch.object(corr, "_process_claimed", wraps=corr._process_claimed) as spy_process:
        results = await asyncio.gather(
            corr.process(fresh_payload, event_id="evt-concurrent-1"),
            corr.process(fresh_payload, event_id="evt-concurrent-1"),
        )
    assert spy_process.call_count == 1
    assert results[0] is not None and results[0] == results[1]
    assert fake_redis.get("alert:idempotency:evt-concurrent-1") == results[0]


# ---------------------------------------------------------------------------
# P1-6: MCP auth required by default & Compose hardening
# ---------------------------------------------------------------------------


def test_p1_6_mcp_auth_required_by_default_unless_explicit_local_dev(monkeypatch):
    async def ok_endpoint(_request):
        return JSONResponse({"ok": True})

    app = Starlette(routes=[Route("/health", ok_endpoint), Route("/mcp", ok_endpoint, methods=["POST"])])
    app.add_middleware(MCPAuthMiddleware)

    monkeypatch.delenv("AEGIS_MCP_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("AEGIS_ALLOW_UNAUTHENTICATED_MCP", raising=False)
    monkeypatch.setenv("AEGIS_ENV", "development")

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        # Default with no token is now 503 even outside production
        assert client.post("/mcp").status_code == 503

        # Explicit local opt-in works only outside production
        monkeypatch.setenv("AEGIS_ALLOW_UNAUTHENTICATED_MCP", "true")
        assert client.post("/mcp").status_code == 200

        # Production never permits unauthenticated MCP even if opt-in is set
        monkeypatch.setenv("AEGIS_ENV", "production")
        assert client.post("/mcp").status_code == 503


def test_p1_6_compose_binds_isolated_mcp_to_loopback():
    compose_text = Path("deploy/docker-compose.yml").read_text(encoding="utf-8")
    for port in ("9001", "9002", "9003", "9004", "9005", "9006"):
        assert f'"127.0.0.1:{port}:{port}"' in compose_text
        assert f'"{port}:{port}"' not in compose_text


# ---------------------------------------------------------------------------
# P1-7: Active execution lease verification & release before HTTP mutations
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p1_7_verify_and_release_execution_lease_lua_and_fake():
    fake_redis = CorrelatorFakeRedis()
    fake_redis.set(
        "incident:inc-lease:action:act-lease:lease:restart_pod",
        json.dumps({"nonce": "nonce-123", "halt_epoch": 0}),
    )
    await verify_execution_lease(fake_redis, "inc-lease", "act-lease", "restart_pod", "nonce-123")

    with pytest.raises(PermissionError, match="mismatch"):
        await verify_execution_lease(fake_redis, "inc-lease", "act-lease", "restart_pod", "wrong-nonce")

    fake_redis.set("system:status:paused", json.dumps({"paused": True, "reason": "emergency"}))
    with pytest.raises(PermissionError, match="global standby"):
        await verify_execution_lease(fake_redis, "inc-lease", "act-lease", "restart_pod", "nonce-123")

    fake_redis.delete("system:status:paused")
    await release_execution_lease(fake_redis, "inc-lease", "act-lease", "restart_pod", "nonce-123")
    assert fake_redis.get("incident:inc-lease:action:act-lease:lease:restart_pod") is None

    # Real-Redis Lua contract for verify/release lease
    client = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)
    eval_calls: list[tuple] = []

    def _eval(*args):
        eval_calls.append(args)
        if args[0] == _VERIFY_LEASE_LUA:
            return "ERR:LEASE_INVALID"
        return 1

    client.eval = _eval  # type: ignore[method-assign]
    with pytest.raises(PermissionError, match="invalid or expired"):
        await verify_execution_lease(client, "inc-lua", "act-lua", "restart_pod", "n1")
    await release_execution_lease(client, "inc-lua", "act-lua", "restart_pod", "n1")
    assert eval_calls[0][0] == _VERIFY_LEASE_LUA
    assert eval_calls[1][0] == _RELEASE_LEASE_LUA


@pytest.mark.asyncio
async def test_p1_7_drain_node_blocks_mid_eviction_on_halt_and_releases_lease():
    fake_redis = CorrelatorFakeRedis()
    fake_redis.set(
        "incident:inc-drain:state",
        json.dumps({"incident_id": "inc-drain", "affected_namespace": "boutique", "affected_service": "cartservice"}),
    )
    fake_redis.set(
        "incident:inc-drain:action:act-drain",
        json.dumps({
            "action_id": "act-drain",
            "status": "approved",
            "expires_at": _future_iso(),
            "proposal": {
                "actions": [
                    {
                        "tool_name": "drain_node",
                        "target_resource": "node-1",
                        "parameters": {"node": "node-1", "grace_period_seconds": 120},
                    }
                ]
            },
        }),
    )

    eviction_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "PATCH" and "/nodes/node-1" in url:
            return httpx.Response(200, json={"metadata": {"name": "node-1"}})
        if request.method == "GET" and "/pods" in url:
            # Activate emergency halt right before pod eviction loop runs!
            fake_redis.set("system:status:paused", json.dumps({"paused": True, "reason": "stop drain"}))
            return httpx.Response(200, json={"items": [{"metadata": {"name": "pod-1", "namespace": "boutique"}}]})
        if request.method == "POST" and "/eviction" in url:
            eviction_calls.append(url)
            return httpx.Response(201, json={})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await drain_node(
            node="node-1",
            grace_period_seconds=120,
            incident_id="inc-drain",
            action_id="act-drain",
            client=client,
            redis_client=fake_redis,
            base_url="http://k8s.test",
        )

    assert res["isError"] is True
    assert "global standby" in res["error"]
    assert eviction_calls == []
    # Lease must be cleaned up in finally block
    assert fake_redis.get("incident:inc-drain:action:act-drain:lease:drain_node") is None


@pytest.mark.asyncio
async def test_p1_7_restart_pod_releases_lease_on_success():
    fake_redis = CorrelatorFakeRedis()
    fake_redis.set(
        "incident:inc-rp:state",
        json.dumps({"incident_id": "inc-rp", "affected_namespace": "boutique", "affected_service": "cartservice"}),
    )
    fake_redis.set(
        "incident:inc-rp:action:act-rp",
        json.dumps({
            "action_id": "act-rp",
            "status": "approved",
            "expires_at": _future_iso(),
            "proposal": {
                "actions": [
                    {
                        "tool_name": "restart_pod",
                        "target_resource": "cartservice-1",
                        "parameters": {"namespace": "boutique", "pod_name": "cartservice-1"},
                    }
                ]
            },
        }),
    )

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "Success"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await restart_pod(
            namespace="boutique",
            pod_name="cartservice-1",
            incident_id="inc-rp",
            action_id="act-rp",
            client=client,
            redis_client=fake_redis,
            base_url="http://k8s.test",
        )

    assert res["success"] is True
    assert fake_redis.get("incident:inc-rp:action:act-rp:lease:restart_pod") is None
