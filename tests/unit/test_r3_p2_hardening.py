"""Regression tests for Review 3 P2 audit, CORS, and pause-boundary hardening."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from services.api_server.incident_store import archive_incident_to_disk, sweep_idle_incidents_once
from services.api_server.main import create_app, validate_production_secrets
from services.phase3_worker.delivery import deliver_report
from shared.config.loader import load_system_config
from shared.config.schemas import LedgerArchiveConfig, LedgerConfig, SystemConfig, SystemConfigDetails
from shared.ledger.archive import LocalWormArchiver, build_archive_manifest
from shared.ledger.writer import GENESIS_HASH, append_ledger_entry, compute_entry_hash
from shared.models.enums import IncidentState
from shared.models.ledger import IncidentReport, LedgerEntry
from tests.unit.test_correlator import CorrelatorFakeRedis


def _make_valid_entry(incident_id: str, idx: int, prev_hash: str = GENESIS_HASH) -> LedgerEntry:
    entry = LedgerEntry(
        entry_id=f"led-{idx}",
        incident_id=incident_id,
        timestamp=datetime(2026, 12, 10, 12, 0, idx % 60, tzinfo=timezone.utc),
        state=IncidentState.TRIAGE,
        event_type=f"evt_{idx}",
        source="unit_test",
        details={"idx": idx},
        prev_hash=prev_hash,
    )
    entry.entry_hash = compute_entry_hash(entry, prev_hash)
    return entry


def _make_report(incident_id: str) -> IncidentReport:
    now = datetime(2026, 12, 10, 12, 5, 0, tzinfo=timezone.utc)
    return IncidentReport(
        incident_id=incident_id,
        title="Postmortem",
        severity="P2",
        affected_service="cartservice",
        affected_namespace="boutique",
        start_time=now - timedelta(minutes=5),
        end_time=now,
        duration_seconds=300.0,
        root_cause_summary="Memory leak",
        timeline=[],
        remediation_summary="Restarted pod",
        lessons_learned=[],
        markdown_content="# Report\nOK\n",
    )


# ---------------------------------------------------------------------------
# P2-1: Reject broken ledger chains on archive export & record retryable status
# ---------------------------------------------------------------------------


def test_p2_1_archive_rejects_broken_ledger_chain_without_creating_bundle(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("AEGIS_ENV", raising=False)
    e1 = _make_valid_entry("inc-broken-1", 1)
    e2 = _make_valid_entry("inc-broken-1", 2, prev_hash=e1.entry_hash or GENESIS_HASH)
    # Tamper with e2 payload without recomputing entry_hash
    e2.details["tampered"] = True

    with pytest.raises(ValueError, match="broken ledger hash chain"):
        build_archive_manifest("inc-broken-1", [e1, e2])

    archiver = LocalWormArchiver(
        LedgerArchiveConfig(enabled=True, backend="local", local_path=str(tmp_path / "worm"))
    )
    with pytest.raises(ValueError, match="broken ledger hash chain"):
        archiver.export("inc-broken-1", [e1, e2])

    assert not (tmp_path / "worm" / "inc-broken-1").exists()
    assert not list((tmp_path / "worm").glob(".staging-*")) if (tmp_path / "worm").exists() else True


def test_p2_1_archive_incident_to_disk_records_retryable_failure_and_sweep_isolates(tmp_path: Path):
    fake_redis = CorrelatorFakeRedis()
    fake_redis.scan_iter = lambda match: fake_redis.keys(match)  # type: ignore[method-assign]
    old_ts = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()

    # Incident 1: broken ledger chain
    inc_bad = "inc-20261210-0001"
    fake_redis.set(
        f"incident:{inc_bad}:state",
        json.dumps({"incident_id": inc_bad, "state": "CLOSED", "updated_at": old_ts}),
    )
    bad_entry = LedgerEntry(
        entry_id="led-bad",
        incident_id=inc_bad,
        state=IncidentState.TRIAGE,
        event_type="tampered",
        source="test",
        prev_hash="wrong-prev",
        entry_hash="wrong-hash",
    )
    fake_redis.rpush(f"incident:{inc_bad}:ledger", bad_entry.model_dump_json())

    # Incident 2: valid ledger chain
    inc_good = "inc-20261210-0002"
    fake_redis.set(
        f"incident:{inc_good}:state",
        json.dumps({"incident_id": inc_good, "state": "CLOSED", "updated_at": old_ts}),
    )
    append_ledger_entry(fake_redis, inc_good, _make_valid_entry(inc_good, 1))

    archive_cfg = LedgerArchiveConfig(enabled=True, backend="local", local_path=str(tmp_path / "worm"))
    ledger_cfg = LedgerConfig(dump_on_close=True, storage_path=str(tmp_path / "dump"), archive=archive_cfg)

    with patch("services.api_server.incident_store.ConfigManager") as mock_cfg:
        mock_cfg.return_value.system.ledger = ledger_cfg
        with pytest.raises(ValueError, match="broken ledger hash chain"):
            archive_incident_to_disk(fake_redis, inc_bad, storage_path=str(tmp_path / "dump"))

        assert fake_redis.get(f"incident:{inc_bad}:dumped_at") is None
        bad_status = json.loads(fake_redis.get(f"incident:{inc_bad}:archive_status"))
        assert bad_status["status"] == "failed"
        assert bad_status["retryable"] is True
        assert "broken ledger hash chain" in bad_status["error"]

        # Sweep isolates inc_bad and still archives inc_good
        archived = sweep_idle_incidents_once(fake_redis, ledger_config=ledger_cfg)
        assert archived == [inc_good]
        good_status = json.loads(fake_redis.get(f"incident:{inc_good}:archive_status"))
        assert good_status["status"] == "archived"
        assert good_status["retryable"] is False


@pytest.mark.asyncio
async def test_p2_1_deliver_report_blocks_closure_on_broken_ledger_chain(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("AEGIS_ENV", raising=False)
    inc_id = "inc-deliv-bad"
    e1 = _make_valid_entry(inc_id, 1)
    e1.details["tampered"] = True

    sys_cfg = SystemConfig(
        ledger=LedgerConfig(
            storage_path=str(tmp_path / "dump"),
            archive=LedgerArchiveConfig(enabled=True, backend="local", local_path=str(tmp_path / "worm")),
        )
    )
    with patch("services.phase3_worker.delivery.get_config") as mock_get_cfg:
        mock_get_cfg.return_value.system = sys_cfg
        result = await deliver_report(
            incident_id=inc_id,
            report=_make_report(inc_id),
            ledger_entries=[e1],
        )

    assert result["transition_successful"] is False
    assert result["archive_retryable"] is True
    assert "broken ledger hash chain" in result["archive_error"]


# ---------------------------------------------------------------------------
# P2-2: Restrict CORS to configured origins and block wildcard + credentials
# ---------------------------------------------------------------------------


def test_p2_2_cors_schema_and_loader_reject_wildcard_with_credentials(tmp_path: Path, monkeypatch):
    with pytest.raises(ValueError, match="wildcard '\\*'"):
        SystemConfigDetails(cors_allowed_origins=["*"], cors_allow_credentials=True)

    # Non-credentialed wildcard is allowed
    non_cred = SystemConfigDetails(cors_allowed_origins=["*"], cors_allow_credentials=False)
    assert non_cred.cors_allowed_origins == ["*"]

    cfg_path = tmp_path / "system.yaml"
    cfg_path.write_text("system:\n  environment: development\n", encoding="utf-8")
    monkeypatch.setenv("AEGIS_CORS_ALLOWED_ORIGINS", "https://dash.example.com, https://ops.example.com")
    monkeypatch.setenv("AEGIS_CORS_ALLOW_CREDENTIALS", "true")
    loaded = load_system_config(cfg_path)
    assert loaded.system.cors_allowed_origins == ["https://dash.example.com", "https://ops.example.com"]
    assert loaded.system.cors_allow_credentials is True

    monkeypatch.setenv("AEGIS_CORS_ALLOWED_ORIGINS", "*")
    with pytest.raises(ValueError, match="wildcard '\\*'"):
        load_system_config(cfg_path)


def test_p2_2_api_cors_allows_configured_origin_and_blocks_disallowed_origin():
    fake_redis = CorrelatorFakeRedis()
    with patch("services.api_server.main.ConfigManager") as mock_cfg:
        mock_cfg.return_value.system.system = SystemConfigDetails(
            api_key="test-key",
            cors_allowed_origins=["http://localhost:3000"],
            cors_allow_credentials=True,
        )
        mock_cfg.return_value.system.redis.url = "redis://mock"
        app = create_app()
    app.state.redis = fake_redis
    client = TestClient(app)

    allowed = client.options(
        "/v1/incidents",
        headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "GET"},
    )
    assert allowed.status_code == 200
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert allowed.headers.get("access-control-allow-credentials") == "true"

    disallowed = client.options(
        "/v1/incidents",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"},
    )
    assert "access-control-allow-origin" not in disallowed.headers


def test_p2_2_production_startup_requires_explicit_non_wildcard_cors_origins(monkeypatch):
    monkeypatch.setenv("AEGIS_ENV", "production")
    monkeypatch.delenv("AEGIS_ALERTMANAGER_API_KEY", raising=False)

    class _Cfg:
        def __init__(self, origins, allow_creds):
            self.system = SystemConfig(
                system=SystemConfigDetails(
                    environment="production",
                    api_key="real-prod-secret-value-123",
                    cors_allowed_origins=origins,
                    cors_allow_credentials=allow_creds,
                )
            )

    with pytest.raises(RuntimeError, match="non-wildcard cors_allowed_origins"):
        validate_production_secrets(_Cfg([], True))

    with pytest.raises(RuntimeError, match="non-wildcard cors_allowed_origins"):
        validate_production_secrets(_Cfg(["*"], False))

    monkeypatch.setenv("REDIS_PASSWORD", "strong-prod-redis-pw")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    validate_production_secrets(_Cfg(["https://aegis.corp.example"], True))


# ---------------------------------------------------------------------------
# P2-3 (Finding 5 Option A): Report in-flight execution leases on /system/pause
# ---------------------------------------------------------------------------


def test_p2_3_system_pause_reports_active_in_flight_leases_without_leaking_nonce():
    fake_redis = CorrelatorFakeRedis()
    fake_redis.set(
        "incident:inc-lease-1:action:act-lease-1:lease:restart_pod",
        json.dumps({
            "nonce": "secret-lease-nonce-xyz",
            "tool": "restart_pod",
            "lease_seconds": 30,
            "claimed_at": "2026-12-10T12:00:00+00:00",
        }),
    )

    with patch("services.api_server.main.ConfigManager") as mock_cfg:
        mock_cfg.return_value.system.system = SystemConfigDetails(api_key="test-key")
        mock_cfg.return_value.system.redis.url = "redis://mock"
        app = create_app()
    app.state.redis = fake_redis
    client = TestClient(app)

    resp = client.post(
        "/v1/system/pause",
        json={"reason": "emergency stop", "actor": "sre-lead"},
        headers={"X-API-Key": "test-key"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["paused"] is True
    assert data["in_flight_lease_count"] == 1
    assert data["in_flight_leases"] == [
        {
            "incident_id": "inc-lease-1",
            "action_id": "act-lease-1",
            "tool": "restart_pod",
            "claimed_at": "2026-12-10T12:00:00+00:00",
            "lease_seconds": 30,
        }
    ]
    assert "secret-lease-nonce-xyz" not in json.dumps(data)
