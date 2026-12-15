"""Regression tests for Review 4 P1 and P2 hardening findings."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest
import redis

from services.api_server.incident_store import archive_incident_to_disk
from services.api_server.ingestion.correlator import AlertCorrelator
from services.api_server.main import create_app
from shared.config.schemas import IngestionConfig, LedgerArchiveConfig, LedgerConfig, SystemConfigDetails
from shared.ledger.writer import GENESIS_HASH, append_ledger_entry, compute_entry_hash, get_ledger_entries
from shared.models.alerts import Alert, AlertGroup
from shared.models.enums import IncidentState, Severity
from shared.models.ledger import LedgerEntry
from shared.sag.halt import (
    GLOBAL_HALT_EPOCH_KEY,
    GLOBAL_HALT_KEY,
    list_active_execution_leases_with_status,
    set_global_halt_state,
)
from shared.sag.validator import (
    _ATOMIC_VERIFY_AND_CLAIM_LUA,
    _CLAIM_EXECUTION_LUA,
    _VERIFY_LEASE_LUA,
    claim_action_execution,
    verify_and_claim_action_execution,
    verify_execution_lease,
)
from tests.unit.test_correlator import CorrelatorFakeRedis


def _future_iso(minutes: int = 15) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()


def _make_valid_entry(incident_id: str, idx: int, prev_hash: str = GENESIS_HASH) -> LedgerEntry:
    entry = LedgerEntry(
        entry_id=f"led-{idx}",
        incident_id=incident_id,
        timestamp=datetime(2026, 12, 14, 12, 0, idx % 60, tzinfo=timezone.utc),
        state=IncidentState.TRIAGE,
        event_type=f"evt_{idx}",
        source="unit_test",
        details={"idx": idx},
        prev_hash=prev_hash,
    )
    entry.entry_hash = compute_entry_hash(entry, prev_hash)
    return entry


def _firing_payload(
    alertname: str = "HighLatency",
    service: str = "cartservice",
    namespace: str = "boutique",
    fingerprint: str = "fp-r4-1",
) -> dict:
    return {
        "groupKey": f"gk-{fingerprint}",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": alertname,
                    "service": service,
                    "namespace": namespace,
                    "severity": "critical",
                },
                "annotations": {"summary": f"{alertname} on {service}"},
                "startsAt": datetime.now(timezone.utc).isoformat(),
                "fingerprint": fingerprint,
            }
        ],
    }


# ---------------------------------------------------------------------------
# P1-1: Pre-pause execution leases must be invalidated by pause -> resume
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r4_p1_1_claim_pause_resume_invalidates_lease():
    fake_redis = CorrelatorFakeRedis()
    fake_redis.set(GLOBAL_HALT_EPOCH_KEY, "2")
    fake_redis.set(GLOBAL_HALT_KEY, json.dumps({"paused": False, "halt_epoch": 2}))

    inc_id = "inc-r4-lease"
    act_id = "act-r4-lease"
    fake_redis.set(
        f"incident:{inc_id}:state",
        json.dumps({"incident_id": inc_id, "affected_namespace": "boutique", "affected_service": "cartservice"}),
    )
    fake_redis.set(
        f"incident:{inc_id}:action:{act_id}",
        json.dumps({
            "action_id": act_id,
            "incident_id": inc_id,
            "status": "approved",
            "approved_halt_epoch": 2,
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

    nonce = await verify_and_claim_action_execution(
        fake_redis,
        inc_id,
        act_id,
        tool_name="restart_pod",
        target_resource="cartservice-1",
        parameters={"namespace": "boutique", "pod_name": "cartservice-1"},
    )
    lease_raw = fake_redis.get(f"incident:{inc_id}:action:{act_id}:lease:restart_pod")
    assert lease_raw is not None
    assert json.loads(lease_raw)["halt_epoch"] == 2

    # Unpaused at same epoch -> succeeds
    await verify_execution_lease(fake_redis, inc_id, act_id, "restart_pod", nonce)

    # Pause then resume advances halt_epoch from 2 -> 3 -> 4
    await set_global_halt_state(fake_redis, paused=True, payload={"actor": "ops", "reason": "drill"})
    await set_global_halt_state(fake_redis, paused=False, payload={"actor": "ops"})

    # Even though system is operational again, pre-pause lease must be rejected
    with pytest.raises(PermissionError, match="halt epoch transition"):
        await verify_execution_lease(fake_redis, inc_id, act_id, "restart_pod", nonce)


@pytest.mark.asyncio
async def test_r4_p1_1_claim_action_execution_stamps_epoch_and_rejects_missing_epoch():
    fake_redis = CorrelatorFakeRedis()
    fake_redis.set(GLOBAL_HALT_EPOCH_KEY, "5")
    fake_redis.set(GLOBAL_HALT_KEY, json.dumps({"paused": False, "halt_epoch": 5}))

    nonce = await claim_action_execution(fake_redis, "inc-r4-c", "act-r4-c", "restart_pod")
    lease_key = "incident:inc-r4-c:action:act-r4-c:lease:restart_pod"
    assert json.loads(fake_redis.get(lease_key))["halt_epoch"] == 5

    await verify_execution_lease(fake_redis, "inc-r4-c", "act-r4-c", "restart_pod", nonce)

    # Pause -> resume -> rejected
    await set_global_halt_state(fake_redis, paused=True, payload={"actor": "ops", "reason": "stop"})
    await set_global_halt_state(fake_redis, paused=False, payload={"actor": "ops"})
    with pytest.raises(PermissionError, match="halt epoch transition"):
        await verify_execution_lease(fake_redis, "inc-r4-c", "act-r4-c", "restart_pod", nonce)

    # Lease missing halt_epoch must fail closed
    fake_redis.set(lease_key, json.dumps({"nonce": "legacy-no-epoch"}))
    with pytest.raises(PermissionError, match="missing halt_epoch"):
        await verify_execution_lease(fake_redis, "inc-r4-c", "act-r4-c", "restart_pod", "legacy-no-epoch")


@pytest.mark.asyncio
async def test_r4_p1_1_verify_lease_lua_contract_passes_halt_epoch_key():
    assert 'lease_obj["halt_epoch"] = cur_epoch' in _CLAIM_EXECUTION_LUA
    assert 'lease_obj["halt_epoch"] = cur_epoch' in _ATOMIC_VERIFY_AND_CLAIM_LUA
    assert 'lease["halt_epoch"]' in _VERIFY_LEASE_LUA

    client = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)
    eval_calls: list[tuple] = []

    def _eval(script, numkeys, *args):
        eval_calls.append((script, numkeys, args))
        if len(eval_calls) == 1:
            return "ERR:EPOCH_MISMATCH"
        return "ERR:CORRUPT_EPOCH"

    client.eval = _eval  # type: ignore[method-assign]

    with pytest.raises(PermissionError, match="halt epoch transition"):
        await verify_execution_lease(client, "inc-lua", "act-lua", "restart_pod", "n1")
    with pytest.raises(PermissionError, match="Corrupted global halt epoch"):
        await verify_execution_lease(client, "inc-lua", "act-lua", "restart_pod", "n1")

    assert eval_calls[0][0] == _VERIFY_LEASE_LUA
    assert eval_calls[0][1] == 3
    assert eval_calls[0][2] == (
        GLOBAL_HALT_KEY,
        GLOBAL_HALT_EPOCH_KEY,
        "incident:inc-lua:action:act-lua:lease:restart_pod",
        "n1",
    )


# ---------------------------------------------------------------------------
# P1-2: Correlator ownership must be held atomically across incident creation & merge
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r4_p1_2_new_incident_lost_ownership_leaves_no_orphan():
    fake_redis = CorrelatorFakeRedis()
    correlator = AlertCorrelator(fake_redis, IngestionConfig())
    payload = _firing_payload(fingerprint="fp-r4-new")
    event_id = "evt-r4-new-race"
    idem_key = f"alert:idempotency:{event_id}"

    original_prepare = correlator._prepare_recurrence_update

    def _steal_claim_during_prepare(*args, **kwargs):
        res = original_prepare(*args, **kwargs)
        # Simulate another worker winning ownership before commit
        fake_redis.set(idem_key, "inc-winner-999")
        return res

    correlator._prepare_recurrence_update = _steal_claim_during_prepare  # type: ignore[method-assign]
    result = await correlator.process(payload, event_id=event_id)

    assert result == "inc-winner-999"
    # No orphaned incident state, alert group, fingerprint, or recurrence history may remain
    state_keys = [k for k in fake_redis.store if k.endswith(":state")]
    group_keys = [k for k in fake_redis.store if k.endswith(":alert_group")]
    rec_keys = [k for k in fake_redis.store if k.startswith("recurrence:history:")]
    assert state_keys == []
    assert group_keys == []
    assert rec_keys == []
    assert fake_redis.get("incident:fingerprints:fp-r4-new") is None


@pytest.mark.asyncio
async def test_r4_p1_2_dedup_merge_lost_ownership_does_not_mutate_alert_group():
    fake_redis = CorrelatorFakeRedis()
    correlator = AlertCorrelator(fake_redis, IngestionConfig())

    existing_id = "inc-existing-r4"
    fp = "fp-r4-dedup"
    first_alert = Alert(
        status="firing",
        labels={"alertname": "HighLatency", "service": "cartservice", "namespace": "boutique", "severity": "critical"},
        annotations={},
        startsAt=datetime.now(timezone.utc),
        fingerprint=fp,
    )
    orig_group = AlertGroup(
        group_id="gk-orig",
        primary_alert=first_alert,
        related_alerts=[],
        severity=Severity.P1,
        affected_service="cartservice",
        affected_namespace="boutique",
        fingerprints=[fp],
    )
    fake_redis.set(
        f"incident:{existing_id}:state",
        json.dumps({"incident_id": existing_id, "state": "TRIAGE", "severity": "P1"}),
    )
    fake_redis.set(f"incident:{existing_id}:alert_group", orig_group.model_dump_json())
    fake_redis.set(f"incident:fingerprints:{fp}", existing_id)

    event_id = "evt-r4-merge-race"
    idem_key = f"alert:idempotency:{event_id}"

    original_persist = correlator._persist_correlation_keys

    def _steal_before_persist(*args, **kwargs):
        fake_redis.set(idem_key, "inc-other-winner")
        return original_persist(*args, **kwargs)

    correlator._persist_correlation_keys = _steal_before_persist  # type: ignore[method-assign]
    payload = _firing_payload(fingerprint=fp)
    payload["alerts"].append({
        "status": "firing",
        "labels": {"alertname": "ErrorBurst", "service": "cartservice", "namespace": "boutique", "severity": "critical"},
        "annotations": {},
        "startsAt": datetime.now(timezone.utc).isoformat(),
        "fingerprint": "fp-r4-extra",
    })

    result = await correlator.process(payload, event_id=event_id)
    assert result == "inc-other-winner"
    persisted_group = correlator.get_alert_group(existing_id)
    assert persisted_group is not None
    assert persisted_group.related_alerts == []


def test_r4_p1_2_real_redis_watch_error_aborts_incident_and_merge_writes():
    client = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)
    correlator = AlertCorrelator(client, IngestionConfig())
    multi_calls = []

    class _AbortPipe:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def watch(self, *_keys):
            return True

        def get(self, _key):
            return "in_progress:tok-1"

        def multi(self):
            multi_calls.append("multi")

        def set(self, *_args, **_kwargs):
            pass

        def expire(self, *_args, **_kwargs):
            pass

        def sadd(self, *_args, **_kwargs):
            pass

        def execute(self):
            raise redis.WatchError("concurrent modification")

    client.pipeline = lambda *args, **kwargs: _AbortPipe()  # type: ignore[method-assign]
    alert = Alert(
        status="firing",
        labels={"alertname": "HighLatency", "service": "cartservice", "namespace": "boutique", "severity": "critical"},
        annotations={},
        startsAt=datetime.now(timezone.utc),
        fingerprint="fp-watch",
    )
    grp = AlertGroup(
        group_id="gk-watch",
        primary_alert=alert,
        severity=Severity.P1,
        affected_service="cartservice",
        affected_namespace="boutique",
        fingerprints=["fp-watch"],
    )
    ok = correlator._persist_correlation_keys(
        "inc-watch-1",
        grp,
        "fp-watch",
        "active:namespace:boutique",
        idem_key="alert:idempotency:evt-watch",
        claim_token="in_progress:tok-1",
        incident_state_data={"incident_id": "inc-watch-1", "state": "NEW"},
        recurrence_update=("recurrence:history:boutique:cartservice:HighLatency", "[]", 900),
    )
    assert ok is False
    assert multi_calls == ["multi"]


# ---------------------------------------------------------------------------
# P2-1: Malformed ledger entries must fail strict archive reads
# ---------------------------------------------------------------------------


def test_r4_p2_1_malformed_trailing_ledger_entry_fails_archive_and_sets_failed_status(tmp_path: Path):
    fake_redis = CorrelatorFakeRedis()
    inc_id = "inc-r4-corrupt-tail"
    fake_redis.set(
        f"incident:{inc_id}:state",
        json.dumps({"incident_id": inc_id, "state": "CLOSED", "updated_at": datetime.now(timezone.utc).isoformat()}),
    )
    e1 = _make_valid_entry(inc_id, 1)
    append_ledger_entry(fake_redis, inc_id, e1)
    fake_redis.rpush(f"incident:{inc_id}:ledger", "{not-valid-json")

    # Lenient read keeps backward-compatible behavior
    assert len(get_ledger_entries(fake_redis, inc_id)) == 1
    # Strict read raises on malformed entry
    with pytest.raises(ValueError, match="Corrupt ledger entry at index 1"):
        get_ledger_entries(fake_redis, inc_id, strict=True)

    archive_cfg = LedgerArchiveConfig(enabled=True, backend="local", local_path=str(tmp_path / "worm"))
    ledger_cfg = LedgerConfig(dump_on_close=True, storage_path=str(tmp_path / "dump"), archive=archive_cfg)
    with patch("services.api_server.incident_store.ConfigManager") as mock_cfg:
        mock_cfg.return_value.system.ledger = ledger_cfg
        with pytest.raises(ValueError, match="Corrupt ledger entry at index 1"):
            archive_incident_to_disk(fake_redis, inc_id, storage_path=str(tmp_path / "dump"))

    assert fake_redis.get(f"incident:{inc_id}:dumped_at") is None
    status = json.loads(fake_redis.get(f"incident:{inc_id}:archive_status"))
    assert status["status"] == "failed"
    assert status["retryable"] is False
    assert not (tmp_path / "worm" / inc_id).exists()


def test_r4_p2_1_all_malformed_ledger_entries_do_not_skip_archival(tmp_path: Path):
    fake_redis = CorrelatorFakeRedis()
    inc_id = "inc-r4-all-corrupt"
    fake_redis.set(
        f"incident:{inc_id}:state",
        json.dumps({"incident_id": inc_id, "state": "CLOSED", "updated_at": datetime.now(timezone.utc).isoformat()}),
    )
    fake_redis.rpush(f"incident:{inc_id}:ledger", "corrupt-row-0")

    archive_cfg = LedgerArchiveConfig(enabled=True, backend="local", local_path=str(tmp_path / "worm"))
    ledger_cfg = LedgerConfig(dump_on_close=True, storage_path=str(tmp_path / "dump"), archive=archive_cfg)
    with patch("services.api_server.incident_store.ConfigManager") as mock_cfg:
        mock_cfg.return_value.system.ledger = ledger_cfg
        with pytest.raises(ValueError, match="Corrupt ledger entry at index 0"):
            archive_incident_to_disk(fake_redis, inc_id, storage_path=str(tmp_path / "dump"))

    assert fake_redis.get(f"incident:{inc_id}:dumped_at") is None
    status = json.loads(fake_redis.get(f"incident:{inc_id}:archive_status"))
    assert status["status"] == "failed"
    assert status["retryable"] is False
    assert not (tmp_path / "dump" / inc_id).exists()


# ---------------------------------------------------------------------------
# P2-2: Pause endpoint distinguishes empty lease scan from scan failure
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r4_p2_2_list_active_execution_leases_with_status_distinguishes_errors():
    leases, ok, err = await list_active_execution_leases_with_status(None)
    assert leases == []
    assert ok is False
    assert err == "redis_unavailable"

    fake_redis = CorrelatorFakeRedis()
    leases, ok, err = await list_active_execution_leases_with_status(fake_redis)
    assert leases == []
    assert ok is True
    assert err is None


def test_r4_p2_2_pause_endpoint_reports_lease_scan_ok_and_scan_failure():
    fake_redis = CorrelatorFakeRedis()

    with patch("services.api_server.main.ConfigManager") as mock_cfg:
        mock_cfg.return_value.system.system = SystemConfigDetails(api_key="test-key")
        mock_cfg.return_value.system.redis.url = "redis://mock"
        app = create_app()
    app.state.redis = fake_redis
    client = TestClient(app)

    # 1. Clean empty scan -> lease_scan_ok=True, count=0
    ok_resp = client.post(
        "/v1/system/pause",
        json={"reason": "check empty", "actor": "sre"},
        headers={"X-API-Key": "test-key"},
    )
    assert ok_resp.status_code == 200
    ok_data = ok_resp.json()
    assert ok_data["lease_scan_ok"] is True
    assert ok_data["in_flight_lease_count"] == 0
    assert ok_data["in_flight_leases"] == []
    assert "lease_scan_error" not in ok_data

    # 2. Failed scan -> lease_scan_ok=False, count=None, lease_scan_error set
    def _boom_keys(_pattern="*"):
        raise RuntimeError("redis cluster timeout")

    fake_redis.keys = _boom_keys  # type: ignore[method-assign]
    err_resp = client.post(
        "/v1/system/pause",
        json={"reason": "check scan failure", "actor": "sre"},
        headers={"X-API-Key": "test-key"},
    )
    assert err_resp.status_code == 200
    err_data = err_resp.json()
    assert err_data["paused"] is True
    assert err_data["lease_scan_ok"] is False
    assert err_data["in_flight_lease_count"] is None
    assert err_data["in_flight_leases"] == []
    assert "redis cluster timeout" in err_data["lease_scan_error"]
