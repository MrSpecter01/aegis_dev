"""Real-Redis integration tests for Review 4 safety, concurrency, and audit fixes."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from typing import Iterator
from unittest.mock import patch
from urllib.parse import urlparse, urlunparse
import uuid

import pytest
import redis

from services.api_server.incident_store import archive_incident_to_disk
from services.api_server.ingestion.correlator import AlertCorrelator
from shared.config.schemas import IngestionConfig, LedgerArchiveConfig, LedgerConfig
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
    release_execution_lease,
    verify_and_claim_action_execution,
    verify_execution_lease,
)


def _resolve_redis_url() -> str:
    raw_url = (os.getenv("REDIS_URL") or "redis://127.0.0.1:6379/0").strip()
    parsed = urlparse(raw_url)
    if parsed.hostname == "redis":
        port_part = f":{parsed.port}" if parsed.port else ""
        auth_part = ""
        if parsed.username or parsed.password:
            user = parsed.username or ""
            pw = f":{parsed.password}" if parsed.password is not None else ""
            auth_part = f"{user}{pw}@"
        return urlunparse(parsed._replace(netloc=f"{auth_part}127.0.0.1{port_part}"))
    return raw_url


@pytest.fixture()
def live_redis() -> Iterator[tuple[redis.Redis, list[str], str]]:
    """Provide a real Redis client (decode_responses=False) with automatic key and halt cleanup."""
    client = redis.from_url(_resolve_redis_url(), decode_responses=False)
    try:
        if not client.ping():
            pytest.skip("Redis ping failed")
    except Exception as exc:
        pytest.skip(f"Redis unavailable for integration test: {exc}")

    saved_halt = client.get(GLOBAL_HALT_KEY)
    saved_epoch = client.get(GLOBAL_HALT_EPOCH_KEY)
    created_keys: list[str] = []
    run_tag = uuid.uuid4().hex[:8]
    ns = f"r4-it-{run_tag}"

    try:
        yield client, created_keys, ns
    finally:
        for key in created_keys:
            client.delete(key)
        client.delete(f"active:namespace:{ns}")
        if saved_halt is None:
            client.delete(GLOBAL_HALT_KEY)
        else:
            client.set(GLOBAL_HALT_KEY, saved_halt)
        if saved_epoch is None:
            client.delete(GLOBAL_HALT_EPOCH_KEY)
        else:
            client.set(GLOBAL_HALT_EPOCH_KEY, saved_epoch)
        client.close()


def _future_iso(minutes: int = 15) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()


@pytest.mark.asyncio
async def test_real_redis_lua_invalidates_pre_pause_lease_after_pause_resume(live_redis):
    r_client, created_keys, ns = live_redis
    ep0, _ = await set_global_halt_state(r_client, paused=False, payload={"actor": "r4-it"})

    inc_id = f"inc-{ns}-lease"
    act_id = f"act-{ns}-lease"
    state_key = f"incident:{inc_id}:state"
    act_key = f"incident:{inc_id}:action:{act_id}"
    claim_key = f"incident:{inc_id}:action:{act_id}:claimed:restart_pod"
    lease_key = f"incident:{inc_id}:action:{act_id}:lease:restart_pod"
    created_keys.extend([state_key, act_key, claim_key, lease_key])

    r_client.set(
        state_key,
        json.dumps({"incident_id": inc_id, "affected_namespace": ns, "affected_service": "cartservice"}),
    )
    r_client.set(
        act_key,
        json.dumps({
            "action_id": act_id,
            "incident_id": inc_id,
            "status": "approved",
            "approved_halt_epoch": ep0,
            "expires_at": _future_iso(),
            "proposal": {
                "actions": [
                    {
                        "tool_name": "restart_pod",
                        "target_resource": "cartservice-1",
                        "parameters": {"namespace": ns, "pod_name": "cartservice-1"},
                    }
                ]
            },
        }),
    )

    nonce = await verify_and_claim_action_execution(
        r_client,
        inc_id,
        act_id,
        tool_name="restart_pod",
        target_resource="cartservice-1",
        parameters={"namespace": ns, "pod_name": "cartservice-1"},
    )
    lease_doc = json.loads(r_client.get(lease_key).decode("utf-8"))
    assert lease_doc["halt_epoch"] == ep0

    await verify_execution_lease(r_client, inc_id, act_id, "restart_pod", nonce)

    await set_global_halt_state(r_client, paused=True, payload={"actor": "r4-it", "reason": "pause-check"})
    await set_global_halt_state(r_client, paused=False, payload={"actor": "r4-it"})

    with pytest.raises(PermissionError, match="halt epoch transition"):
        await verify_execution_lease(r_client, inc_id, act_id, "restart_pod", nonce)

    await release_execution_lease(r_client, inc_id, act_id, "restart_pod", nonce)


@pytest.mark.asyncio
async def test_real_redis_correlator_watch_multi_aborts_on_lost_ownership(live_redis):
    r_client, created_keys, ns = live_redis
    correlator = AlertCorrelator(r_client, IngestionConfig())

    # 1. New-incident path: lost ownership before commit leaves zero orphans
    fp_new = f"fp-{ns}-new"
    evt_new = f"evt-{ns}-new"
    created_keys.extend([
        f"alert:idempotency:{evt_new}",
        f"flap:count:{fp_new}",
        f"incident:fingerprints:{fp_new}",
        f"recurrence:history:{ns}:checkout:HighLatency",
    ])
    orig_prepare = correlator._prepare_recurrence_update

    def _steal_new_claim(*args, **kwargs):
        res = orig_prepare(*args, **kwargs)
        r_client.set(f"alert:idempotency:{evt_new}", "inc-winning-worker")
        return res

    correlator._prepare_recurrence_update = _steal_new_claim  # type: ignore[method-assign]
    winner = await correlator.process(
        {
            "groupKey": f"gk-{ns}-new",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "HighLatency",
                        "service": "checkout",
                        "namespace": ns,
                        "severity": "critical",
                    },
                    "annotations": {},
                    "startsAt": datetime.now(timezone.utc).isoformat(),
                    "fingerprint": fp_new,
                }
            ],
        },
        event_id=evt_new,
    )
    assert winner == "inc-winning-worker"
    assert r_client.get(f"incident:fingerprints:{fp_new}") is None
    assert r_client.get(f"recurrence:history:{ns}:checkout:HighLatency") is None
    assert r_client.smembers(f"active:namespace:{ns}") == set()

    # Restore original method for dedup-merge check
    correlator._prepare_recurrence_update = orig_prepare  # type: ignore[method-assign]

    # 2. Dedup-merge path: lost ownership before commit does not mutate alert_group
    existing_id = f"inc-{ns}-existing"
    fp_dedup = f"fp-{ns}-dedup"
    evt_dedup = f"evt-{ns}-dedup"
    created_keys.extend([
        f"incident:{existing_id}:state",
        f"incident:{existing_id}:alert_group",
        f"incident:fingerprints:{fp_dedup}",
        f"alert:idempotency:{evt_dedup}",
        f"flap:count:{fp_dedup}",
    ])
    first_alert = Alert(
        status="firing",
        labels={"alertname": "HighLatency", "service": "cartservice", "namespace": ns, "severity": "critical"},
        annotations={},
        startsAt=datetime.now(timezone.utc),
        fingerprint=fp_dedup,
    )
    orig_group = AlertGroup(
        group_id=f"gk-{ns}-orig",
        primary_alert=first_alert,
        related_alerts=[],
        severity=Severity.P1,
        affected_service="cartservice",
        affected_namespace=ns,
        fingerprints=[fp_dedup],
    )
    r_client.set(
        f"incident:{existing_id}:state",
        json.dumps({"incident_id": existing_id, "state": "TRIAGE", "severity": "P1"}),
    )
    r_client.set(f"incident:{existing_id}:alert_group", orig_group.model_dump_json())
    r_client.set(f"incident:fingerprints:{fp_dedup}", existing_id)

    orig_persist = correlator._persist_correlation_keys

    def _steal_dedup_claim(*args, **kwargs):
        r_client.set(f"alert:idempotency:{evt_dedup}", "inc-dedup-winner")
        return orig_persist(*args, **kwargs)

    correlator._persist_correlation_keys = _steal_dedup_claim  # type: ignore[method-assign]
    dedup_res = await correlator.process(
        {
            "groupKey": f"gk-{ns}-dedup",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "HighLatency",
                        "service": "cartservice",
                        "namespace": ns,
                        "severity": "critical",
                    },
                    "annotations": {},
                    "startsAt": datetime.now(timezone.utc).isoformat(),
                    "fingerprint": fp_dedup,
                },
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "ErrorBurst",
                        "service": "cartservice",
                        "namespace": ns,
                        "severity": "critical",
                    },
                    "annotations": {},
                    "startsAt": datetime.now(timezone.utc).isoformat(),
                    "fingerprint": f"fp-{ns}-extra",
                },
            ],
        },
        event_id=evt_dedup,
    )
    assert dedup_res == "inc-dedup-winner"
    persisted_group = correlator.get_alert_group(existing_id)
    assert persisted_group is not None
    assert persisted_group.related_alerts == []


def test_real_redis_malformed_ledger_tail_blocks_archival(live_redis, tmp_path: Path):
    r_client, created_keys, ns = live_redis
    inc_id = f"inc-{ns}-corrupt"
    created_keys.extend([
        f"incident:{inc_id}:state",
        f"incident:{inc_id}:ledger",
        f"incident:{inc_id}:archive_status",
        f"incident:{inc_id}:dumped_at",
    ])
    r_client.set(
        f"incident:{inc_id}:state",
        json.dumps({"incident_id": inc_id, "state": "CLOSED", "updated_at": datetime.now(timezone.utc).isoformat()}),
    )
    e1 = LedgerEntry(
        entry_id="led-it-1",
        incident_id=inc_id,
        state=IncidentState.TRIAGE,
        event_type="evt_1",
        source="integration_test",
        prev_hash=GENESIS_HASH,
    )
    e1.entry_hash = compute_entry_hash(e1, GENESIS_HASH)
    append_ledger_entry(r_client, inc_id, e1)
    r_client.rpush(f"incident:{inc_id}:ledger", "{corrupt-trailing-row")

    assert len(get_ledger_entries(r_client, inc_id)) == 1

    archive_cfg = LedgerArchiveConfig(enabled=True, backend="local", local_path=str(tmp_path / "worm"))
    ledger_cfg = LedgerConfig(dump_on_close=True, storage_path=str(tmp_path / "dump"), archive=archive_cfg)
    with patch("services.api_server.incident_store.ConfigManager") as mock_cfg:
        mock_cfg.return_value.system.ledger = ledger_cfg
        with pytest.raises(ValueError, match="Corrupt ledger entry at index 1"):
            archive_incident_to_disk(r_client, inc_id, storage_path=str(tmp_path / "dump"))

    assert r_client.get(f"incident:{inc_id}:dumped_at") is None
    status = json.loads(r_client.get(f"incident:{inc_id}:archive_status").decode("utf-8"))
    assert status["status"] == "failed"
    assert status["retryable"] is False
    assert not (tmp_path / "worm" / inc_id).exists()


@pytest.mark.asyncio
async def test_real_redis_active_lease_scan_reports_status_and_redacts_nonce(live_redis):
    r_client, created_keys, ns = live_redis
    await set_global_halt_state(r_client, paused=False, payload={"actor": "r4-it"})

    inc_id = f"inc-{ns}-scan"
    act_id = f"act-{ns}-scan"
    lease_key = f"incident:{inc_id}:action:{act_id}:lease:restart_pod"
    created_keys.append(lease_key)

    r_client.set(
        lease_key,
        json.dumps({
            "nonce": "secret-it-nonce-999",
            "tool": "restart_pod",
            "lease_seconds": 30,
            "claimed_at": datetime.now(timezone.utc).isoformat(),
            "halt_epoch": 1,
        }),
    )

    leases, scan_ok, scan_err = await list_active_execution_leases_with_status(r_client)
    assert scan_ok is True
    assert scan_err is None
    matched = [item for item in leases if item["incident_id"] == inc_id]
    assert len(matched) == 1
    assert matched[0]["action_id"] == act_id
    assert matched[0]["tool"] == "restart_pod"
    assert "nonce" not in matched[0]
    assert "secret-it-nonce-999" not in json.dumps(matched)

    await release_execution_lease(r_client, inc_id, act_id, "restart_pod", "secret-it-nonce-999")
    leases_after, scan_ok_after, scan_err_after = await list_active_execution_leases_with_status(r_client)
    assert scan_ok_after is True
    assert scan_err_after is None
    assert [item for item in leases_after if item["incident_id"] == inc_id] == []
