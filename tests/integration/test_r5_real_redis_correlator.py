"""Real-Redis integration tests for Review 5/6 correlator claim-ownership and crash-recovery paths."""

from datetime import datetime, timezone
import json
import os
from typing import Iterator
from unittest.mock import AsyncMock, patch
from urllib.parse import urlparse, urlunparse
import uuid

import pytest
import redis

from services.api_server.incident_store import get_incident
from services.api_server.ingestion.correlator import AlertCorrelator
from shared.config.schemas import IngestionConfig
from shared.ledger import get_ledger_entries
from shared.models.alerts import Alert, AlertGroup
from shared.models.enums import IncidentState, Severity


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
    """Provide a real Redis client with automatic cleanup of test keys."""
    client = redis.from_url(_resolve_redis_url(), decode_responses=False)
    try:
        if not client.ping():
            pytest.skip("Redis ping failed")
    except Exception as exc:
        pytest.skip(f"Redis unavailable for integration test: {exc}")

    created_keys: list[str] = []
    ns = f"r5-it-{uuid.uuid4().hex[:8]}"
    try:
        yield client, created_keys, ns
    finally:
        for key in created_keys:
            client.delete(key)
        client.delete(f"active:namespace:{ns}")
        client.close()


def _firing_payload(fingerprint: str, ns: str) -> dict:
    return {
        "groupKey": f"gk-{fingerprint}",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": "HighLatency",
                    "service": "cartservice",
                    "namespace": ns,
                    "severity": "critical",
                },
                "annotations": {"summary": "HighLatency on cartservice"},
                "startsAt": datetime.now(timezone.utc).isoformat(),
                "fingerprint": fingerprint,
            }
        ],
    }


def _resolved_payload(fingerprint: str, ns: str) -> dict:
    return {
        "groupKey": f"gk-{fingerprint}",
        "alerts": [
            {
                "status": "resolved",
                "labels": {
                    "alertname": "HighLatency",
                    "service": "cartservice",
                    "namespace": ns,
                    "severity": "critical",
                },
                "annotations": {"summary": "HighLatency resolved"},
                "startsAt": datetime.now(timezone.utc).isoformat(),
                "fingerprint": fingerprint,
            }
        ],
    }


@pytest.mark.asyncio
async def test_real_redis_resolved_signal_commits_and_aborts_on_claim_loss(live_redis):
    r_client, created_keys, ns = live_redis
    correlator = AlertCorrelator(r_client, IngestionConfig())

    # 1. Happy path: resolved signal commits ledger entry, signal list, and idempotency atomically
    inc_id = f"inc-r5it-{uuid.uuid4().hex[:6]}"
    fp_ok = f"fp-r5ok-{uuid.uuid4().hex[:6]}"
    evt_ok = f"evt-r5ok-{uuid.uuid4().hex[:6]}"
    idem_ok = f"alert:idempotency:{evt_ok}"
    created_keys.extend([
        f"incident:{inc_id}:state",
        f"incident:{inc_id}:ledger",
        f"incident:{inc_id}:resolved_signals",
        f"incident:fingerprints:{fp_ok}",
        idem_ok,
    ])
    r_client.set(f"incident:{inc_id}:state", json.dumps({"incident_id": inc_id, "state": IncidentState.MONITORING.value}))
    r_client.set(f"incident:fingerprints:{fp_ok}", inc_id)

    res_ok = await correlator.process(_resolved_payload(fp_ok, ns), event_id=evt_ok)
    assert res_ok == inc_id
    assert r_client.get(idem_ok).decode("utf-8") == inc_id
    assert len(get_ledger_entries(r_client, inc_id)) == 1
    assert r_client.llen(f"incident:{inc_id}:resolved_signals") == 1

    # 2. Claim-loss race: another worker takes over idempotency key before WATCH/MULTI commit
    inc_race = f"inc-r5race-{uuid.uuid4().hex[:6]}"
    fp_race = f"fp-r5race-{uuid.uuid4().hex[:6]}"
    evt_race = f"evt-r5race-{uuid.uuid4().hex[:6]}"
    idem_race = f"alert:idempotency:{evt_race}"
    created_keys.extend([
        f"incident:{inc_race}:state",
        f"incident:{inc_race}:ledger",
        f"incident:{inc_race}:resolved_signals",
        f"incident:fingerprints:{fp_race}",
        idem_race,
    ])
    r_client.set(f"incident:{inc_race}:state", json.dumps({"incident_id": inc_race, "state": IncidentState.MONITORING.value}))
    r_client.set(f"incident:fingerprints:{fp_race}", inc_race)

    orig_persist = correlator._persist_resolved_signal

    def _steal_before_watch(*args, **kwargs):
        r_client.set(idem_race, "inc-winner-real-redis")
        return orig_persist(*args, **kwargs)

    correlator._persist_resolved_signal = _steal_before_watch  # type: ignore[method-assign]
    res_race = await correlator.process(_resolved_payload(fp_race, ns), event_id=evt_race)
    assert res_race == "inc-winner-real-redis"
    assert r_client.llen(f"incident:{inc_race}:ledger") == 0
    assert r_client.llen(f"incident:{inc_race}:resolved_signals") == 0


@pytest.mark.asyncio
async def test_real_redis_crash_after_association_recovers_via_pending_resume(live_redis):
    r_client, created_keys, ns = live_redis
    correlator = AlertCorrelator(r_client, IngestionConfig())

    fp = f"fp-r5crash-{uuid.uuid4().hex[:6]}"
    evt = f"evt-r5crash-{uuid.uuid4().hex[:6]}"
    idem_key = f"alert:idempotency:{evt}"
    payload = _firing_payload(fp, ns)
    ingest_meta = {
        "ingested_by": "alertmanager",
        "ingested_key_id": "key-r5-it",
        "ingested_entity_type": "webhook",
    }
    created_keys.extend([
        idem_key,
        f"incident:fingerprints:{fp}",
        f"flap:count:{fp}",
        f"recurrence:history:{ns}:cartservice:HighLatency",
    ])

    with patch("services.api_server.ingestion.correlator.load_machine") as mock_load:
        class _CrashingMachine:
            state = "NEW"

            async def trigger(self, *_args, **_kwargs):
                raise RuntimeError("simulated real-redis crash after correlation persistence")

        mock_load.return_value = _CrashingMachine()
        with pytest.raises(RuntimeError, match="simulated real-redis crash"):
            await correlator.process(payload, ingest_meta=ingest_meta, event_id=evt)

    raw_pending = r_client.get(idem_key).decode("utf-8")
    assert raw_pending.startswith("pending_resume:")
    inc_id = raw_pending.split(":", 1)[1]
    created_keys.extend([
        f"incident:{inc_id}:state",
        f"incident:{inc_id}:alert_group",
        f"incident:{inc_id}:ledger",
        f"incident:{inc_id}:interaction_recorded",
        f"incident:{inc_id}:notified",
        f"incident:{inc_id}:workflow_lock",
    ])
    assert get_incident(r_client, inc_id)["state"] == "NEW"

    with (
        patch("shared.audit.tracker.record_interaction_async", new=AsyncMock()) as mock_audit,
        patch("services.api_server.notifications.dispatch_notification_background") as mock_notify,
    ):
        resumed = await correlator.process(payload, ingest_meta=ingest_meta, event_id=evt)
        assert resumed == inc_id
        assert r_client.get(idem_key).decode("utf-8") == inc_id
        assert get_incident(r_client, inc_id)["state"] == "TRIAGE"
        assert mock_audit.await_count == 1
        assert mock_notify.call_count == 1
