"""Regression tests for Review 5 P1 correlator atomicity and crash recovery."""

from datetime import datetime, timezone
import json
from unittest.mock import AsyncMock, patch

import pytest
import redis

from services.api_server.incident_store import get_incident
from services.api_server.ingestion.correlator import (
    _MARK_PENDING_RESUME_LUA,
    _TAKEOVER_PENDING_RESUME_LUA,
    AlertCorrelator,
)
from shared.config.schemas import IngestionConfig
from shared.ledger import get_ledger_entries
from tests.unit.test_correlator import CorrelatorFakeRedis


def _firing_payload(
    alertname: str = "HighLatency",
    service: str = "cartservice",
    namespace: str = "boutique",
    fingerprint: str = "fp-r5-1",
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


def _resolved_payload(
    alertname: str = "HighLatency",
    service: str = "cartservice",
    namespace: str = "boutique",
    fingerprint: str = "fp-r5-res",
) -> dict:
    return {
        "groupKey": f"gk-{fingerprint}",
        "alerts": [
            {
                "status": "resolved",
                "labels": {
                    "alertname": alertname,
                    "service": service,
                    "namespace": namespace,
                    "severity": "critical",
                },
                "annotations": {"summary": f"{alertname} resolved"},
                "startsAt": datetime.now(timezone.utc).isoformat(),
                "fingerprint": fingerprint,
            }
        ],
    }


# ---------------------------------------------------------------------------
# P1-2: Resolved-alert side effects are guarded by claim ownership at commit
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r5_p1_2_resolved_signal_aborts_all_writes_when_claim_lost_mid_flight():
    fake_redis = CorrelatorFakeRedis()
    correlator = AlertCorrelator(fake_redis, IngestionConfig())
    inc_id = "inc-r5-res-race"
    fp = "fp-r5-res-race"
    fake_redis.set(f"incident:{inc_id}:state", json.dumps({"incident_id": inc_id, "state": "MONITORING"}))
    fake_redis.set(f"incident:fingerprints:{fp}", inc_id)

    event_id = "evt-r5-res-race"
    idem_key = f"alert:idempotency:{event_id}"

    original_persist = correlator._persist_resolved_signal

    def _steal_claim_before_commit(*args, **kwargs):
        # Another worker took over and finalized the event before commit
        fake_redis.set(idem_key, "inc-winner-other")
        return original_persist(*args, **kwargs)

    correlator._persist_resolved_signal = _steal_claim_before_commit  # type: ignore[method-assign]

    res = await correlator.process(_resolved_payload(fingerprint=fp), event_id=event_id)
    assert res == "inc-winner-other"
    assert fake_redis.lrange(f"incident:{inc_id}:ledger", 0, -1) == []
    assert fake_redis.lrange(f"incident:{inc_id}:resolved_signals", 0, -1) == []
    assert fake_redis.get(idem_key) == "inc-winner-other"


@pytest.mark.asyncio
async def test_r5_p1_2_resolved_signal_commits_ledger_signal_and_idempotency_together():
    fake_redis = CorrelatorFakeRedis()
    correlator = AlertCorrelator(fake_redis, IngestionConfig())
    inc_id = "inc-r5-res-ok"
    fp = "fp-r5-res-ok"
    fake_redis.set(f"incident:{inc_id}:state", json.dumps({"incident_id": inc_id, "state": "MONITORING"}))
    fake_redis.set(f"incident:fingerprints:{fp}", inc_id)

    event_id = "evt-r5-res-ok"
    idem_key = f"alert:idempotency:{event_id}"

    res = await correlator.process(_resolved_payload(fingerprint=fp), event_id=event_id)
    assert res == inc_id
    assert fake_redis.get(idem_key) == inc_id

    entries = get_ledger_entries(fake_redis, inc_id)
    assert len(entries) == 1
    assert entries[0].event_type == "alert_resolved_signal"
    signals = fake_redis.lrange(f"incident:{inc_id}:resolved_signals", 0, -1)
    assert len(signals) == 1
    assert json.loads(signals[0])["fingerprint"] == fp


def test_r5_p1_2_real_redis_persist_resolved_signal_watches_ledger_and_idem():
    client = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)
    correlator = AlertCorrelator(client, IngestionConfig())

    class _MismatchPipe:
        def __init__(self):
            self.watched = []
            self.unwatched = False
            self.multi_called = False

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def watch(self, *keys):
            self.watched.extend(keys)
            return True

        def get(self, _key):
            return "in_progress:other-owner"

        def unwatch(self):
            self.unwatched = True

        def multi(self):
            self.multi_called = True

    pipe = _MismatchPipe()
    client.pipeline = lambda *a, **kw: pipe  # type: ignore[method-assign]

    from shared.models.enums import IncidentState
    from shared.models.ledger import LedgerEntry

    entry = LedgerEntry(
        entry_id="led-res-test",
        incident_id="inc-real-1",
        state=IncidentState.MONITORING,
        event_type="alert_resolved_signal",
        source="correlator",
        details={"fingerprint": "fp-1"},
    )
    ok = correlator._persist_resolved_signal(
        "inc-real-1",
        entry,
        json.dumps({"fingerprint": "fp-1"}),
        idem_key="alert:idempotency:evt-real-res",
        claim_token="in_progress:stale-owner",
    )
    assert ok is False
    assert pipe.unwatched is True
    assert pipe.multi_called is False
    assert "incident:inc-real-1:ledger" in pipe.watched
    assert "alert:idempotency:evt-real-res" in pipe.watched


# ---------------------------------------------------------------------------
# P1-3: Crash after correlation persistence resumes workflow transitions
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r5_p1_3_crash_after_persist_marks_pending_resume_and_retry_completes_workflow():
    fake_redis = CorrelatorFakeRedis()
    correlator = AlertCorrelator(fake_redis, IngestionConfig())
    event_id = "evt-r5-crash-1"
    idem_key = f"alert:idempotency:{event_id}"
    payload = _firing_payload(fingerprint="fp-r5-crash-1")
    ingest_meta = {
        "ingested_by": "alertmanager",
        "ingested_key_id": "key-1",
        "ingested_entity_type": "webhook",
    }

    with patch("services.api_server.ingestion.correlator.load_machine") as mock_load:
        class _CrashingMachine:
            state = "NEW"

            async def trigger(self, *_args, **_kwargs):
                raise RuntimeError("simulated crash during alert_received")

        mock_load.return_value = _CrashingMachine()
        with pytest.raises(RuntimeError, match="simulated crash"):
            await correlator.process(payload, ingest_meta=ingest_meta, event_id=event_id)

    # Incident persisted in NEW, and idempotency key transitioned to pending_resume:<inc_id>
    pending_val = fake_redis.get(idem_key)
    assert isinstance(pending_val, str)
    assert pending_val.startswith("pending_resume:")
    inc_id = pending_val.split(":", 1)[1]
    inc_record = get_incident(fake_redis, inc_id)
    assert inc_record is not None
    assert inc_record["state"] == "NEW"

    # Retry with same event_id resumes transitions NEW -> GROUPING -> TRIAGE without duplicate incident
    with (
        patch("shared.audit.tracker.record_interaction_async", new=AsyncMock()) as mock_audit,
        patch("services.api_server.notifications.dispatch_notification_background") as mock_notify,
    ):
        resumed_id = await correlator.process(payload, ingest_meta=ingest_meta, event_id=event_id)
        assert resumed_id == inc_id
        assert fake_redis.get(idem_key) == inc_id
        resumed_inc = get_incident(fake_redis, inc_id)
        assert resumed_inc is not None
        assert resumed_inc["state"] == "TRIAGE"
        assert mock_audit.await_count == 1
        assert mock_notify.call_count == 1

        # Second call after completion is idempotent and does not duplicate audit or notifications
        replay_id = await correlator.process(payload, ingest_meta=ingest_meta, event_id=event_id)
        assert replay_id == inc_id
        assert mock_audit.await_count == 1
        assert mock_notify.call_count == 1

    state_keys = [k for k in fake_redis.store if k.startswith("incident:inc-") and k.endswith(":state")]
    assert len(state_keys) == 1


@pytest.mark.asyncio
async def test_r5_p1_3_hard_crash_expired_idem_resumes_stranded_new_incident():
    fake_redis = CorrelatorFakeRedis()
    correlator = AlertCorrelator(fake_redis, IngestionConfig())
    event_id = "evt-r5-hard-crash"
    idem_key = f"alert:idempotency:{event_id}"
    payload = _firing_payload(fingerprint="fp-r5-hard-crash")

    with patch("services.api_server.ingestion.correlator.load_machine") as mock_load:
        class _CrashingMachine:
            state = "NEW"

            async def trigger(self, *_args, **_kwargs):
                raise RuntimeError("hard crash")

        mock_load.return_value = _CrashingMachine()
        with pytest.raises(RuntimeError, match="hard crash"):
            await correlator.process(payload, event_id=event_id)

    pending_val = fake_redis.get(idem_key)
    assert isinstance(pending_val, str) and pending_val.startswith("pending_resume:")
    inc_id = pending_val.split(":", 1)[1]

    # Simulate hard crash where pending_resume TTL expired or key disappeared
    fake_redis.delete(idem_key)
    assert get_incident(fake_redis, inc_id)["state"] == "NEW"

    resumed_id = await correlator.process(payload, event_id=event_id)
    assert resumed_id == inc_id
    assert fake_redis.get(idem_key) == inc_id
    assert get_incident(fake_redis, inc_id)["state"] == "TRIAGE"
    state_keys = [k for k in fake_redis.store if k.startswith("incident:inc-") and k.endswith(":state")]
    assert len(state_keys) == 1


def test_r5_p1_3_real_redis_pending_resume_lua_transitions():
    client = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)
    correlator = AlertCorrelator(client, IngestionConfig())
    eval_calls = []

    client.get = lambda _k: "pending_resume:inc-abc"  # type: ignore[method-assign]
    client.set = lambda *a, **kw: False  # type: ignore[method-assign]

    def _fake_eval(script, numkeys, *args):
        eval_calls.append((script, numkeys, args))
        return 1

    client.eval = _fake_eval  # type: ignore[method-assign]

    claimed, existing, resume_id, tok = correlator._claim_or_resume_idempotency(
        "alert:idempotency:evt-lua",
        "in_progress:init",
        claim_ttl=90,
    )
    assert claimed is True
    assert existing is None
    assert resume_id == "inc-abc"
    assert tok.startswith("pending_workflow:inc-abc:")
    assert eval_calls[0][0] == _TAKEOVER_PENDING_RESUME_LUA

    correlator._mark_pending_resume("alert:idempotency:evt-lua", tok, "inc-abc")
    assert eval_calls[1][0] == _MARK_PENDING_RESUME_LUA
    assert eval_calls[1][2][1] == tok
    assert eval_calls[1][2][2] == "pending_resume:inc-abc"
