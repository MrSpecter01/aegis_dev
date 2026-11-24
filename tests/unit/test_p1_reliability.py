"""Regression tests for Priority 1 reliability and recovery hardening."""

import json
import pytest

from services.api_server.ingestion.consumer import run_alert_consumer
from services.api_server.ingestion.correlator import AlertCorrelator
from services.api_server.main import create_app
from shared.config.schemas import IngestionConfig, SystemConfig
from shared.ledger import get_ledger_entries, verify_ledger_chain
from shared.streams import reclaim_stale_messages
from tests.unit.test_consumer import ConsumerFakeRedis
from tests.unit.test_correlator import CorrelatorFakeRedis


class _ReclaimConsumerFakeRedis(ConsumerFakeRedis):
    """Fake Redis simulating pending stream entries reclaimed via XAUTOCLAIM."""

    def __init__(self):
        super().__init__()
        self.pending_messages = []

    def xautoclaim(self, stream, group, consumer, min_idle_time=0, start_id="0-0", count=10):
        claimed = list(self.pending_messages[:count])
        return ("0-0", claimed, [])


@pytest.mark.asyncio
async def test_consumer_reclaims_pending_poison_message_to_dead_letter():
    fake_redis = _ReclaimConsumerFakeRedis()
    fake_redis.pending_messages.append(("msg-stuck-1", {"payload": "bad-json{"}))
    fake_redis.delivery_counts["msg-stuck-1"] = 1
    config = SystemConfig()

    # Attempt 1 & 2 via XAUTOCLAIM -> remains pending (not ACKed, not dead-lettered)
    await run_alert_consumer(fake_redis, config, topology_store=None, run_once=True)
    assert ("stream:alert:raw", "aegis-correlator", "msg-stuck-1") not in fake_redis.acked
    assert len(fake_redis.dead_lettered) == 0

    fake_redis.delivery_counts["msg-stuck-1"] = 3
    # Attempt 3 via XAUTOCLAIM -> reaches max_delivery_attempts, dead-lettered & ACKed
    await run_alert_consumer(fake_redis, config, topology_store=None, run_once=True)
    assert ("stream:alert:raw", "aegis-correlator", "msg-stuck-1") in fake_redis.acked
    assert len(fake_redis.dead_lettered) == 1
    assert "bad-json{" in fake_redis.dead_lettered[0]["payload"]


def test_reclaim_stale_messages_safe_on_uninitialized_redis_subclass():
    fake_redis = CorrelatorFakeRedis()
    assert reclaim_stale_messages(fake_redis, "s", "g", "c") == []
    assert reclaim_stale_messages(None, "s", "g", "c") == []


@pytest.mark.asyncio
async def test_correlator_idempotent_event_id_and_resolved_alert_ledger():
    fake_redis = CorrelatorFakeRedis()
    corr = AlertCorrelator(fake_redis, IngestionConfig(), topology_store=None)

    firing_payload = {
        "groupKey": "idem-grp",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": "HighCPU",
                    "service": "cartservice",
                    "namespace": "boutique",
                    "severity": "critical",
                },
                "fingerprint": "fp-idem-1",
            }
        ],
    }

    inc1 = await corr.process(firing_payload, event_id="1700000-1")
    inc2 = await corr.process(firing_payload, event_id="1700000-1")
    assert inc1 is not None and inc1 == inc2

    # Send resolved alert for same fingerprint -> logs hash-chained LedgerEntry + resolved signal
    resolved_payload = {
        "groupKey": "idem-grp",
        "alerts": [
            {
                "status": "resolved",
                "labels": {
                    "alertname": "HighCPU",
                    "service": "cartservice",
                    "namespace": "boutique",
                    "severity": "critical",
                },
                "fingerprint": "fp-idem-1",
            }
        ],
    }
    res_inc = await corr.process(resolved_payload, event_id="1700000-2")
    assert res_inc == inc1

    entries = get_ledger_entries(fake_redis, inc1)
    assert any(e.event_type == "alert_resolved_signal" for e in entries)
    ok, errs = verify_ledger_chain(entries)
    assert ok is True and errs == []
    signals = fake_redis.lrange(f"incident:{inc1}:resolved_signals", 0, -1)
    assert len(signals) == 1
    assert json.loads(signals[0])["alertname"] == "HighCPU"


def test_readiness_endpoint_503_when_redis_unavailable(mocker):
    from fastapi.testclient import TestClient

    fake_redis = CorrelatorFakeRedis()
    mocker.patch("redis.from_url", return_value=fake_redis)
    app = create_app()

    with TestClient(app) as client:
        # Unhealthy Redis -> 503 on /v1/ready, /v1/health still 200
        app.state.redis = None
        r_down = client.get("/v1/ready")
        assert r_down.status_code == 503
        assert r_down.json()["status"] == "not_ready"

        h_up = client.get("/v1/health")
        assert h_up.status_code == 200

        # Healthy Redis -> 200 on /v1/ready without auth
        fake_redis.ping = lambda: True
        app.state.redis = fake_redis
        r_ok = client.get("/v1/ready")
        assert r_ok.status_code == 200
        assert r_ok.json()["status"] == "ready"


def test_ingest_limits_batch_payload_field_and_rate_limit(mocker):
    from fastapi.testclient import TestClient

    fake_redis = CorrelatorFakeRedis()
    fake_redis.xlen = lambda _k: 1
    mocker.patch("redis.from_url", return_value=fake_redis)
    app = create_app()
    app.state.config.system.ingestion.max_alerts_per_batch = 2
    app.state.config.system.ingestion.max_payload_bytes = 2048
    app.state.config.system.ingestion.ingest_rate_limit_per_minute = 2
    headers = {"X-API-Key": app.state.config.system.system.api_key}

    base_alert = {"labels": {"alertname": "A", "service": "cart", "namespace": "boutique", "severity": "warning"}}

    with TestClient(app) as client:
        app.state.redis = fake_redis

        # 1. Batch > max_alerts_per_batch -> 413
        resp_batch = client.post("/v1/alerts/ingest", json={"alerts": [base_alert, base_alert, base_alert]}, headers=headers)
        assert resp_batch.status_code == 413

        # 2. Payload > max_payload_bytes -> 413
        big_alert = {"labels": {"alertname": "A", "service": "cart", "namespace": "boutique", "desc": "x" * 3000}}
        resp_bytes = client.post("/v1/alerts/ingest", json={"alerts": [big_alert]}, headers=headers)
        assert resp_bytes.status_code == 413

        # 3. Field length > 256 -> 400
        long_field = {"labels": {"alertname": "a" * 300, "service": "cart", "namespace": "boutique"}}
        resp_field = client.post("/v1/alerts/ingest", json={"alerts": [long_field]}, headers=headers)
        assert resp_field.status_code == 400

        # 4. Rate limit: 2 allowed, 3rd -> 429
        assert client.post("/v1/alerts/ingest", json={"alerts": [base_alert]}, headers=headers).status_code == 200
        assert client.post("/v1/alerts/ingest", json={"alerts": [base_alert]}, headers=headers).status_code == 200
        resp_rl = client.post("/v1/alerts/ingest", json={"alerts": [base_alert]}, headers=headers)
        assert resp_rl.status_code == 429

