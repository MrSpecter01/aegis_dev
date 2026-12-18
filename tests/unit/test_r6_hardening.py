"""Regression tests for Review 6 hardening: correlator races, prod fail-closed Redis, S3 WORM, and RBAC."""

from datetime import datetime, timezone
import json
from typing import Any, Dict

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from services.api_server.ingestion.correlator import AlertCorrelator
from services.api_server.middleware import APIKeyMiddleware
from shared.auth.registry import IdentityRegistry
from shared.config.schemas import (
    ExternalClientIdentityConfig,
    IdentitiesConfig,
    IngestionConfig,
    LedgerArchiveConfig,
    OperatorIdentityConfig,
    WebhookIdentityConfig,
)
from shared.ledger.archive import S3ObjectLockArchiver
from shared.ledger.writer import GENESIS_HASH, compute_entry_hash
from shared.models.alerts import Alert, AlertGroup
from shared.models.enums import IncidentState, Severity
from shared.models.ledger import LedgerEntry
from shared.sag.halt import set_global_halt_state
from shared.sag.validator import (
    claim_action_execution,
    release_execution_lease,
    verify_and_claim_action_execution,
    verify_execution_lease,
)
from tests.unit.test_correlator import CorrelatorFakeRedis
from tests.unit.test_s3_worm_archiver import _FakePreconditionError, _FakeS3Client


def _make_alert_group() -> AlertGroup:
    alert = Alert(
        status="firing",
        labels={"alertname": "HighLatency", "service": "cartservice", "namespace": "boutique", "severity": "critical"},
        annotations={"summary": "HighLatency"},
        startsAt=datetime.now(timezone.utc),
        fingerprint="fp-r6-1",
    )
    return AlertGroup(
        group_id="gk-r6-1",
        primary_alert=alert,
        related_alerts=[],
        severity=Severity.P1,
        affected_service="cartservice",
        affected_namespace="boutique",
        fingerprints=["fp-r6-1"],
    )


@pytest.mark.asyncio
async def test_r6_concurrent_resume_waiter_waits_for_winner_instead_of_returning_none():
    fake_redis = CorrelatorFakeRedis()
    correlator = AlertCorrelator(fake_redis, IngestionConfig())
    idem_key = "alert:idempotency:evt-r6-race"
    inc_id = "inc-r6-winner"
    fake_redis.set(idem_key, f"pending_resume:{inc_id}")

    reads = {"n": 0}
    orig_read = correlator._read_idempotency_value

    def _loser_takeover(*_args, **_kwargs):
        # Peer worker won takeover right before us
        fake_redis.set(idem_key, f"pending_workflow:{inc_id}:peer-token")
        return False, None, None, "in_progress:ignored"

    def _peer_finishes_on_poll(key: str):
        reads["n"] += 1
        if reads["n"] >= 3:
            fake_redis.set(idem_key, inc_id)
        return orig_read(key)

    correlator._claim_or_resume_idempotency = _loser_takeover  # type: ignore[method-assign]
    correlator._read_idempotency_value = _peer_finishes_on_poll  # type: ignore[method-assign]

    res = await correlator.process(
        {"alerts": []},
        event_id="evt-r6-race",
    )
    assert res == inc_id


@pytest.mark.asyncio
async def test_r6_complete_workflow_aborts_if_claim_lost_mid_flight():
    fake_redis = CorrelatorFakeRedis()
    correlator = AlertCorrelator(fake_redis, IngestionConfig())
    inc_id = "inc-r6-midloss"
    idem_key = "alert:idempotency:evt-r6-midloss"
    grp = _make_alert_group()
    fake_redis.set(f"incident:{inc_id}:state", json.dumps({"incident_id": inc_id, "state": "NEW"}))
    fake_redis.set(idem_key, "inc-other-owner")

    res = await correlator._complete_new_incident_workflow(
        incident_id=inc_id,
        alert_group=grp,
        first_alert=grp.primary_alert,
        severity=Severity.P1,
        ingest_meta={"ingested_by": "alertmanager"},
        idem_key=idem_key,
        claim_token="pending_workflow:inc-r6-midloss:stale",
    )
    assert res == "inc-other-owner"
    assert json.loads(fake_redis.get(f"incident:{inc_id}:state"))["state"] == "NEW"
    assert fake_redis.get(f"incident:{inc_id}:notified") is None


def test_r6_resolved_signal_skips_closed_incident():
    fake_redis = CorrelatorFakeRedis()
    correlator = AlertCorrelator(fake_redis, IngestionConfig())
    inc_id = "inc-r6-closed"
    idem_key = "alert:idempotency:evt-r6-closed"
    fake_redis.set(f"incident:{inc_id}:state", json.dumps({"incident_id": inc_id, "state": "CLOSED"}))
    fake_redis.set(idem_key, "in_progress:tok-1")

    entry = LedgerEntry(
        entry_id="led-r6-closed",
        incident_id=inc_id,
        state=IncidentState.CLOSED,
        event_type="alert_resolved_signal",
        source="correlator",
        details={"fingerprint": "fp-closed"},
    )
    ok = correlator._persist_resolved_signal(
        inc_id,
        entry,
        json.dumps({"fingerprint": "fp-closed"}),
        idem_key=idem_key,
        claim_token="in_progress:tok-1",
    )
    assert ok is False
    assert fake_redis.lrange(f"incident:{inc_id}:ledger", 0, -1) == []
    assert fake_redis.lrange(f"incident:{inc_id}:resolved_signals", 0, -1) == []


@pytest.mark.asyncio
async def test_r6_production_env_fails_closed_on_non_real_redis(monkeypatch):
    monkeypatch.setenv("AEGIS_ENV", "production")
    fake_redis = CorrelatorFakeRedis()

    with pytest.raises(PermissionError, match="Production environment requires a real Redis"):
        await set_global_halt_state(fake_redis, paused=True, payload={"actor": "admin"})

    with pytest.raises(PermissionError, match="Production environment requires a real Redis"):
        await claim_action_execution(fake_redis, "inc-1", "act-1", "restart_pod")

    with pytest.raises(PermissionError, match="Production environment requires a real Redis"):
        await verify_and_claim_action_execution(
            fake_redis,
            "inc-1",
            "act-1",
            "restart_pod",
            target_resource="cartservice",
            parameters={},
        )

    with pytest.raises(PermissionError, match="Production environment requires a real Redis"):
        await verify_execution_lease(fake_redis, "inc-1", "act-1", "restart_pod", "nonce-1")

    with pytest.raises(PermissionError, match="Production environment requires a real Redis"):
        await release_execution_lease(fake_redis, "inc-1", "act-1", "restart_pod", "nonce-1")

    correlator = AlertCorrelator(fake_redis, IngestionConfig())
    with pytest.raises(RuntimeError, match="Production environment requires a real Redis"):
        correlator._claim_idempotency("alert:idempotency:evt-prod", "in_progress:tok")


def test_r6_s3_archiver_production_defaults_and_concurrent_manifest_retry(monkeypatch):
    monkeypatch.setenv("AEGIS_ENV", "production")
    cfg = LedgerArchiveConfig(
        enabled=True,
        backend="s3",
        signing_key="r6-signing-key",
        retention_days=7,
        backend_options={"bucket": "aegis-worm-test", "prefix": "r6"},
    )
    fake_s3 = _FakeS3Client()
    archiver = S3ObjectLockArchiver(cfg, s3_client=fake_s3)
    assert archiver.verify_bucket_on_export is True

    class _BrokenBucketS3(_FakeS3Client):
        def get_object_lock_configuration(self, Bucket: str) -> Dict[str, Any]:
            raise RuntimeError("ObjectLockConfigurationNotFoundError")

    broken_archiver = S3ObjectLockArchiver(cfg, s3_client=_BrokenBucketS3())
    with pytest.raises(RuntimeError, match="Object Lock configuration check failed"):
        broken_archiver.verify_bucket_configuration()

    # Simulate PreconditionFailed while peer finishes writing manifest.json between verify attempts
    e1 = LedgerEntry(
        entry_id="led-s3-r6-1",
        incident_id="inc-r6-s3",
        timestamp=datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc),
        state=IncidentState.TRIAGE,
        event_type="incident_opened",
        source="unit_test",
        details={},
        prev_hash=GENESIS_HASH,
    )
    e1.entry_hash = compute_entry_hash(e1, GENESIS_HASH)

    class _RacyS3(_FakeS3Client):
        def __init__(self) -> None:
            super().__init__()
            self.verify_calls = 0

        def put_object(self, **kwargs: Any) -> Dict[str, Any]:
            if kwargs.get("Key", "").endswith("/ledger_full.json"):
                raise _FakePreconditionError(kwargs["Key"])
            return super().put_object(**kwargs)

    racy_s3 = _RacyS3()
    racy_archiver = S3ObjectLockArchiver(cfg, s3_client=racy_s3)

    # First verify sees missing manifest; second verify sees completed manifest
    state = {"calls": 0}
    orig_verify = racy_archiver.verify

    def _delayed_verify(incident_id: str, signing_key: str = ""):
        state["calls"] += 1
        if state["calls"] == 1:
            return False, ["Missing archived manifest object: s3://aegis-worm-test/r6/inc-r6-s3/manifest.json"]
        return True, []

    racy_archiver.verify = _delayed_verify  # type: ignore[method-assign]
    with pytest.raises(FileExistsError, match="Verified S3 WORM archive already exists"):
        racy_archiver.export("inc-r6-s3", [e1])
    assert state["calls"] == 2
    assert orig_verify is not None


def test_r6_rbac_fail_closed_and_role_scope_enforcement(monkeypatch):
    monkeypatch.setenv("AEGIS_TEST_ADMIN_KEY", "k-admin")
    monkeypatch.setenv("AEGIS_TEST_OP_KEY", "k-operator")
    monkeypatch.setenv("AEGIS_TEST_VIEWER_KEY", "k-viewer")
    monkeypatch.setenv("AEGIS_TEST_WH_KEY", "k-webhook")
    monkeypatch.setenv("AEGIS_TEST_EXT_KEY", "k-ext")

    identities = IdentitiesConfig(
        operators=[
            OperatorIdentityConfig(id="op-admin", username="admin", role="admin", api_key_env="AEGIS_TEST_ADMIN_KEY"),
            OperatorIdentityConfig(id="op-1", username="alice", role="operator", api_key_env="AEGIS_TEST_OP_KEY"),
            OperatorIdentityConfig(id="op-2", username="bob", role="viewer", api_key_env="AEGIS_TEST_VIEWER_KEY"),
        ],
        webhooks=[
            WebhookIdentityConfig(
                id="wh-am",
                name="alertmanager",
                api_key_env="AEGIS_TEST_WH_KEY",
                scopes=["alerts:ingest"],
            )
        ],
        external_clients=[
            ExternalClientIdentityConfig(
                id="ext-ro",
                name="reporting",
                api_key_env="AEGIS_TEST_EXT_KEY",
                scopes=["incidents:read", "system:read"],
            )
        ],
    )
    registry = IdentityRegistry.from_config(identities)

    app = FastAPI()
    app.add_middleware(APIKeyMiddleware, registry=registry)

    @app.post("/v1/system/pause")
    def _pause():
        return {"ok": True}

    @app.post("/v1/system/resume")
    def _resume():
        return {"ok": True}

    @app.post("/v1/incidents/{incident_id}/approve")
    def _approve(incident_id: str):
        return {"ok": True, "incident_id": incident_id}

    @app.post("/v1/incidents/{incident_id}/steer")
    def _steer(incident_id: str):
        return {"ok": True, "incident_id": incident_id}

    @app.post("/v1/incidents/{incident_id}/transition")
    def _transition(incident_id: str):
        return {"ok": True, "incident_id": incident_id}

    @app.put("/v1/config/system")
    def _cfg():
        return {"ok": True}

    @app.post("/v1/unmapped-admin-route")
    def _unmapped():
        return {"ok": True}

    client = TestClient(app)

    # Under-scoped principals must be rejected with 403 on all privileged / unmapped endpoints
    for bad_key in ("k-viewer", "k-webhook", "k-ext"):
        headers = {"X-API-Key": bad_key}
        assert client.post("/v1/system/pause", headers=headers).status_code == 403
        assert client.post("/v1/system/resume", headers=headers).status_code == 403
        assert client.post("/v1/incidents/inc-1/approve", headers=headers).status_code == 403
        assert client.post("/v1/incidents/inc-1/steer", headers=headers).status_code == 403
        assert client.put("/v1/config/system", headers=headers).status_code == 403
        assert client.post("/v1/unmapped-admin-route", headers=headers).status_code == 403

    # Operator can halt, approve, and steer, but cannot transition or edit config or hit unmapped routes
    op_headers = {"X-API-Key": "k-operator"}
    assert client.post("/v1/system/pause", headers=op_headers).status_code == 200
    assert client.post("/v1/system/resume", headers=op_headers).status_code == 200
    assert client.post("/v1/incidents/inc-1/approve", headers=op_headers).status_code == 200
    assert client.post("/v1/incidents/inc-1/steer", headers=op_headers).status_code == 200
    assert client.post("/v1/incidents/inc-1/transition", headers=op_headers).status_code == 403
    assert client.put("/v1/config/system", headers=op_headers).status_code == 403
    assert client.post("/v1/unmapped-admin-route", headers=op_headers).status_code == 403

    # Admin has wildcard scope and succeeds across all routes
    admin_headers = {"X-API-Key": "k-admin"}
    assert client.post("/v1/incidents/inc-1/transition", headers=admin_headers).status_code == 200
    assert client.put("/v1/config/system", headers=admin_headers).status_code == 200
    assert client.post("/v1/unmapped-admin-route", headers=admin_headers).status_code == 200
