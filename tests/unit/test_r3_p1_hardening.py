"""Regression tests for Review 3 P1 concurrency and emergency-halt hardening."""

import asyncio
from datetime import datetime, timedelta, timezone
import json
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest
import redis

from services.api_server.ingestion.correlator import (
    _FINALIZE_IDEM_CLAIM_LUA,
    _RENEW_IDEM_CLAIM_LUA,
    AlertCorrelator,
)
from services.api_server.main import create_app
from services.api_server.sag.approval import atomic_decide_action, emit_approval_request
from shared.config.schemas import IngestionConfig
from shared.models.actions import ActionPlanItem, ActionProposal
from shared.sag.halt import (
    GLOBAL_HALT_EPOCH_KEY,
    GLOBAL_HALT_KEY,
    _SET_HALT_STATE_LUA,
    set_global_halt_state,
)
from shared.sag.validator import _ATOMIC_VERIFY_AND_CLAIM_LUA, _CLAIM_EXECUTION_LUA
from tests.unit.test_correlator import CorrelatorFakeRedis


def _future_iso(minutes: int = 15) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()


def _make_proposal(incident_id: str = "inc-r3-1") -> ActionProposal:
    return ActionProposal(
        incident_id=incident_id,
        confidence=0.95,
        risk_assessment="Low risk",
        actions=[
            ActionPlanItem(
                tool_name="restart_pod",
                target_resource="cartservice-1",
                parameters={"namespace": "boutique", "pod_name": "cartservice-1"},
                rationale="Restart crashed pod",
            )
        ],
    )


def _firing_payload(alertname: str = "HighLatency", service: str = "cartservice", namespace: str = "boutique", fingerprint: str = "fp-1") -> dict:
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


def _resolved_payload(alertname: str = "HighLatency", service: str = "cartservice", namespace: str = "boutique", fingerprint: str = "fp-1") -> dict:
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
# P1-1: Atomic pause/resume state + halt epoch + halt-checked approvals
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p1_1_set_global_halt_state_uses_single_lua_script_on_real_redis():
    client = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)
    eval_calls = []

    def _fake_eval(script, numkeys, *args):
        eval_calls.append((script, numkeys, args))
        body = json.loads(args[2])
        body["halt_epoch"] = 7
        return [7, json.dumps(body)]

    client.eval = _fake_eval  # type: ignore[method-assign]
    epoch, persisted = await set_global_halt_state(
        client,
        paused=True,
        payload={"actor": "ops@aegis", "reason": "emergency"},
    )

    assert epoch == 7
    assert persisted["paused"] is True
    assert persisted["halt_epoch"] == 7
    assert persisted["actor"] == "ops@aegis"
    assert len(eval_calls) == 1
    assert eval_calls[0][0] == _SET_HALT_STATE_LUA
    assert eval_calls[0][1] == 2
    assert eval_calls[0][2][0] == GLOBAL_HALT_KEY
    assert eval_calls[0][2][1] == GLOBAL_HALT_EPOCH_KEY


@pytest.mark.asyncio
async def test_p1_1_concurrent_pause_resume_keeps_state_and_epoch_consistent():
    fake_redis = CorrelatorFakeRedis()

    async def _toggle(idx: int) -> tuple[int, dict]:
        return await set_global_halt_state(
            fake_redis,
            paused=(idx % 2 == 0),
            payload={"actor": f"actor-{idx}", "reason": f"r-{idx}"},
        )

    results = await asyncio.gather(*[_toggle(i) for i in range(20)])
    epochs = [ep for ep, _ in results]
    assert sorted(epochs) == list(range(1, 21))

    final_state = json.loads(fake_redis.get(GLOBAL_HALT_KEY))
    final_epoch = int(fake_redis.get(GLOBAL_HALT_EPOCH_KEY))
    assert final_epoch == 20
    assert final_state["halt_epoch"] == final_epoch


def test_p1_1_api_pause_resume_updates_state_and_epoch_atomically(monkeypatch):
    fake_redis = CorrelatorFakeRedis()
    with patch("services.api_server.main.ConfigManager") as mock_cfg:
        mock_cfg.return_value.system.system.api_key = "test-key"
        mock_cfg.return_value.system.system.api_port = 8080
        mock_cfg.return_value.system.redis.url = "redis://mock"
        app = create_app()
    app.state.redis = fake_redis
    client = TestClient(app)
    headers = {"X-API-Key": "test-key"}

    pause_resp = client.post("/v1/system/pause", json={"reason": "incident drill"}, headers=headers)
    assert pause_resp.status_code == 200
    assert pause_resp.json()["paused"] is True
    assert pause_resp.json()["halt_epoch"] == 1
    assert int(fake_redis.get(GLOBAL_HALT_EPOCH_KEY)) == 1
    assert json.loads(fake_redis.get(GLOBAL_HALT_KEY))["halt_epoch"] == 1

    resume_resp = client.post("/v1/system/resume", json={}, headers=headers)
    assert resume_resp.status_code == 200
    assert resume_resp.json()["paused"] is False
    assert resume_resp.json()["halt_epoch"] == 2
    assert int(fake_redis.get(GLOBAL_HALT_EPOCH_KEY)) == 2
    assert json.loads(fake_redis.get(GLOBAL_HALT_KEY))["halt_epoch"] == 2


def test_p1_1_atomic_decide_action_blocks_approval_while_paused_but_allows_denial():
    fake_redis = CorrelatorFakeRedis()
    fake_redis.set(GLOBAL_HALT_EPOCH_KEY, "3")
    fake_redis.set(
        GLOBAL_HALT_KEY,
        json.dumps({"paused": True, "halt_epoch": 3, "reason": "maintenance"}),
    )
    action_key = "incident:inc-halt-1:action:act-1"
    fake_redis.set(
        action_key,
        json.dumps({
            "action_id": "act-1",
            "incident_id": "inc-halt-1",
            "status": "pending",
            "expires_at": _future_iso(),
        }),
    )

    outcome, updated, detail = atomic_decide_action(
        fake_redis,
        incident_id="inc-halt-1",
        action_id="act-1",
        decision="approved",
        actor="op@aegis",
        actor_meta={},
        channel="dashboard",
    )
    assert outcome == "halted"
    assert updated is None
    assert "globally paused" in detail
    assert json.loads(fake_redis.get(action_key))["status"] == "pending"

    # Deny wins even during global pause
    deny_outcome, deny_rec, _ = atomic_decide_action(
        fake_redis,
        incident_id="inc-halt-1",
        action_id="act-1",
        decision="denied",
        actor="op@aegis",
        actor_meta={},
        channel="dashboard",
        reason="unsafe",
    )
    assert deny_outcome == "ok"
    assert deny_rec is not None
    assert deny_rec["status"] == "denied"


def test_p1_1_atomic_decide_action_real_redis_watches_halt_key_and_rejects_mismatch():
    client = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)
    watched = []

    class _FakePipe:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def watch(self, *keys):
            watched.extend(keys)
            return True

        def unwatch(self):
            return True

        def get(self, key):
            if key == "incident:inc-w:action:act-w":
                return json.dumps({"action_id": "act-w", "status": "pending", "expires_at": _future_iso()})
            if key == GLOBAL_HALT_KEY:
                return json.dumps({"paused": False, "halt_epoch": 1})
            if key == GLOBAL_HALT_EPOCH_KEY:
                return "2"
            return None

    client.pipeline = lambda: _FakePipe()  # type: ignore[method-assign]
    outcome, updated, detail = atomic_decide_action(
        client,
        incident_id="inc-w",
        action_id="act-w",
        decision="approved",
        actor="op@aegis",
        actor_meta={},
        channel="dashboard",
    )
    assert set(watched) == {"incident:inc-w:action:act-w", GLOBAL_HALT_KEY, GLOBAL_HALT_EPOCH_KEY}
    assert outcome == "halted"
    assert updated is None
    assert "mismatch" in detail.lower()


def test_p1_1_approve_endpoint_returns_423_when_globally_paused():
    fake_redis = CorrelatorFakeRedis()
    inc_id = "inc-api-halt"
    fake_redis.set(
        f"incident:{inc_id}:state",
        json.dumps({"incident_id": inc_id, "state": "AWAITING_APPROVAL", "severity": "P2"}),
    )
    fake_redis.set(
        f"incident:{inc_id}:action:act-api-1",
        json.dumps({
            "action_id": "act-api-1",
            "incident_id": inc_id,
            "status": "pending",
            "expires_at": _future_iso(),
        }),
    )
    fake_redis.set(GLOBAL_HALT_EPOCH_KEY, "1")
    fake_redis.set(GLOBAL_HALT_KEY, json.dumps({"paused": True, "halt_epoch": 1, "reason": "stop"}))

    with patch("services.api_server.main.ConfigManager") as mock_cfg:
        mock_cfg.return_value.system.system.api_key = "test-key"
        mock_cfg.return_value.system.system.api_port = 8080
        mock_cfg.return_value.system.redis.url = "redis://mock"
        app = create_app()
    app.state.redis = fake_redis
    client = TestClient(app)

    resp = client.post(
        f"/v1/incidents/{inc_id}/approve",
        json={"action_id": "act-api-1", "decision": "approved", "actor": "sre", "channel": "dashboard"},
        headers={"X-API-Key": "test-key"},
    )
    assert resp.status_code == 423
    assert "Emergency Standby" in resp.json()["detail"] or "globally paused" in resp.json()["detail"]


@pytest.mark.asyncio
async def test_p1_1_emit_approval_request_downgrades_auto_approve_when_paused():
    fake_redis = CorrelatorFakeRedis()
    fake_redis.set(GLOBAL_HALT_EPOCH_KEY, "2")
    fake_redis.set(GLOBAL_HALT_KEY, json.dumps({"paused": True, "halt_epoch": 2, "reason": "freeze"}))

    await emit_approval_request(
        redis_client=fake_redis,
        incident_id="inc-auto-1",
        action_proposal=_make_proposal("inc-auto-1"),
        action_id="act-auto-1",
        auto_approve=True,
    )
    saved = json.loads(fake_redis.get("incident:inc-auto-1:action:act-auto-1"))
    assert saved["status"] == "pending"
    assert "approved_halt_epoch" not in saved


def test_p1_1_validator_lua_checks_halt_payload_epoch_consistency():
    assert 'halt_payload_epoch = parsed["halt_epoch"]' in _CLAIM_EXECUTION_LUA
    assert "hp_num ~= cur_epoch" in _CLAIM_EXECUTION_LUA
    assert 'halt_payload_epoch = parsed["halt_epoch"]' in _ATOMIC_VERIFY_AND_CLAIM_LUA
    assert "hp_num ~= cur_epoch" in _ATOMIC_VERIFY_AND_CLAIM_LUA


# ---------------------------------------------------------------------------
# P1-2: Ownership-safe correlator idempotency claims & renewal
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p1_2_stale_worker_cannot_overwrite_resolved_idempotency_claim():
    fake_redis = CorrelatorFakeRedis()
    correlator = AlertCorrelator(fake_redis, IngestionConfig())
    inc_id = "inc-res-1"
    payload = _resolved_payload(fingerprint="fp-res")
    fp = correlator._compute_fingerprint(correlator._map_severity and __import__("shared.models.alerts", fromlist=["Alert"]).Alert.model_validate(payload["alerts"][0]))

    fake_redis.set(f"incident:{inc_id}:state", json.dumps({"incident_id": inc_id, "state": "MONITORING"}))
    fake_redis.set(f"incident:fingerprints:{fp}", inc_id)

    idem_key = "alert:idempotency:evt-res-1"
    # Simulate worker-2 owning the key after worker-1's claim expired
    fake_redis.set(idem_key, "in_progress:worker-2")

    res = await correlator._process_claimed(
        raw_payload=payload,
        ingest_meta=None,
        idem_key=idem_key,
        claim_token="in_progress:worker-1-stale",
    )
    assert res is None
    assert fake_redis.get(idem_key) == "in_progress:worker-2"
    assert fake_redis.lrange(f"incident:{inc_id}:ledger", 0, -1) == []


@pytest.mark.asyncio
async def test_p1_2_stale_worker_cannot_overwrite_dedup_idempotency_claim():
    fake_redis = CorrelatorFakeRedis()
    correlator = AlertCorrelator(fake_redis, IngestionConfig())
    inc_id = await correlator.process(_firing_payload(fingerprint="fp-dedup"), event_id="evt-initial")
    assert inc_id is not None

    idem_key = "alert:idempotency:evt-dedup-race"
    fake_redis.set(idem_key, "inc-winner-999")

    res = await correlator._process_claimed(
        raw_payload=_firing_payload(fingerprint="fp-dedup"),
        ingest_meta=None,
        idem_key=idem_key,
        claim_token="in_progress:stale-token",
    )
    assert res == "inc-winner-999"
    assert fake_redis.get(idem_key) == "inc-winner-999"


@pytest.mark.asyncio
async def test_p1_2_stale_worker_cannot_overwrite_merge_or_create_idempotency_claim():
    fake_redis = CorrelatorFakeRedis()
    correlator = AlertCorrelator(fake_redis, IngestionConfig())
    # Seed an existing incident in the same namespace on the same service to trigger merge path
    first_inc = await correlator.process(
        _firing_payload(alertname="AlertA", service="cartservice", fingerprint="fp-merge-a"),
        event_id="evt-merge-a",
    )
    assert first_inc is not None

    merge_idem_key = "alert:idempotency:evt-merge-b"
    fake_redis.set(merge_idem_key, "in_progress:worker-2")

    merge_res = await correlator._process_claimed(
        raw_payload=_firing_payload(alertname="AlertB", service="cartservice", fingerprint="fp-merge-b"),
        ingest_meta=None,
        idem_key=merge_idem_key,
        claim_token="in_progress:worker-1-stale",
    )
    assert merge_res is None
    assert fake_redis.get(merge_idem_key) == "in_progress:worker-2"
    assert fake_redis.get("incident:fingerprints:fp-merge-b") is None

    # New-incident creation path: stale worker must not create a duplicate incident
    create_idem_key = "alert:idempotency:evt-new-race"
    fake_redis.set(create_idem_key, "inc-other-winner")
    before_states = list(fake_redis.scan_iter("incident:inc-*:state"))

    create_res = await correlator._process_claimed(
        raw_payload=_firing_payload(alertname="AlertC", service="paymentservice", fingerprint="fp-new-c"),
        ingest_meta=None,
        idem_key=create_idem_key,
        claim_token="in_progress:worker-1-stale",
    )
    after_states = list(fake_redis.scan_iter("incident:inc-*:state"))
    assert create_res == "inc-other-winner"
    assert after_states == before_states
    assert fake_redis.get(create_idem_key) == "inc-other-winner"


def test_p1_2_real_redis_persist_correlation_keys_checks_claim_with_watch_multi():
    client = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)
    correlator = AlertCorrelator(client, IngestionConfig())

    class _MismatchPipe:
        def __init__(self):
            self.unwatched = False
            self.multi_called = False

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def watch(self, _key):
            return True

        def get(self, _key):
            return "in_progress:newer-owner"

        def unwatch(self):
            self.unwatched = True

        def multi(self):
            self.multi_called = True

    mismatch_pipe = _MismatchPipe()
    client.pipeline = lambda *a, **kw: mismatch_pipe  # type: ignore[method-assign]

    from shared.models.alerts import Alert, AlertGroup
    from shared.models.enums import Severity

    alert = Alert.model_validate(_firing_payload()["alerts"][0])
    grp = AlertGroup(
        group_id="g1",
        primary_alert=alert,
        severity=Severity.P1,
        affected_service="cartservice",
        affected_namespace="boutique",
        fingerprints=["fp-1"],
    )
    ok = correlator._persist_correlation_keys(
        "inc-1",
        grp,
        "fp-1",
        "active:namespace:boutique",
        idem_key="alert:idempotency:e1",
        claim_token="in_progress:stale-owner",
    )
    assert ok is False
    assert mismatch_pipe.unwatched is True
    assert mismatch_pipe.multi_called is False


def test_p1_2_real_redis_finalize_and_renew_use_ownership_lua_scripts():
    client = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)
    correlator = AlertCorrelator(client, IngestionConfig())
    calls = []

    def _fake_eval(script, numkeys, *args):
        calls.append((script, numkeys, args))
        return 1 if args[1] == "in_progress:owner" else 0

    client.eval = _fake_eval  # type: ignore[method-assign]
    assert correlator._renew_idempotency_claim("alert:idempotency:e1", "in_progress:owner", 120) is True
    assert correlator._renew_idempotency_claim("alert:idempotency:e1", "in_progress:stale", 120) is False
    assert correlator._finalize_idempotency("alert:idempotency:e1", "inc-1", claim_token="in_progress:owner") is True
    assert correlator._finalize_idempotency("alert:idempotency:e1", "inc-1", claim_token="in_progress:stale") is False
    assert calls[0][0] == _RENEW_IDEM_CLAIM_LUA
    assert calls[2][0] == _FINALIZE_IDEM_CLAIM_LUA


@pytest.mark.asyncio
async def test_p1_2_process_renews_claim_during_long_processing():
    fake_redis = CorrelatorFakeRedis()
    correlator = AlertCorrelator(fake_redis, IngestionConfig())
    renew_calls = {"count": 0}
    orig_renew = correlator._renew_idempotency_claim

    def _spy_renew(idem_key, claim_token, claim_ttl=120):
        renew_calls["count"] += 1
        return orig_renew(idem_key, claim_token, claim_ttl)

    correlator._renew_idempotency_claim = _spy_renew  # type: ignore[method-assign]
    orig_process_claimed = correlator._process_claimed

    async def _slow_process_claimed(*args, **kwargs):
        await asyncio.sleep(0.45)
        return await orig_process_claimed(*args, **kwargs)

    correlator._process_claimed = _slow_process_claimed  # type: ignore[method-assign]
    inc_id = await correlator.process(
        _firing_payload(fingerprint="fp-renew"),
        event_id="evt-renew-1",
        claim_ttl=1,
    )
    assert inc_id is not None
    assert renew_calls["count"] >= 1
    assert fake_redis.get("alert:idempotency:evt-renew-1") == inc_id
