"""Regression tests for P0 safety hardening and missed safety/correctness bugs."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import logging
from unittest.mock import AsyncMock, MagicMock

from fastapi.testclient import TestClient
import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from services.api_server.main import create_app, validate_production_secrets
from services.api_server.sag.approval import (
    atomic_decide_action,
    cancel_active_action_on_drop,
    get_steering_instructions,
    handle_approval_timeout,
)
from services.mcp.auth import MCPAuthMiddleware
from services.mcp.tools.featureflags import toggle_feature_flag
from services.mcp.tools.kubernetes import resolve_k8s_config
from services.mcp.tools.kubernetes_write import restart_pod, scale_deployment
from services.phase2_worker.convergence import _check_convergence_checkpoint
from shared.config.schemas import SystemConfig
from shared.harness.sag_guard import SAGActionBlockedError, SAGGuard
from shared.ledger.writer import append_ledger_entry_async, get_ledger_entries
from shared.models import IncidentState, LedgerEntry
from shared.sag.check_approval import check_approval_status
from shared.sag.halt import check_global_halt, parse_global_halt_state
from shared.sag.validator import is_tool_allowed, validate_incident_scope, verify_action_approved
from tests.unit.test_correlator import CorrelatorFakeRedis
from tests.unit.test_sag_approval import _seed_incident_in_state


class _TTLTrackingFakeRedis(CorrelatorFakeRedis):
    """Fake Redis that records TTLs passed via ex/px and exposes pttl()."""

    def set(self, key, value, *args, **kwargs):
        self.store[key] = value
        if "px" in kwargs and kwargs["px"] is not None:
            self.expirations[key] = max(1, int(kwargs["px"] // 1000))
        elif "ex" in kwargs and kwargs["ex"] is not None:
            self.expirations[key] = int(kwargs["ex"])

    def pttl(self, key):
        sec = self.expirations.get(key)
        return sec * 1000 if isinstance(sec, int) and sec > 0 else -1


# ---------------------------------------------------------------------------
# 1. Global halt fail-closed checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw_val",
    [
        "{corrupt-json",
        b"\xff\xfe",
        "",
        json.dumps([1, 2, 3]),
        json.dumps({"reason": "missing paused key"}),
        json.dumps({"paused": "false"}),
    ],
)
def test_parse_global_halt_state_malformed_fails_closed(raw_val):
    paused, _reason, unavailable, _details = parse_global_halt_state(raw_val)
    assert paused is True
    assert unavailable is True


@pytest.mark.asyncio
async def test_check_global_halt_redis_none_or_error_fails_closed():
    paused_none, _r1, unavail_none, _d1 = await check_global_halt(None)
    assert paused_none is True
    assert unavail_none is True

    bad_redis = MagicMock()
    bad_redis.get.side_effect = RuntimeError("redis down")
    paused_err, _r2, unavail_err, _d2 = await check_global_halt(bad_redis)
    assert paused_err is True
    assert unavail_err is True


@pytest.mark.asyncio
async def test_sag_guard_fails_closed_on_malformed_halt_and_redis_error():
    mock_mcp = AsyncMock()
    bad_redis = AsyncMock()
    bad_redis.rpush = MagicMock()
    bad_redis.get.side_effect = lambda k: "{bad" if k == "system:status:paused" else None

    guard = SAGGuard(mcp_client=mock_mcp, redis_client=bad_redis)
    with pytest.raises(SAGActionBlockedError, match="global standby"):
        await guard.call_tool(
            tool_name="restart_pod",
            arguments={"namespace": "boutique", "pod_name": "cartservice-1"},
            incident_id="inc-1",
            action_id="act-1",
        )
    mock_mcp.call_tool.assert_not_called()


def test_system_status_and_mutations_fail_closed_on_corrupt_halt(mocker):
    fake_redis = CorrelatorFakeRedis()
    fake_redis.set("system:status:paused", "{corrupt-json")
    mocker.patch("redis.from_url", return_value=fake_redis)

    app = create_app()
    app.state.redis = fake_redis
    _seed_incident_in_state(fake_redis, "inc-halt-1", state="AWAITING_APPROVAL")
    fake_redis.set(
        "incident:inc-halt-1:action:act-1",
        json.dumps({"action_id": "act-1", "status": "pending"}),
    )
    headers = {"X-API-Key": app.state.config.system.system.api_key}

    with TestClient(app) as client:
        status_resp = client.get("/v1/system/status", headers=headers)
        assert status_resp.status_code == 200
        assert status_resp.json()["status"] == "unavailable"
        assert status_resp.json()["paused"] is True

        appr_resp = client.post(
            "/v1/incidents/inc-halt-1/approve",
            json={"action_id": "act-1", "decision": "approved", "actor": "op", "channel": "dashboard"},
            headers=headers,
        )
        assert appr_resp.status_code == 503


@pytest.mark.asyncio
async def test_k8s_write_blocks_when_halt_activates_before_http_mutation():
    calls = {"count": 0}
    action_record = {
        "status": "approved",
        "action_id": "act-race",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
        "proposal": {
            "actions": [
                {
                    "tool_name": "restart_pod",
                    "target_resource": "cartservice",
                    "parameters": {"namespace": "boutique", "pod_name": "cartservice-1"},
                }
            ]
        },
    }
    state_record = {"incident_id": "inc-race", "affected_namespace": "boutique", "affected_service": "cartservice"}

    async def _get(key: str):
        if key == "system:status:paused":
            calls["count"] += 1
            if calls["count"] == 1:
                return None
            return json.dumps({"paused": True, "reason": "late emergency halt"})
        if key == "incident:inc-race:state":
            return json.dumps(state_record)
        if key == "incident:inc-race:action:act-race":
            return json.dumps(action_record)
        return None

    r_mock = AsyncMock()
    r_mock.get.side_effect = _get
    http_called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal http_called
        http_called = True
        return httpx.Response(200, json={})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await restart_pod(
            namespace="boutique",
            pod_name="cartservice-1",
            incident_id="inc-race",
            action_id="act-race",
            client=client,
            redis_client=r_mock,
            base_url="http://k8s.test",
        )
    assert res["isError"] is True
    assert "global standby" in res["error"]
    assert http_called is False


@pytest.mark.asyncio
async def test_convergence_check_halt_fails_closed_on_malformed_json():
    r_mock = AsyncMock()
    r_mock.get.side_effect = lambda k: "{bad-json" if k == "system:status:paused" else None
    assert await _check_convergence_checkpoint(r_mock, "inc-1") == "halted"


# ---------------------------------------------------------------------------
# 2. Empty tool list, expiry, param/target binding & scope validation
# ---------------------------------------------------------------------------


def test_is_tool_allowed_empty_fails_closed():
    assert is_tool_allowed("restart_pod", set()) is False
    assert is_tool_allowed("restart_pod", []) is False
    assert is_tool_allowed("restart_pod", None) is False


@pytest.mark.asyncio
async def test_check_approval_status_empty_tools_and_expired_rejected():
    mock_redis = AsyncMock()

    # Approved record with no tools bound must fail closed when tool_name checked
    mock_redis.get.return_value = json.dumps({"status": "approved", "action_id": "act-empty"})
    assert await check_approval_status(mock_redis, "inc-1", "act-empty", tool_name="restart_pod") == 1

    # Expired approved record must fail closed
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    mock_redis.get.return_value = json.dumps({
        "status": "approved",
        "action_id": "act-exp",
        "expires_at": past,
        "proposal": {"actions": [{"tool_name": "restart_pod"}]},
    })
    assert await check_approval_status(mock_redis, "inc-1", "act-exp", tool_name="restart_pod") == 1


@pytest.mark.asyncio
async def test_verify_action_approved_empty_tools_expired_and_binding_mismatch():
    mock_redis = AsyncMock()

    future = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()

    # Empty tool list
    mock_redis.get.return_value = json.dumps({
        "status": "approved",
        "action_id": "act-1",
        "expires_at": future,
    })
    with pytest.raises(PermissionError, match="no authorized tools bound"):
        await verify_action_approved(mock_redis, "inc-1", "act-1", tool_name="restart_pod")

    # Expired
    past = (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat()
    mock_redis.get.return_value = json.dumps({
        "status": "approved",
        "action_id": "act-1",
        "expires_at": past,
        "proposal": {"actions": [{"tool_name": "restart_pod"}]},
    })
    with pytest.raises(PermissionError, match="expired"):
        await verify_action_approved(mock_redis, "inc-1", "act-1", tool_name="restart_pod")

    # Parameter tampering (approved replicas=3, requested replicas=10)
    mock_redis.get.return_value = json.dumps({
        "status": "approved",
        "action_id": "act-1",
        "expires_at": future,
        "proposal": {
            "actions": [
                {
                    "tool_name": "scale_deployment",
                    "target_resource": "frontend",
                    "parameters": {"namespace": "boutique", "deployment": "frontend", "replicas": 3},
                }
            ]
        },
    })
    with pytest.raises(PermissionError, match="do not match approved action"):
        await verify_action_approved(
            mock_redis,
            "inc-1",
            "act-1",
            tool_name="scale_deployment",
            target_resource="frontend",
            parameters={"namespace": "boutique", "deployment": "frontend", "replicas": 10},
        )


@pytest.mark.asyncio
async def test_validate_incident_scope_missing_state_and_no_substring_match():
    mock_redis = AsyncMock()
    mock_redis.get.return_value = None

    with pytest.raises(PermissionError, match="Missing incident state"):
        await validate_incident_scope(
            mock_redis,
            "inc-missing",
            namespace="boutique",
            target_resource="cartservice",
            tool_name="restart_pod",
        )

    state_data = {
        "incident_id": "inc-1",
        "affected_namespace": "boutique",
        "affected_service": "cart",
    }
    mock_redis.get.side_effect = lambda k: json.dumps(state_data) if k == "incident:inc-1:state" else None

    # 'evil-cart-other' contains 'cart' as substring -> must be REJECTED
    with pytest.raises(PermissionError, match="outside the incident affected service boundary"):
        await validate_incident_scope(
            mock_redis,
            "inc-1",
            namespace="boutique",
            target_resource="evil-cart-other",
            tool_name="restart_pod",
        )

    # Exact and '<service>-<suffix>' remain allowed
    await validate_incident_scope(
        mock_redis,
        "inc-1",
        namespace="boutique",
        target_resource="cart-7d8b9c",
        tool_name="restart_pod",
    )


@pytest.mark.asyncio
async def test_toggle_feature_flag_enforces_incident_scope():
    mock_redis = AsyncMock()
    action_record = {
        "status": "approved",
        "action_id": "act-ff",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
        "proposal": {
            "actions": [
                {
                    "tool_name": "toggle_feature_flag",
                    "target_resource": "cartFailure",
                    "parameters": {"flag_name": "cartFailure", "enabled": False, "environment": "production"},
                }
            ]
        },
    }
    mock_redis.get.side_effect = lambda k: json.dumps(action_record) if k == "incident:inc-no-state:action:act-ff" else None

    res = await toggle_feature_flag(
        flag_name="cartFailure",
        enabled=False,
        environment="production",
        incident_id="inc-no-state",
        action_id="act-ff",
        redis_client=mock_redis,
        flagd_url="http://flagd.test",
    )
    assert res["isError"] is True
    assert "Missing incident state" in res["error"]


# ---------------------------------------------------------------------------
# 3. Atomic deny-wins concurrency, TTL preservation, /steer & /drop
# ---------------------------------------------------------------------------


def test_atomic_decide_action_concurrent_approve_vs_deny_deny_wins():
    fake_redis = _TTLTrackingFakeRedis()
    inc_id = "inc-race-1"
    act_id = "act-race-1"
    fake_redis.set(
        f"incident:{inc_id}:action:{act_id}",
        json.dumps({"action_id": act_id, "status": "pending", "incident_id": inc_id}),
        ex=600,
    )

    def _run_decision(dec: str):
        return atomic_decide_action(
            fake_redis,
            inc_id,
            act_id,
            dec,
            actor=f"actor-{dec}",
            actor_meta={},
            channel="dashboard",
        )

    decisions = ["approved"] * 5 + ["denied"] + ["approved"] * 5
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_run_decision, decisions))

    final = json.loads(fake_redis.get(f"incident:{inc_id}:action:{act_id}"))
    assert final["status"] == "denied"
    # Subsequent approval must conflict
    outcome, _rec, _detail = _run_decision("approved")
    assert outcome == "conflict"
    # TTL was preserved
    assert fake_redis.pttl(f"incident:{inc_id}:action:{act_id}") > 0


@pytest.mark.asyncio
async def test_ttl_preserved_on_timeout_and_drop():
    fake_redis = _TTLTrackingFakeRedis()
    inc_id = "inc-ttl-1"
    _seed_incident_in_state(fake_redis, inc_id, state="AWAITING_APPROVAL")
    act_key = f"incident:{inc_id}:action:act-ttl"
    alias_key = f"incident:{inc_id}:action"
    payload = json.dumps({"action_id": "act-ttl", "status": "pending", "incident_id": inc_id})
    fake_redis.set(act_key, payload, ex=900)
    fake_redis.set(alias_key, payload, ex=900)

    await handle_approval_timeout(fake_redis, inc_id, "act-ttl", timeout_seconds=0.0)
    assert fake_redis.pttl(act_key) > 0
    assert json.loads(fake_redis.get(act_key))["status"] == "timed_out"

    # Drop preserves TTL and does not overwrite denied action
    fake_redis.set(act_key, json.dumps({"action_id": "act-ttl", "status": "denied"}), ex=777)
    fake_redis.set(alias_key, json.dumps({"action_id": "act-ttl", "status": "denied"}), ex=777)
    cancel_active_action_on_drop(fake_redis, inc_id, "operator drop")
    assert json.loads(fake_redis.get(act_key))["status"] == "denied"
    assert fake_redis.pttl(act_key) > 0


def test_approve_rejects_expired_and_steer_cannot_override_denied(mocker):
    fake_redis = _TTLTrackingFakeRedis()
    mocker.patch("redis.from_url", return_value=fake_redis)
    app = create_app()
    app.state.redis = fake_redis
    headers = {"X-API-Key": app.state.config.system.system.api_key}

    # Expired pending action -> 409 on approve
    inc_exp = "inc-exp-api"
    _seed_incident_in_state(fake_redis, inc_exp, state="AWAITING_APPROVAL")
    fake_redis.set(
        f"incident:{inc_exp}:action:act-exp",
        json.dumps({
            "action_id": "act-exp",
            "status": "pending",
            "expires_at": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
        }),
    )

    # Denied action -> /steer with action_id must return 409 and keep status='denied'
    inc_den = "inc-den-steer"
    _seed_incident_in_state(fake_redis, inc_den, state="ESCALATED")
    fake_redis.set(
        f"incident:{inc_den}:action:act-den",
        json.dumps({"action_id": "act-den", "status": "denied"}),
    )

    with TestClient(app) as client:
        resp_exp = client.post(
            f"/v1/incidents/{inc_exp}/approve",
            json={"action_id": "act-exp", "decision": "approved", "actor": "op", "channel": "dashboard"},
            headers=headers,
        )
        assert resp_exp.status_code == 409
        assert "expired" in resp_exp.json()["detail"].lower()

        resp_steer = client.post(
            f"/v1/incidents/{inc_den}/steer",
            json={"action_id": "act-den", "instruction": "Override deny", "actor": "op", "channel": "dashboard"},
            headers=headers,
        )
        assert resp_steer.status_code == 409
        saved = json.loads(fake_redis.get(f"incident:{inc_den}:action:act-den"))
        assert saved["status"] == "denied"


# ---------------------------------------------------------------------------
# 4. Ledger, logger, K8s TLS, MCP auth, and production secret guard
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ledger_malformed_entry_logs_without_nameerror_and_async_append(caplog):
    fake_redis = CorrelatorFakeRedis()
    entry = LedgerEntry(
        entry_id="led-1",
        incident_id="inc-led-1",
        state=IncidentState.NEW,
        event_type="test",
        source="unit",
    )
    await append_ledger_entry_async(fake_redis, "inc-led-1", entry)
    fake_redis.rpush("incident:inc-led-1:ledger", "{not-json")

    with pytest.raises(ValueError, match="Corrupted ledger tail"):
        await append_ledger_entry_async(fake_redis, "inc-led-1", entry)

    with caplog.at_level(logging.WARNING):
        entries = get_ledger_entries(fake_redis, "inc-led-1")
    assert len(entries) == 1
    assert entries[0].entry_id == "led-1"
    assert any("Failed to validate ledger entry" in r.message for r in caplog.records)


def test_get_steering_instructions_malformed_logs_without_nameerror(caplog):
    fake_redis = CorrelatorFakeRedis()
    fake_redis.set("incident:inc-str-err:steering", "{not-json")
    with caplog.at_level(logging.WARNING):
        items = get_steering_instructions(fake_redis, "inc-str-err")
    assert items == []
    assert any("Failed to parse steering item" in r.message for r in caplog.records)


def test_standalone_get_domain_port_error_logs_without_nameerror(mocker, caplog):
    from services.mcp.standalone import get_domain_port

    mocker.patch("services.mcp.standalone.ConfigManager", side_effect=RuntimeError("boom"))
    with caplog.at_level(logging.WARNING):
        port = get_domain_port("prometheus")
    assert port == 9001
    assert any("Failed to resolve port" in r.message for r in caplog.records)


def test_resolve_k8s_config_tls_defaults_true_and_env_overrides(monkeypatch):
    monkeypatch.delenv("KUBERNETES_INSECURE_SKIP_TLS_VERIFY", raising=False)
    monkeypatch.delenv("KUBERNETES_CA_CERT", raising=False)
    _url, _hdrs, verify_default = resolve_k8s_config()
    assert verify_default is True

    monkeypatch.setenv("KUBERNETES_CA_CERT", "/etc/ssl/k8s-ca.crt")
    _url, _hdrs, verify_ca = resolve_k8s_config()
    assert verify_ca == "/etc/ssl/k8s-ca.crt"

    monkeypatch.setenv("KUBERNETES_INSECURE_SKIP_TLS_VERIFY", "true")
    _url, _hdrs, verify_insecure = resolve_k8s_config()
    assert verify_insecure is False


def test_mcp_auth_middleware_enforces_token_when_configured(monkeypatch):
    async def ok_endpoint(_request):
        return JSONResponse({"ok": True})

    app = Starlette(
        routes=[
            Route("/health", ok_endpoint),
            Route("/mcp", ok_endpoint, methods=["POST"]),
        ]
    )
    app.add_middleware(MCPAuthMiddleware)
    monkeypatch.setenv("AEGIS_MCP_AUTH_TOKEN", "super-secret-mcp-token")
    monkeypatch.delenv("AEGIS_ENV", raising=False)

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.post("/mcp").status_code == 401
        assert client.post("/mcp", headers={"Authorization": "Bearer wrong"}).status_code == 403
        assert client.post("/mcp", headers={"Authorization": "Bearer super-secret-mcp-token"}).status_code == 200
        assert client.post("/mcp", headers={"X-API-Key": "super-secret-mcp-token"}).status_code == 200

    monkeypatch.delenv("AEGIS_MCP_AUTH_TOKEN", raising=False)
    monkeypatch.setenv("AEGIS_ENV", "production")
    with TestClient(app) as client:
        assert client.post("/mcp").status_code == 503


def test_validate_production_secrets_rejects_dev_defaults(monkeypatch):
    cfg = SystemConfig()
    cfg.system.environment = "production"
    cfg.system.api_key = "aegis-secret-key-dev"
    monkeypatch.setenv("AEGIS_ENV", "production")
    monkeypatch.delenv("AEGIS_ALERTMANAGER_API_KEY", raising=False)

    with pytest.raises(RuntimeError, match="Production startup blocked"):
        validate_production_secrets(type("Cfg", (), {"system": cfg})())

    cfg.system.api_key = "strong-prod-key-999"
    monkeypatch.setenv("REDIS_PASSWORD", "strong-prod-redis-pw")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    validate_production_secrets(type("Cfg", (), {"system": cfg})())


# ---------------------------------------------------------------------------
# 5. Remaining P0: One-time claim (#7), Redis/Qdrant auth (#8), Hash-chain (#9)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_claim_action_execution_blocks_replay_and_aliases():
    from shared.sag.validator import claim_action_execution

    fake_redis = _TTLTrackingFakeRedis()
    nonce = await claim_action_execution(fake_redis, "inc-replay-1", "act-1", "rollback_release")
    assert isinstance(nonce, str) and len(nonce) > 0

    with pytest.raises(PermissionError, match="replay blocked"):
        await claim_action_execution(fake_redis, "inc-replay-1", "act-1", "rollback_deployment")

    with pytest.raises(PermissionError, match="replay blocked"):
        await claim_action_execution(fake_redis, "inc-replay-1", "act-1", "kubernetes_rollback_release")


@pytest.mark.asyncio
async def test_restart_pod_replay_blocked_and_failed_validation_does_not_burn_claim():
    fake_redis = _TTLTrackingFakeRedis()
    inc_id = "inc-replay-k8s"
    act_id = "act-replay-k8s"
    fake_redis.set(
        f"incident:{inc_id}:state",
        json.dumps({"incident_id": inc_id, "affected_namespace": "boutique", "affected_service": "cartservice"}),
    )
    fake_redis.set(
        f"incident:{inc_id}:action:{act_id}",
        json.dumps({
            "action_id": act_id,
            "status": "approved",
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
            "proposal": {
                "actions": [
                    {
                        "tool_name": "restart_pod",
                        "target_resource": "cartservice",
                        "parameters": {"namespace": "boutique", "pod_name": "cartservice-1"},
                    }
                ]
            },
        }),
    )

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "Success"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        # Invalid parameter must fail BEFORE claiming execution
        bad_res = await restart_pod(
            namespace="boutique",
            pod_name="cartservice-other",
            incident_id=inc_id,
            action_id=act_id,
            client=client,
            redis_client=fake_redis,
            base_url="http://k8s.test",
        )
        assert bad_res["isError"] is True

        # First valid execution succeeds and burns claim
        first_res = await restart_pod(
            namespace="boutique",
            pod_name="cartservice-1",
            incident_id=inc_id,
            action_id=act_id,
            client=client,
            redis_client=fake_redis,
            base_url="http://k8s.test",
        )
        assert first_res["success"] is True

        # Replay of identical approved action is blocked
        second_res = await restart_pod(
            namespace="boutique",
            pod_name="cartservice-1",
            incident_id=inc_id,
            action_id=act_id,
            client=client,
            redis_client=fake_redis,
            base_url="http://k8s.test",
        )
        assert second_res["isError"] is True
        assert "replay blocked" in second_res["error"]


@pytest.mark.asyncio
async def test_redis_password_and_qdrant_api_key_config_and_headers(monkeypatch):
    from services.mcp.tools.qdrant import qdrant_search
    from shared.auth.registry import get_qdrant_auth_headers
    from shared.config.loader import load_system_config

    monkeypatch.setenv("REDIS_URL", "redis://redis:6379")
    monkeypatch.setenv("REDIS_PASSWORD", "r3d!s#pass")
    monkeypatch.setenv("QDRANT_API_KEY", "qdrant-secret-key")

    cfg = load_system_config()
    assert cfg.redis.password == "r3d!s#pass"
    assert cfg.redis.url == "redis://:r3d%21s%23pass@redis:6379"
    assert cfg.qdrant.api_key == "qdrant-secret-key"
    assert get_qdrant_auth_headers() == {"api-key": "qdrant-secret-key"}

    seen_headers = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.update(dict(request.headers))
        return httpx.Response(200, json={"result": {"points": []}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await qdrant_search(id="oom-killed-pod", qdrant_url="http://qdrant.test", client=client)
    assert res["result_count"] == 0
    assert seen_headers.get("api-key") == "qdrant-secret-key"
