"""Regression tests for Review 2 P0 authorization hardening findings."""

from datetime import datetime, timedelta, timezone
import json
from unittest.mock import AsyncMock

import httpx
import pytest
import redis

from services.api_server.sag.approval import atomic_decide_action, emit_approval_request
from services.mcp.tools.featureflags import toggle_feature_flag
from services.mcp.tools.kubernetes_write import (
    drain_node,
    restart_pod,
    rollback_release,
    scale_deployment,
    update_resource_limits,
)
from shared.models.actions import ActionPlanItem, ActionProposal
from shared.sag.check_approval import check_approval_status
from shared.sag.validator import (
    _ATOMIC_VERIFY_AND_CLAIM_LUA,
    is_record_expired,
    parse_record_expires_at_epoch,
    verify_action_approved,
    verify_and_claim_action_execution,
)
from tests.unit.test_correlator import CorrelatorFakeRedis


def _future_iso(minutes: int = 15) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()


def _seed_incident(r: CorrelatorFakeRedis, incident_id: str, namespace: str = "boutique", service: str = "cartservice") -> None:
    r.set(
        f"incident:{incident_id}:state",
        json.dumps({
            "incident_id": incident_id,
            "affected_namespace": namespace,
            "affected_service": service,
        }),
    )


def _approved_record(
    action_id: str,
    tool_name: str,
    target_resource: str,
    parameters: dict,
    expires_at: str | None = None,
    halt_epoch: int = 0,
) -> dict:
    rec = {
        "action_id": action_id,
        "status": "approved",
        "halt_epoch": halt_epoch,
        "approved_halt_epoch": halt_epoch,
        "proposal": {
            "actions": [
                {
                    "tool_name": tool_name,
                    "target_resource": target_resource,
                    "parameters": parameters,
                }
            ]
        },
    }
    if expires_at is not None:
        rec["expires_at"] = expires_at
    return rec


# ---------------------------------------------------------------------------
# P0-3: Missing/malformed expires_at must fail closed everywhere
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "record",
    [
        {"action_id": "a1", "status": "approved"},
        {"action_id": "a2", "status": "approved", "expires_at": None},
        {"action_id": "a3", "status": "approved", "expires_at": ""},
        {"action_id": "a4", "status": "approved", "expires_at": "not-a-timestamp"},
        {
            "action_id": "a5",
            "status": "approved",
            "expires_at": (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
        },
    ],
)
@pytest.mark.asyncio
async def test_p0_3_missing_or_invalid_expires_at_fails_closed(record):
    expired, reason = is_record_expired(record)
    assert expired is True
    assert reason

    with pytest.raises(PermissionError):
        parse_record_expires_at_epoch(record)

    action_payload = json.dumps({
        **record,
        "proposal": {"actions": [{"tool_name": "restart_pod", "target_resource": "cartservice-1", "parameters": {"namespace": "boutique"}}]},
    })
    mock_redis = AsyncMock()
    mock_redis.get.side_effect = lambda k: None if k == "system:status:paused" else action_payload

    with pytest.raises(PermissionError, match="expired"):
        await verify_action_approved(mock_redis, "inc-1", record["action_id"], tool_name="restart_pod")

    with pytest.raises(PermissionError, match="expired"):
        await verify_and_claim_action_execution(mock_redis, "inc-1", record["action_id"], tool_name="restart_pod")

    assert await check_approval_status(mock_redis, "inc-1", record["action_id"], tool_name="restart_pod") == 1


def test_p0_3_atomic_decide_action_rejects_approval_without_expires_at():
    fake_redis = CorrelatorFakeRedis()
    fake_redis.set("incident:inc-exp:action:act-noexp", json.dumps({"action_id": "act-noexp", "status": "pending"}))
    outcome, _updated, detail = atomic_decide_action(
        fake_redis,
        incident_id="inc-exp",
        action_id="act-noexp",
        decision="approved",
        actor="op@example.com",
        actor_meta={},
        channel="dashboard",
    )
    assert outcome == "expired"
    assert "Missing expires_at" in detail


@pytest.mark.asyncio
async def test_p0_3_emit_approval_request_persists_expires_at_and_epoch():
    fake_redis = CorrelatorFakeRedis()
    proposal = ActionProposal(
        incident_id="inc-create-1",
        confidence=0.9,
        risk_assessment="Low risk",
        actions=[
            ActionPlanItem(
                tool_name="restart_pod",
                target_resource="cartservice-1",
                parameters={"namespace": "boutique", "pod_name": "cartservice-1"},
                rationale="Restart pod",
            )
        ],
    )
    await emit_approval_request(
        redis_client=fake_redis,
        incident_id="inc-create-1",
        action_proposal=proposal,
        severity="P2",
        action_id="act-create-1",
        schedule_timeout=False,
    )
    saved = json.loads(fake_redis.get("incident:inc-create-1:action:act-create-1"))
    assert saved["expires_at"]
    assert isinstance(saved["expires_at_epoch"], float)


# ---------------------------------------------------------------------------
# P0-2: Strict complete-map parameter binding
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p0_2_rejects_extra_and_missing_request_parameters():
    mock_redis = AsyncMock()
    future = _future_iso()

    # Approved with namespace + deployment + limits (no container_name)
    record = _approved_record(
        "act-bind-1",
        "update_resource_limits",
        "cartservice",
        {"namespace": "boutique", "deployment": "cartservice", "limits": {"memory": "512Mi"}},
        expires_at=future,
    )
    mock_redis.get.return_value = json.dumps(record)

    # Extra unapproved container_name must be rejected
    with pytest.raises(PermissionError, match="do not match approved action"):
        await verify_action_approved(
            mock_redis,
            "inc-1",
            "act-bind-1",
            tool_name="patch_deployment_resources",
            target_resource="cartservice",
            parameters={
                "namespace": "boutique",
                "deployment": "cartservice",
                "limits": {"memory": "512Mi"},
                "container_name": "unexpected-sidecar",
            },
        )

    # Extra key inside nested limits dict must be rejected
    with pytest.raises(PermissionError, match="do not match approved action"):
        await verify_action_approved(
            mock_redis,
            "inc-1",
            "act-bind-1",
            tool_name="patch_deployment_resources",
            target_resource="cartservice",
            parameters={
                "namespace": "boutique",
                "deployment": "cartservice",
                "limits": {"memory": "512Mi", "cpu": "2"},
            },
        )

    # Equivalent memory unit normalization still succeeds
    await verify_action_approved(
        mock_redis,
        "inc-1",
        "act-bind-1",
        tool_name="patch_deployment_resources",
        target_resource="cartservice",
        parameters={
            "namespace": "boutique",
            "deployment": "cartservice",
            "limits": {"memory": "512MB"},
        },
    )

    # Approved with container_name, request omits container_name -> rejected
    record_with_container = _approved_record(
        "act-bind-2",
        "update_resource_limits",
        "cartservice",
        {
            "namespace": "boutique",
            "deployment": "cartservice",
            "limits": {"memory": "512Mi"},
            "container_name": "server",
        },
        expires_at=future,
    )
    mock_redis.get.return_value = json.dumps(record_with_container)
    with pytest.raises(PermissionError, match="do not match approved action"):
        await verify_action_approved(
            mock_redis,
            "inc-1",
            "act-bind-2",
            tool_name="patch_deployment_resources",
            target_resource="cartservice",
            parameters={
                "namespace": "boutique",
                "deployment": "cartservice",
                "limits": {"memory": "512Mi"},
            },
        )


@pytest.mark.asyncio
async def test_p0_2_rejects_bool_int_confusion_and_missing_item_target():
    mock_redis = AsyncMock()
    future = _future_iso()

    # bool vs int confusion: replicas=1 vs replicas=True
    mock_redis.get.return_value = json.dumps(
        _approved_record(
            "act-bool",
            "scale_deployment",
            "cartservice",
            {"namespace": "boutique", "deployment": "cartservice", "replicas": 1},
            expires_at=future,
        )
    )
    with pytest.raises(PermissionError, match="do not match approved action"):
        await verify_action_approved(
            mock_redis,
            "inc-1",
            "act-bool",
            tool_name="scale_deployment",
            target_resource="cartservice",
            parameters={"namespace": "boutique", "deployment": "cartservice", "replicas": True},
        )

    # Approved item has empty target_resource and omits target param -> must reject unbound target
    mock_redis.get.return_value = json.dumps(
        _approved_record(
            "act-notarget",
            "restart_pod",
            "",
            {"namespace": "boutique"},
            expires_at=future,
        )
    )
    with pytest.raises(PermissionError, match="do not match approved action"):
        await verify_action_approved(
            mock_redis,
            "inc-1",
            "act-notarget",
            tool_name="restart_pod",
            target_resource="cartservice-1",
            parameters={"namespace": "boutique", "pod_name": "cartservice-1"},
        )

    # Derived target_key (pod_name) allowed when target_resource is explicitly bound & matched
    mock_redis.get.return_value = json.dumps(
        _approved_record(
            "act-derived",
            "restart_pod",
            "cartservice-1",
            {"namespace": "boutique"},
            expires_at=future,
        )
    )
    await verify_action_approved(
        mock_redis,
        "inc-1",
        "act-derived",
        tool_name="restart_pod",
        target_resource="cartservice-1",
        parameters={"namespace": "boutique", "pod_name": "cartservice-1"},
    )

    # Record with only top-level tool_name (no matching proposal.actions items) must reject bound calls
    mock_redis.get.return_value = json.dumps({
        "action_id": "act-toplevel",
        "status": "approved",
        "tool_name": "restart_pod",
        "expires_at": future,
    })
    with pytest.raises(PermissionError, match="no matching approved action item"):
        await verify_action_approved(
            mock_redis,
            "inc-1",
            "act-toplevel",
            tool_name="restart_pod",
            target_resource="cartservice-1",
            parameters={"namespace": "boutique", "pod_name": "cartservice-1"},
        )


# ---------------------------------------------------------------------------
# P0-1: Single atomic verify-and-claim authorization
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p0_1_concurrent_denial_or_edit_blocks_claim_and_mutation():
    future = _future_iso()
    approved_rec = json.dumps(
        _approved_record(
            "act-race-deny",
            "restart_pod",
            "cartservice-1",
            {"namespace": "boutique", "pod_name": "cartservice-1"},
            expires_at=future,
        )
    )
    denied_rec = json.dumps({
        "action_id": "act-race-deny",
        "status": "denied",
        "actor": "commander",
        "channel": "telegram",
        "expires_at": future,
    })

    # 1st get: halt check (None)
    # 2nd get: initial action read (approved)
    # 3rd get: pre-claim halt check (None)
    # 4th get: re-read at claim time (concurrently denied!)
    reads = iter([None, approved_rec, None, denied_rec])
    mock_redis = AsyncMock()
    mock_redis.get.side_effect = lambda _k: next(reads, None)

    with pytest.raises(PermissionError, match="DENIED"):
        await verify_and_claim_action_execution(
            mock_redis,
            "inc-race",
            "act-race-deny",
            tool_name="restart_pod",
            target_resource="cartservice-1",
            parameters={"namespace": "boutique", "pod_name": "cartservice-1"},
        )
    mock_redis.set.assert_not_called()


@pytest.mark.asyncio
async def test_p0_1_concurrent_parameter_edit_blocks_claim():
    future = _future_iso()
    rec_v1 = json.dumps(
        _approved_record(
            "act-race-edit",
            "scale_deployment",
            "cartservice",
            {"namespace": "boutique", "deployment": "cartservice", "replicas": 3},
            expires_at=future,
        )
    )
    rec_v2 = json.dumps(
        _approved_record(
            "act-race-edit",
            "scale_deployment",
            "cartservice",
            {"namespace": "boutique", "deployment": "cartservice", "replicas": 2},
            expires_at=future,
        )
    )

    reads = iter([None, rec_v1, None, rec_v2])
    mock_redis = AsyncMock()
    mock_redis.get.side_effect = lambda _k: next(reads, None)

    with pytest.raises(PermissionError, match="do not match approved action"):
        await verify_and_claim_action_execution(
            mock_redis,
            "inc-race",
            "act-race-edit",
            tool_name="scale_deployment",
            target_resource="cartservice",
            parameters={"namespace": "boutique", "deployment": "cartservice", "replicas": 3},
        )
    mock_redis.set.assert_not_called()


def _make_fake_pool_redis(initial_raw_action: str, eval_return: str) -> redis.Redis:
    """Create a real redis.Redis instance with stubbed get/eval to test Lua eval contract."""
    client = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)
    eval_calls: list[tuple] = []

    def _get(key: str):
        if ":action:" in key:
            return initial_raw_action
        return None

    def _eval(*args):
        eval_calls.append(args)
        return eval_return

    client.get = _get  # type: ignore[method-assign]
    client.eval = _eval  # type: ignore[method-assign]
    client.eval_calls = eval_calls  # type: ignore[attr-defined]
    return client


@pytest.mark.parametrize(
    "lua_res,expected_err",
    [
        ("ERR:HALTED", "global standby"),
        ("ERR:NOT_FOUND", "not found"),
        ("ERR:RECORD_CHANGED", "changed concurrently"),
        ("ERR:CORRUPT_RECORD", "Corrupted action record"),
        ("ERR:DENIED", "DENIED"),
        ("ERR:NOT_APPROVED", "no longer approved"),
        ("ERR:EXPIRED", "expired"),
        ("ERR:CORRUPT_EPOCH", "Corrupted global halt epoch"),
        ("ERR:EPOCH_MISMATCH:0:1", "halt epoch transition"),
        ("ERR:REPLAY", "replay blocked"),
    ],
)
@pytest.mark.asyncio
async def test_p0_1_lua_contract_maps_all_atomic_rejections(lua_res, expected_err):
    raw = json.dumps(
        _approved_record(
            "act-lua",
            "restart_pod",
            "cartservice-1",
            {"namespace": "boutique", "pod_name": "cartservice-1"},
            expires_at=_future_iso(),
        )
    )
    fake_pool_redis = _make_fake_pool_redis(raw, lua_res)

    with pytest.raises(PermissionError, match=expected_err):
        await verify_and_claim_action_execution(
            fake_pool_redis,
            "inc-lua",
            "act-lua",
            tool_name="restart_pod",
            target_resource="cartservice-1",
            parameters={"namespace": "boutique", "pod_name": "cartservice-1"},
        )

    assert len(fake_pool_redis.eval_calls) == 1
    call = fake_pool_redis.eval_calls[0]
    assert call[0] == _ATOMIC_VERIFY_AND_CLAIM_LUA
    assert call[1] == 5
    assert call[2] == "system:status:paused"
    assert call[3] == "system:status:halt_epoch"
    assert call[4] == "incident:inc-lua:action:act-lua"
    assert call[5] == "incident:inc-lua:action:act-lua:claimed:restart_pod"
    assert call[6] == "incident:inc-lua:action:act-lua:lease:restart_pod"
    assert call[10] == raw


@pytest.mark.asyncio
async def test_p0_1_lua_contract_success_returns_nonce():
    raw = json.dumps(
        _approved_record(
            "act-lua-ok",
            "restart_pod",
            "cartservice-1",
            {"namespace": "boutique", "pod_name": "cartservice-1"},
            expires_at=_future_iso(),
        )
    )
    fake_pool_redis = _make_fake_pool_redis(raw, "OK")
    nonce = await verify_and_claim_action_execution(
        fake_pool_redis,
        "inc-lua",
        "act-lua-ok",
        tool_name="restart_pod",
        target_resource="cartservice-1",
        parameters={"namespace": "boutique", "pod_name": "cartservice-1"},
    )
    assert isinstance(nonce, str) and len(nonce) == 32


@pytest.mark.asyncio
async def test_p0_write_tools_block_before_http_on_extra_param_and_concurrent_deny():
    future = _future_iso()
    http_calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        http_calls.append((request.method, str(request.url)))
        if request.method == "GET" and "/api/read-file" in str(request.url):
            return httpx.Response(200, json={"flags": {"cartFailure": {"defaultVariant": "on", "variants": {"on": True, "off": False}}}})
        if request.method == "GET":
            return httpx.Response(200, json={"items": []})
        return httpx.Response(200, json={"status": "ok"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        # 1. update_resource_limits with unapproved extra container_name -> blocked before HTTP
        r1 = CorrelatorFakeRedis()
        _seed_incident(r1, "inc-w1", service="cartservice")
        r1.set(
            "incident:inc-w1:action:act-w1",
            json.dumps(
                _approved_record(
                    "act-w1",
                    "update_resource_limits",
                    "cartservice",
                    {"namespace": "boutique", "deployment": "cartservice", "limits": {"memory": "512Mi"}},
                    expires_at=future,
                )
            ),
        )
        res1 = await update_resource_limits(
            namespace="boutique",
            deployment="cartservice",
            limits={"memory": "512Mi"},
            container_name="extra-container",
            incident_id="inc-w1",
            action_id="act-w1",
            client=client,
            redis_client=r1,
            base_url="http://k8s.test",
        )
        assert res1["isError"] is True
        assert http_calls == []

        # 2. toggle_feature_flag with approved variant="off" but caller sends variant="on" -> blocked before write
        r2 = CorrelatorFakeRedis()
        _seed_incident(r2, "inc-w2", service="cartservice")
        r2.set(
            "incident:inc-w2:action:act-w2",
            json.dumps(
                _approved_record(
                    "act-w2",
                    "toggle_feature_flag",
                    "cartFailure",
                    {"flag_name": "cartFailure", "enabled": False, "environment": "production", "variant": "off"},
                    expires_at=future,
                )
            ),
        )
        res2 = await toggle_feature_flag(
            flag_name="cartFailure",
            enabled=False,
            environment="production",
            variant="on",
            incident_id="inc-w2",
            action_id="act-w2",
            client=client,
            redis_client=r2,
            flagd_url="http://flagd.test",
        )
        assert res2["isError"] is True
        assert http_calls == []

        # 3. rollback_release missing expires_at -> blocked before GET or PATCH
        r3 = CorrelatorFakeRedis()
        _seed_incident(r3, "inc-w3", service="cartservice")
        r3.set(
            "incident:inc-w3:action:act-w3",
            json.dumps(
                _approved_record(
                    "act-w3",
                    "rollback_release",
                    "cartservice",
                    {"namespace": "boutique", "app": "cartservice", "revision": 1},
                    expires_at=None,
                )
            ),
        )
        res3 = await rollback_release(
            namespace="boutique",
            app="cartservice",
            revision=1,
            incident_id="inc-w3",
            action_id="act-w3",
            client=client,
            redis_client=r3,
            base_url="http://k8s.test",
        )
        assert res3["isError"] is True
        assert "Missing expires_at" in res3["error"]
        assert http_calls == []

        # 4. scale_deployment & drain_node happy paths claim atomically & block replay
        r4 = CorrelatorFakeRedis()
        _seed_incident(r4, "inc-w4", service="cartservice")
        r4.set(
            "incident:inc-w4:action:act-scale",
            json.dumps(
                _approved_record(
                    "act-scale",
                    "scale_deployment",
                    "cartservice",
                    {"namespace": "boutique", "deployment": "cartservice", "replicas": 3},
                    expires_at=future,
                )
            ),
        )
        res4 = await scale_deployment(
            namespace="boutique",
            deployment="cartservice",
            replicas=3,
            incident_id="inc-w4",
            action_id="act-scale",
            client=client,
            redis_client=r4,
            base_url="http://k8s.test",
        )
        assert res4["success"] is True
        res4_replay = await scale_deployment(
            namespace="boutique",
            deployment="cartservice",
            replicas=3,
            incident_id="inc-w4",
            action_id="act-scale",
            client=client,
            redis_client=r4,
            base_url="http://k8s.test",
        )
        assert res4_replay["isError"] is True
        assert "replay blocked" in res4_replay["error"]

        r5 = CorrelatorFakeRedis()
        _seed_incident(r5, "inc-w5", service="cartservice")
        r5.set(
            "incident:inc-w5:action:act-drain",
            json.dumps(
                _approved_record(
                    "act-drain",
                    "drain_node",
                    "worker-1",
                    {"node": "worker-1", "grace_period_seconds": 120},
                    expires_at=future,
                )
            ),
        )
        res5 = await drain_node(
            node="worker-1",
            grace_period_seconds=120,
            incident_id="inc-w5",
            action_id="act-drain",
            client=client,
            redis_client=r5,
            base_url="http://k8s.test",
        )
        assert res5["success"] is True
        res5_replay = await drain_node(
            node="worker-1",
            grace_period_seconds=120,
            incident_id="inc-w5",
            action_id="act-drain",
            client=client,
            redis_client=r5,
            base_url="http://k8s.test",
        )
        assert res5_replay["isError"] is True
        assert "replay blocked" in res5_replay["error"]
