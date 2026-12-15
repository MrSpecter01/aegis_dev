import asyncio
from datetime import datetime, timezone
import json
import logging
from typing import Optional
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from prometheus_client import Counter, Gauge, Histogram, generate_latest
from pydantic import BaseModel

from shared.audit.tracker import list_interactions
from shared.sag.halt import check_global_halt
from services.api_server.auth_context import resolve_request_actor

router = APIRouter()

# Metrics definition
aegis_incident_state_transitions_total = Counter(
    'aegis_incident_state_transitions_total',
    'Total number of state transitions',
    ['from_state', 'to_state']
)

aegis_active_incidents_total = Gauge(
    'aegis_active_incidents_total',
    'Number of active incidents by state',
    ['state']
)

aegis_api_request_duration_seconds = Histogram(
    'aegis_api_request_duration_seconds',
    'API request latency'
)

aegis_alert_stream_depth = Gauge(
    'aegis_alert_stream_depth',
    'Current length of raw alert ingestion stream'
)

@router.get("/health")
async def health(request: Request):
    redis_client = getattr(request.app.state, "redis", None)
    redis_status = "error"
    if redis_client:
        try:
            ok = await asyncio.to_thread(redis_client.ping)
            if ok:
                redis_status = "ok"
        except Exception as exc:
            logging.getLogger(__name__).warning("Redis health check ping failed: %s", exc)
            
    return {"status": "ok", "redis": redis_status}


@router.get("/ready")
async def readiness(request: Request):
    redis_client = getattr(request.app.state, "redis", None)
    if redis_client:
        try:
            ok = await asyncio.to_thread(redis_client.ping)
            if ok:
                return {"status": "ready", "redis": "ok"}
        except Exception as exc:
            logging.getLogger(__name__).warning("Redis readiness ping failed: %s", exc)
    return JSONResponse({"status": "not_ready", "redis": "error"}, status_code=503)

class SystemPauseRequest(BaseModel):
    reason: str
    actor: str = "operator"

class SystemResumeRequest(BaseModel):
    actor: str = "operator"

@router.get("/auth/me")
async def get_current_principal(request: Request):
    """Return the authenticated caller principal resolved by APIKeyMiddleware."""
    principal = getattr(request.state, "principal", None)
    if principal is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return principal.model_dump()

@router.get("/audit/interactions")
async def get_audit_interactions(
    request: Request,
    limit: int = 100,
    direction: Optional[str] = None,
    external_only: bool = False,
    incident_id: Optional[str] = None,
):
    """List recent inbound and outbound entity interaction audit entries."""
    redis_client = getattr(request.app.state, "redis", None)
    items = await asyncio.to_thread(
        list_interactions,
        redis_client,
        limit=limit,
        direction=direction,
        external_only=external_only,
        incident_id=incident_id,
    )
    return {"count": len(items), "items": items}

@router.get("/system/status")
async def get_system_status(request: Request):
    from shared.sag.halt import get_halt_epoch

    redis_client = getattr(request.app.state, "redis", None)
    paused, reason, unavailable, details = await check_global_halt(redis_client)
    halt_epoch: Optional[int] = None
    try:
        halt_epoch = await get_halt_epoch(redis_client, strict=True)
    except PermissionError as exc:
        unavailable = True
        paused = True
        reason = reason or str(exc)
    resp = {
        "status": "unavailable" if unavailable else ("paused" if paused else "operational"),
        "paused": paused,
        "halt_epoch": halt_epoch,
        "details": details,
        "server_time": datetime.now(timezone.utc).isoformat(),
    }
    if unavailable:
        resp["reason"] = reason
    return resp

@router.post("/system/pause")
async def pause_system(req: SystemPauseRequest, request: Request):
    from shared.sag.halt import list_active_execution_leases_with_status, set_global_halt_state

    redis_client = getattr(request.app.state, "redis", None)
    if redis_client is None:
        raise HTTPException(status_code=503, detail="Redis unavailable: cannot persist global pause state")
    actor, actor_meta = resolve_request_actor(request, req.actor, "dashboard")
    payload = {
        "actor": actor,
        "auth_key_id": actor_meta.get("key_id"),
        "reason": req.reason,
        "paused_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        _halt_epoch, persisted = await set_global_halt_state(redis_client, paused=True, payload=payload)
    except PermissionError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    in_flight_leases, lease_scan_ok, lease_scan_error = await list_active_execution_leases_with_status(redis_client)
    resp = {
        "status": "paused",
        **persisted,
        "in_flight_leases": in_flight_leases,
        "in_flight_lease_count": len(in_flight_leases) if lease_scan_ok else None,
        "lease_scan_ok": lease_scan_ok,
    }
    if lease_scan_error is not None:
        resp["lease_scan_error"] = lease_scan_error
    return resp

@router.post("/system/resume")
async def resume_system(req: SystemResumeRequest, request: Request):
    from shared.sag.halt import set_global_halt_state

    redis_client = getattr(request.app.state, "redis", None)
    if redis_client is None:
        raise HTTPException(status_code=503, detail="Redis unavailable: cannot clear global pause state")
    actor, actor_meta = resolve_request_actor(request, req.actor, "dashboard")
    payload = {
        "actor": actor,
        "auth_key_id": actor_meta.get("key_id"),
        "resumed_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        _halt_epoch, persisted = await set_global_halt_state(redis_client, paused=False, payload=payload)
    except PermissionError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {"status": "operational", **persisted}

@router.post("/system/demo-incident")
async def seed_demo_incident(request: Request):
    """Seed a realistic interactive incident in AWAITING_APPROVAL state with pending actions and ledger."""
    from datetime import timedelta
    from shared.models.enums import IncidentState
    from shared.models.ledger import LedgerEntry
    from shared.ledger.writer import append_ledger_entry_async

    redis_client = getattr(request.app.state, "redis", None)
    today = datetime.now(timezone.utc).strftime("%Y%m%d")
    seq = 1
    if redis_client:
        try:
            seq = redis_client.incr(f"incident:seq:{today}")
        except Exception:
            pass

    inc_id = f"inc-{today}-{seq:04d}"
    now_iso = datetime.now(timezone.utc).isoformat()
    exp_iso = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()

    from shared.config.loader import ConfigManager
    from services.api_server.topology.store import TopologyStore

    sag_cfg = ConfigManager().sag
    allowed_ns = sag_cfg.tools.get("restart_pod").allowed_namespaces if ("restart_pod" in sag_cfg.tools and sag_cfg.tools["restart_pod"].allowed_namespaces) else []
    target_ns = allowed_ns[0] if allowed_ns else "default"
    target_svc = "demo-service"

    if redis_client:
        try:
            nodes = TopologyStore(redis_client).get_all_nodes()
            if nodes:
                matching_nodes = [n for n in nodes if getattr(n, "namespace", "") == target_ns]
                chosen_node = matching_nodes[0] if matching_nodes else nodes[0]
                target_svc = chosen_node.service_name or chosen_node.node_id
                target_ns = getattr(chosen_node, "namespace", target_ns) or target_ns
        except Exception:
            pass

    incident_data = {
        "incident_id": inc_id,
        "state": "AWAITING_APPROVAL",
        "visited_states": ["NEW", "TRIAGE", "MERGING", "REMEDIATION", "AWAITING_APPROVAL"],
        "last_transition": {
            "from": "REMEDIATION",
            "to": "AWAITING_APPROVAL",
            "timestamp": now_iso,
        },
        "severity": "P1",
        "affected_service": target_svc,
        "affected_namespace": target_ns,
        "created_at": now_iso,
        "updated_at": now_iso,
        "retry_count": 0,
    }

    context_data = {
        "primary_hypothesis": f"Resource exhaustion in {target_svc} under elevated traffic; pod restarting frequently with OOMKilled.",
        "confidence": 0.94,
        "corroboration_score": 3,
        "ranked_evidence": [
            "container_memory_working_set_bytes exceeded 90% quota for > 2m",
            "OOMKilled exit code 137 logged in k8s events",
            f"P99 latency spike to 840ms on /{target_svc} endpoint across all pods",
        ],
        "affected_services": [target_svc],
    }

    action_record = {
        "action_id": "act-demo-001",
        "status": "pending",
        "incident_id": inc_id,
        "proposal": {
            "rationale": f"Restart {target_svc} pod to release leaked memory buffer and restore SLO latency within bounds.",
            "confidence": 0.92,
            "reversible": True,
            "actions": [
                {
                    "tool_name": "restart_pod",
                    "target_resource": f"{target_svc}.{target_ns}",
                    "parameters": {
                        "namespace": target_ns,
                        "pod_name": f"{target_svc}-789cfd-x89p",
                    },
                }
            ],
        },
        "created_at": now_iso,
        "expires_at": exp_iso,
    }

    if redis_client:
        redis_client.set(f"incident:{inc_id}:state", json.dumps(incident_data))
        redis_client.set(f"incident:{inc_id}:context", json.dumps(context_data))
        redis_client.set(f"incident:{inc_id}:action", json.dumps(action_record))
        redis_client.set(f"incident:{inc_id}:action:act-demo-001", json.dumps(action_record))

        # Add initial ledger audit trail
        await append_ledger_entry_async(
            redis_client,
            inc_id,
            LedgerEntry(
                entry_id=f"entry-{inc_id}-001",
                incident_id=inc_id,
                timestamp=datetime.now(timezone.utc),
                state=IncidentState.NEW,
                event_type="IncidentDetected",
                source="alertmanager",
                details={"alert": "PodMemoryHigh", "severity": "P1"},
            ),
        )
        await append_ledger_entry_async(
            redis_client,
            inc_id,
            LedgerEntry(
                entry_id=f"entry-{inc_id}-002",
                incident_id=inc_id,
                timestamp=datetime.now(timezone.utc),
                state=IncidentState.TRIAGE,
                event_type="InvestigatorFlowInitiated",
                source="phase1-worker",
                details={"agents": ["infrastructure", "logs_traces", "change_config"]},
            ),
        )
        await append_ledger_entry_async(
            redis_client,
            inc_id,
            LedgerEntry(
                entry_id=f"entry-{inc_id}-003",
                incident_id=inc_id,
                timestamp=datetime.now(timezone.utc),
                state=IncidentState.AWAITING_APPROVAL,
                event_type="EvidenceCorroborated",
                source="phase1-worker",
                details={"confidence": 0.94, "corroboration_score": 3},
            ),
        )
        # Dispatch approval notification to Telegram so interactive buttons appear
        from services.api_server.notifications import dispatch_notification_background
        cfg = getattr(request.app.state, "config", None)
        sys_cfg = getattr(cfg, "system", cfg)
        dispatch_notification_background(
            event="approval_request",
            incident_id=inc_id,
            data={"incident": incident_data, "action": action_record},
            config=sys_cfg,
        )

    return {"status": "created", "incident_id": inc_id, "data": incident_data}

@router.get("/metrics", response_class=PlainTextResponse)
async def metrics():
    return generate_latest()
