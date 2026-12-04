import asyncio
from datetime import datetime, timezone
import json
import logging
import time
from typing import Dict, Any, Optional
from fastapi import APIRouter, Request, HTTPException
from pydantic import BaseModel, ValidationError

from shared.audit.tracker import list_dropped_alerts, record_dropped_alert_async
from shared.models.alerts import Alert, AlertGroup
from shared.sag.halt import check_global_halt
from services.api_server.auth_context import resolve_request_actor
from services.api_server.incident_store import (
    generate_incident_id,
    create_incident,
    get_incident,
    list_incidents
)
from services.api_server.state_machine import load_machine

logger = logging.getLogger("aegis.api_server.routers.incidents")

router = APIRouter()

class TransitionRequest(BaseModel):
    event: str
    actor: str
    metadata: Optional[Dict[str, Any]] = None

class EscalateRequest(BaseModel):
    reason: str
    actor: str = "operator"
    channel: str = "dashboard"
    telegram_user_id: Optional[str] = None
    telegram_username: Optional[str] = None
    telegram_full_name: Optional[str] = None

class CloseRequest(BaseModel):
    reason: str
    generate_report: bool = False
    actor: str = "operator"
    channel: str = "dashboard"
    telegram_user_id: Optional[str] = None
    telegram_username: Optional[str] = None
    telegram_full_name: Optional[str] = None

class DropRequest(BaseModel):
    reason: Optional[str] = "Incident dropped by operator"
    actor: str = "operator"
    channel: str = "dashboard"
    telegram_user_id: Optional[str] = None
    telegram_username: Optional[str] = None
    telegram_full_name: Optional[str] = None

class ApprovalDecisionRequest(BaseModel):
    action_id: str
    decision: str  # "approved", "denied", or "steer"
    actor: str = "operator"
    channel: str = "dashboard"  # "telegram" or "dashboard"
    reason: Optional[str] = None
    instruction: Optional[str] = None  # Required when decision is "steer"
    telegram_user_id: Optional[str] = None
    telegram_username: Optional[str] = None
    telegram_full_name: Optional[str] = None

class SteerRequest(BaseModel):
    instruction: str
    actor: str = "operator"
    channel: str = "dashboard"
    action_id: Optional[str] = None
    telegram_user_id: Optional[str] = None
    telegram_username: Optional[str] = None
    telegram_full_name: Optional[str] = None

class PauseRequest(BaseModel):
    reason: str
    actor: str = "operator"
    channel: str = "dashboard"
    telegram_user_id: Optional[str] = None
    telegram_username: Optional[str] = None
    telegram_full_name: Optional[str] = None

class ResumeRequest(BaseModel):
    instruction: Optional[str] = None
    actor: str = "operator"
    channel: str = "dashboard"
    telegram_user_id: Optional[str] = None
    telegram_username: Optional[str] = None
    telegram_full_name: Optional[str] = None


def _attach_actor_audit(meta: Dict[str, Any], actor_meta: Dict[str, Any]) -> Dict[str, Any]:
    """Attach identity attribution metadata to state-transition metadata for named keys or Telegram users."""
    enriched = dict(meta)
    key_id = actor_meta.get("key_id")
    if key_id and key_id != "legacy-api-key":
        enriched["auth_key_id"] = key_id
        if actor_meta.get("entity_type"):
            enriched["entity_type"] = actor_meta["entity_type"]
    if actor_meta.get("telegram_user_id"):
        enriched["telegram_user_id"] = actor_meta["telegram_user_id"]
    if actor_meta.get("operator_id"):
        enriched["operator_id"] = actor_meta["operator_id"]
    return enriched


async def _verify_not_emergency_halt(redis_client: Optional[Any]) -> None:
    paused, reason, unavailable, _details = await check_global_halt(redis_client)
    if unavailable:
        raise HTTPException(
            status_code=503,
            detail=f"Global halt state unavailable (fail-closed): {reason}",
        )
    if paused:
        raise HTTPException(
            status_code=423,
            detail=f"System is in Fleet-Wide Emergency Standby: '{reason}'. Action execution, approvals, and incident mutations are locked. Resume fleet to proceed.",
        )


def _resolve_allowed_namespaces(request: Request) -> Optional[list[str]]:
    cfg = getattr(request.app.state, "config", None)
    sys_cfg = getattr(cfg, "system", cfg) if cfg is not None else None
    if sys_cfg is None:
        return None
    ingestion_cfg = getattr(sys_cfg, "ingestion", None)
    topo_cfg = getattr(sys_cfg, "topology", None)

    raw_ing = getattr(ingestion_cfg, "allowed_namespaces", None) if ingestion_cfg else None
    if isinstance(raw_ing, list) and len(raw_ing) > 0:
        cleaned = [str(ns).strip().lower() for ns in raw_ing if str(ns).strip()]
        return cleaned or None

    raw_topo = getattr(topo_cfg, "monitored_namespaces", None) if topo_cfg else None
    if isinstance(raw_topo, list) and len(raw_topo) > 0:
        cleaned = [str(ns).strip().lower() for ns in raw_topo if str(ns).strip()]
        return cleaned or None
    return None


def _resolve_ingestion_limits(request: Request) -> tuple[int, int, int]:
    """Return (max_payload_bytes, max_alerts_per_batch, ingest_rate_limit_per_minute)."""
    cfg = getattr(request.app.state, "config", None)
    sys_cfg = getattr(cfg, "system", cfg) if cfg is not None else None
    ing_cfg = getattr(sys_cfg, "ingestion", None) if sys_cfg is not None else None

    def _int_opt(attr: str, default: int) -> int:
        val = getattr(ing_cfg, attr, None) if ing_cfg is not None else None
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
        return default

    return (
        _int_opt("max_payload_bytes", 262144),
        _int_opt("max_alerts_per_batch", 100),
        _int_opt("ingest_rate_limit_per_minute", 120),
    )


_RATE_LIMIT_LUA = """
local count = redis.call("INCR", KEYS[1])
if count == 1 then
  redis.call("EXPIRE", KEYS[1], tonumber(ARGV[1]))
end
return count
"""


@router.post("/alerts/ingest")
async def ingest_alert(request: Request):
    max_payload_bytes, max_batch, rate_limit_per_min = _resolve_ingestion_limits(request)
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            cl_val = int(content_length.strip())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header") from exc
        if cl_val > max_payload_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Payload size {cl_val} bytes exceeds maximum allowed {max_payload_bytes} bytes",
            )

    chunks: list[bytes] = []
    total_bytes = 0
    async for chunk in request.stream():
        if chunk:
            total_bytes += len(chunk)
            if total_bytes > max_payload_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=f"Payload size {total_bytes} bytes exceeds maximum allowed {max_payload_bytes} bytes",
                )
            chunks.append(chunk)

    raw_body = b"".join(chunks)
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Payload must be a JSON object")

    alerts = payload.get("alerts", [])
    if not isinstance(alerts, list) or not alerts:
        raise HTTPException(status_code=400, detail="No alerts in payload")
    if len(alerts) > max_batch:
        raise HTTPException(
            status_code=413,
            detail=f"Alert batch size {len(alerts)} exceeds maximum allowed {max_batch}",
        )

    validated_alerts: list[tuple[Dict[str, Any], Alert]] = []
    try:
        for a in alerts:
            parsed_alert = Alert.model_validate(a)
            for field_name, field_val in (
                ("alertname", parsed_alert.alertname),
                ("service", parsed_alert.service),
                ("namespace", parsed_alert.namespace),
            ):
                if len(field_val) > 256:
                    raise ValueError(f"Field '{field_name}' exceeds maximum length of 256 characters")
            validated_alerts.append((a, parsed_alert))
    except (ValidationError, Exception) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid alert: {exc}")

    redis_client = getattr(request.app.state, "redis", None)
    principal = getattr(request.state, "principal", None)

    if redis_client is None:
        raise HTTPException(
            status_code=503,
            detail="Alert ingestion unavailable: Redis is not connected to enforce rate limits.",
        )

    identity = (principal.key_id or principal.id) if principal is not None else "anonymous"
    bucket = f"ratelimit:ingest:{identity}:{int(time.time() // 60)}"
    has_pool = (
        getattr(redis_client, "connection_pool", None) is not None
        and type(redis_client).__module__.startswith("redis.")
    )
    try:
        if has_pool and callable(getattr(redis_client, "eval", None)):
            eval_fn = getattr(redis_client, "eval")
            if asyncio.iscoroutinefunction(eval_fn):
                raw_count = await eval_fn(_RATE_LIMIT_LUA, 1, bucket, "60")
            else:
                raw_count = await asyncio.to_thread(eval_fn, _RATE_LIMIT_LUA, 1, bucket, "60")
            count = int(raw_count)
        elif hasattr(redis_client, "incr"):
            incr_fn = getattr(redis_client, "incr")
            if asyncio.iscoroutinefunction(incr_fn):
                count = await incr_fn(bucket)
            else:
                count = await asyncio.to_thread(incr_fn, bucket)
            if isinstance(count, int) and count == 1 and hasattr(redis_client, "expire"):
                expire_fn = getattr(redis_client, "expire")
                if asyncio.iscoroutinefunction(expire_fn):
                    await expire_fn(bucket, 60)
                else:
                    await asyncio.to_thread(expire_fn, bucket, 60)
        else:
            raise HTTPException(
                status_code=503,
                detail="Alert ingestion unavailable: Redis rate-limit store does not support atomic counters.",
            )

        if isinstance(count, int) and not isinstance(count, bool) and count > rate_limit_per_min:
            raise HTTPException(
                status_code=429,
                detail=f"Alert ingestion rate limit exceeded ({rate_limit_per_min}/min)",
            )
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Ingestion rate limit check failed due to Redis error: %s", exc)
        raise HTTPException(
            status_code=503,
            detail=f"Alert ingestion temporarily unavailable: rate-limit store error ({type(exc).__name__}).",
        ) from exc

    allowed_ns = _resolve_allowed_namespaces(request)

    kept_raw: list[Dict[str, Any]] = []
    dropped_alerts: list[Alert] = []
    if allowed_ns:
        allowed_set = set(allowed_ns)
        for raw_a, parsed_a in validated_alerts:
            if parsed_a.namespace.strip().lower() in allowed_set:
                kept_raw.append(raw_a)
            else:
                dropped_alerts.append(parsed_a)
                await record_dropped_alert_async(
                    redis_client,
                    alertname=parsed_a.alertname,
                    service=parsed_a.service,
                    namespace=parsed_a.namespace,
                    allowed_namespaces=allowed_ns,
                    fingerprint=parsed_a.fingerprint or "",
                    ingested_by=principal.username if principal else "",
                    key_id=(principal.key_id or "") if principal else "",
                    reason="namespace_not_monitored",
                )
    else:
        kept_raw = [raw_a for raw_a, _ in validated_alerts]

    if dropped_alerts and not kept_raw:
        return {
            "status": "dropped_out_of_scope",
            "dropped_count": len(dropped_alerts),
            "dropped_namespaces": sorted({a.namespace for a in dropped_alerts}),
            "allowed_namespaces": allowed_ns,
        }

    if redis_client is None:
        raise HTTPException(status_code=503, detail="Alert queue unavailable")

    payload_to_enqueue = payload if not dropped_alerts else {**payload, "alerts": kept_raw}
    stream_fields: Dict[str, Any] = {"payload": json.dumps(payload_to_enqueue)}
    if principal is not None:
        stream_fields["ingested_by"] = principal.username
        stream_fields["ingested_by_id"] = principal.id
        stream_fields["ingested_entity_type"] = principal.entity_type
        if principal.key_id:
            stream_fields["ingested_key_id"] = principal.key_id

    msg_id = await asyncio.to_thread(redis_client.xadd, "stream:alert:raw", stream_fields)
    if hasattr(redis_client, "xlen"):
        try:
            depth = await asyncio.to_thread(redis_client.xlen, "stream:alert:raw")
            if isinstance(depth, int):
                from services.api_server.routers.system import aegis_alert_stream_depth
                aegis_alert_stream_depth.set(depth)
        except Exception:
            pass
    stream_id = msg_id if isinstance(msg_id, str) else msg_id.decode() if hasattr(msg_id, "decode") else str(msg_id)
    resp_body: Dict[str, Any] = {"status": "queued", "stream_id": stream_id}
    if dropped_alerts:
        resp_body["dropped_count"] = len(dropped_alerts)
    if principal is not None:
        resp_body["ingested_by"] = principal.username
        resp_body["key_id"] = principal.key_id
    return resp_body


@router.get("/alerts/dropped")
async def get_dropped_alerts(request: Request, limit: int = 100, namespace: Optional[str] = None):
    """List alerts dropped due to out-of-scope namespace filtering."""
    redis_client = getattr(request.app.state, "redis", None)
    items = await asyncio.to_thread(list_dropped_alerts, redis_client, limit=limit, namespace=namespace)
    return {"count": len(items), "items": items}

@router.get("/incidents")
async def get_incidents(request: Request, state: str = None, severity: str = None):
    redis_client = getattr(request.app.state, "redis", None)
    return await asyncio.to_thread(list_incidents, redis_client, state, severity)

@router.get("/incidents/{incident_id}")
async def get_incident_detail(incident_id: str, request: Request):
    redis_client = getattr(request.app.state, "redis", None)
    incident = await asyncio.to_thread(get_incident, redis_client, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    incident_id = incident.get("incident_id", incident_id)

    if redis_client is not None:
        raw_ctx = await asyncio.to_thread(redis_client.get, f"incident:{incident_id}:context")
        if raw_ctx:
            if isinstance(raw_ctx, (bytes, bytearray)):
                raw_ctx = raw_ctx.decode("utf-8")
            try:
                incident["context"] = json.loads(raw_ctx)
            except Exception:
                pass

        raw_act = await asyncio.to_thread(redis_client.get, f"incident:{incident_id}:action")
        if raw_act:
            if isinstance(raw_act, (bytes, bytearray)):
                raw_act = raw_act.decode("utf-8")
            try:
                incident["action"] = json.loads(raw_act)
            except Exception:
                pass
    return incident

@router.get("/incidents/{incident_id}/ledger")
async def get_incident_ledger(incident_id: str, request: Request):
    from shared.ledger.writer import get_ledger_entries
    redis_client = getattr(request.app.state, "redis", None)
    incident = await asyncio.to_thread(get_incident, redis_client, incident_id)
    if incident:
        incident_id = incident.get("incident_id", incident_id)
    entries = await asyncio.to_thread(get_ledger_entries, redis_client, incident_id)
    return [e.model_dump(mode="json") for e in entries]

@router.get("/incidents/{incident_id}/report")
async def get_incident_report(incident_id: str, request: Request):
    from pathlib import Path
    redis_client = getattr(request.app.state, "redis", None)
    incident = await asyncio.to_thread(get_incident, redis_client, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    incident_id = incident.get("incident_id", incident_id)

    candidate_paths = [
        Path(f"/data/incidents/{incident_id}/report.md"),
        Path.cwd() / "data" / "incidents" / incident_id / "report.md",
    ]
    try:
        from shared.config.loader import load_system_config
        storage = load_system_config().ledger.storage_path
        candidate_paths.insert(0, Path(storage) / incident_id / "report.md")
    except Exception:
        pass

    for p in candidate_paths:
        if p.exists() and p.is_file():
            try:
                content = p.read_text(encoding="utf-8")
                return {
                    "incident_id": incident_id,
                    "exists": True,
                    "content": content,
                    "path": str(p),
                }
            except Exception as exc:
                logger.warning("Failed to read report file %s: %s", p, exc)

    return {
        "incident_id": incident_id,
        "exists": False,
        "content": None,
        "message": f"No post-incident report found for '{incident_id}'.",
    }

@router.post("/incidents/{incident_id}/transition")
async def transition_incident(incident_id: str, req: TransitionRequest, request: Request):
    redis_client = getattr(request.app.state, "redis", None)
    await _verify_not_emergency_halt(redis_client)
    incident = await asyncio.to_thread(get_incident, redis_client, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    incident_id = incident.get("incident_id", incident_id)
        
    machine = load_machine(incident_id, redis_client)
    from_state = machine.state
    
    if req.event == "action_proposed":
        from shared.models.actions import ActionProposal
        from services.api_server.sag.approval import emit_approval_request
        raw_prop = (req.metadata or {}).get("proposal") or {}
        try:
            proposal = ActionProposal.model_validate(raw_prop)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid ActionProposal: {exc.errors()[0]['msg']}")
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid ActionProposal: {exc}")
        if req.metadata is None:
            req.metadata = {}
        req.metadata["proposal"] = proposal.model_dump(mode="json")
        req.metadata["runbook_citations"] = [c.model_dump(mode="json") for c in proposal.runbook_citations]
        sev = incident.get("severity") or "P2"
        pre_approved = bool((req.metadata or {}).get("pre_approved", False))
        act_id = (req.metadata or {}).get("action_id")
        await emit_approval_request(
            redis_client,
            incident_id,
            proposal,
            severity=sev,
            action_id=act_id,
            schedule_timeout=not pre_approved,
            auto_approve=pre_approved,
        )

    try:
        await machine.trigger(req.event, req.actor, req.metadata)
        return {"from": from_state, "to": machine.state}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.post("/incidents/{incident_id}/escalate")
async def escalate_incident(incident_id: str, req: EscalateRequest, request: Request):
    redis_client = getattr(request.app.state, "redis", None)
    await _verify_not_emergency_halt(redis_client)
    incident = await asyncio.to_thread(get_incident, redis_client, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    incident_id = incident.get("incident_id", incident_id)
        
    actor, actor_meta = resolve_request_actor(
        request,
        req.actor,
        req.channel,
        req.telegram_user_id,
        req.telegram_username,
        req.telegram_full_name,
    )
    machine = load_machine(incident_id, redis_client)
    try:
        meta = _attach_actor_audit({"reason": req.reason, "channel": req.channel}, actor_meta)
        await machine.trigger("escalate", actor, meta)
        return {"status": "escalated", "actor": actor}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.post("/incidents/{incident_id}/close")
async def close_incident(incident_id: str, req: CloseRequest, request: Request):
    redis_client = getattr(request.app.state, "redis", None)
    incident = await asyncio.to_thread(get_incident, redis_client, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    incident_id = incident.get("incident_id", incident_id)

    actor, actor_meta = resolve_request_actor(
        request,
        req.actor,
        req.channel,
        req.telegram_user_id,
        req.telegram_username,
        req.telegram_full_name,
    )
    machine = load_machine(incident_id, redis_client)
    meta = _attach_actor_audit({"reason": req.reason, "channel": req.channel}, actor_meta)
    try:
        if req.generate_report:
            # Transition to REPORTING so Phase 3 Scribe generates postmortem report and delivers it before closing
            await machine.trigger("generate_report", actor, meta)
            return {"status": "reporting", "actor": actor, "message": "Incident transitioned to REPORTING. Postmortem generation in progress."}
        else:
            # manual close fires force_close to force transition to CLOSED from any state
            await machine.trigger("force_close", actor, meta)
            return {"status": "closed", "actor": actor}
    except ValueError as e:
        if req.generate_report:
            # Fallback to force_close if generate_report transition fails
            try:
                await machine.trigger("force_close", actor, meta)
                return {"status": "closed", "actor": actor}
            except Exception:
                pass
        raise HTTPException(status_code=400, detail=str(e))

@router.post("/incidents/{incident_id}/drop")
async def drop_incident(incident_id: str, req: DropRequest, request: Request):
    redis_client = getattr(request.app.state, "redis", None)
    incident = await asyncio.to_thread(get_incident, redis_client, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    incident_id = incident.get("incident_id", incident_id)

    machine = load_machine(incident_id, redis_client)
    if machine.state == "CLOSED":
        raise HTTPException(status_code=400, detail="Incident is already closed")

    reason = req.reason or "Incident dropped by operator"
    actor, actor_meta = resolve_request_actor(
        request,
        req.actor,
        req.channel,
        req.telegram_user_id,
        req.telegram_username,
        req.telegram_full_name,
    )

    # Set dropped flag in Redis to stop workers immediately
    if redis_client is not None:
        from services.api_server.sag.approval import cancel_active_action_on_drop
        drop_payload = json.dumps({
            "dropped": True,
            "dropped_at": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "auth_key_id": actor_meta.get("key_id"),
            "channel": req.channel,
            "reason": reason,
        })
        await asyncio.to_thread(redis_client.set, f"incident:{incident_id}:dropped", drop_payload)
        await asyncio.to_thread(cancel_active_action_on_drop, redis_client, incident_id, reason)

    try:
        meta = _attach_actor_audit({"reason": reason, "action": "dropped", "channel": req.channel}, actor_meta)
        await machine.trigger("drop", actor, meta)
        return {
            "status": "dropped",
            "incident_id": incident_id,
            "state": machine.state,
            "actor": actor,
            "message": f"Incident {incident_id} dropped successfully.",
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.post("/incidents/{incident_id}/pause")
async def pause_incident(incident_id: str, req: PauseRequest, request: Request):
    redis_client = getattr(request.app.state, "redis", None)
    await _verify_not_emergency_halt(redis_client)
    incident = await asyncio.to_thread(get_incident, redis_client, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    incident_id = incident.get("incident_id", incident_id)

    actor, actor_meta = resolve_request_actor(
        request,
        req.actor,
        req.channel,
        req.telegram_user_id,
        req.telegram_username,
        req.telegram_full_name,
    )
    machine = load_machine(incident_id, redis_client)
    try:
        meta = _attach_actor_audit({"reason": req.reason, "channel": req.channel}, actor_meta)
        await machine.trigger("pause", actor, meta)
        return {"status": "paused", "incident_id": incident_id, "state": machine.state, "actor": actor}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.post("/incidents/{incident_id}/resume")
async def resume_incident(incident_id: str, req: ResumeRequest, request: Request):
    redis_client = getattr(request.app.state, "redis", None)
    await _verify_not_emergency_halt(redis_client)
    incident = await asyncio.to_thread(get_incident, redis_client, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    incident_id = incident.get("incident_id", incident_id)

    actor, actor_meta = resolve_request_actor(
        request,
        req.actor,
        req.channel,
        req.telegram_user_id,
        req.telegram_username,
        req.telegram_full_name,
    )
    pre_pause_state = None
    if redis_client is not None:
        raw_pre = await asyncio.to_thread(redis_client.get, f"incident:{incident_id}:pre_pause_state")
        if raw_pre:
            if isinstance(raw_pre, (bytes, bytearray)):
                raw_pre = raw_pre.decode("utf-8")
            pre_pause_state = raw_pre

    if req.instruction and req.instruction.strip():
        from services.api_server.sag.approval import record_steering_instruction
        await asyncio.to_thread(
            record_steering_instruction,
            redis_client=redis_client,
            incident_id=incident_id,
            instruction=req.instruction,
            actor=actor,
            channel=req.channel,
        )

    # If operator provided steering, always route to REMEDIATION to re-plan with guidance
    # If no steering was provided, resume back to the pre-pause state if supported
    trigger_event = "resume"
    if not (req.instruction and req.instruction.strip()) and pre_pause_state:
        target_map = {
            "EXECUTING": "resume_executing",
            "MONITORING": "resume_monitoring",
            "AWAITING_APPROVAL": "resume_approval",
            "TRIAGE": "resume_triage",
        }
        if pre_pause_state in target_map:
            trigger_event = target_map[pre_pause_state]

    machine = load_machine(incident_id, redis_client)
    try:
        meta = _attach_actor_audit(
            {"instruction": req.instruction, "channel": req.channel, "resumed_to": machine.state},
            actor_meta,
        )
        await machine.trigger(trigger_event, actor, meta)
        return {"status": "resumed", "incident_id": incident_id, "state": machine.state, "actor": actor}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.get("/incidents/{incident_id}/action")
async def get_incident_action(incident_id: str, request: Request, action_id: Optional[str] = None):
    redis_client = getattr(request.app.state, "redis", None)
    if not redis_client:
        raise HTTPException(status_code=404, detail=f"No action record found for incident '{incident_id}'")

    incident = await asyncio.to_thread(get_incident, redis_client, incident_id)
    if incident:
        incident_id = incident.get("incident_id", incident_id)

    key = f"incident:{incident_id}:action:{action_id}" if action_id else f"incident:{incident_id}:action"
    raw = await asyncio.to_thread(redis_client.get, key)
    if not raw:
        raise HTTPException(status_code=404, detail=f"No action record found for incident '{incident_id}'")

    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")

    try:
        return json.loads(raw) if isinstance(raw, str) else raw
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Corrupt action record: {exc}")

@router.post("/incidents/{incident_id}/approve")
async def approve_incident_action(incident_id: str, req: ApprovalDecisionRequest, request: Request):
    from services.api_server.sag.approval import atomic_decide_action

    redis_client = getattr(request.app.state, "redis", None)
    await _verify_not_emergency_halt(redis_client)
    incident = await asyncio.to_thread(get_incident, redis_client, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    incident_id = incident.get("incident_id", incident_id)

    decision = req.decision.strip().lower()
    if decision not in ("approved", "denied", "steer"):
        raise HTTPException(status_code=400, detail="Decision must be 'approved', 'denied', or 'steer'")

    if decision == "steer" and (not req.instruction or not req.instruction.strip()):
        raise HTTPException(status_code=400, detail="instruction is required when decision is 'steer'")

    action_key = f"incident:{incident_id}:action:{req.action_id}"
    machine = load_machine(incident_id, redis_client)
    if decision == "approved" and machine.state not in ("AWAITING_APPROVAL", "ESCALATED"):
        raw_exists = await asyncio.to_thread(redis_client.get, action_key) if redis_client is not None else None
        if not raw_exists:
            raise HTTPException(status_code=404, detail=f"Action proposal '{req.action_id}' not found")
        raise HTTPException(status_code=409, detail=f"Incident is in {machine.state}; cannot approve")

    actor, actor_meta = resolve_request_actor(
        request,
        req.actor,
        req.channel,
        req.telegram_user_id,
        req.telegram_username,
        req.telegram_full_name,
    )

    outcome, _record, detail = await asyncio.to_thread(
        atomic_decide_action,
        redis_client,
        incident_id,
        req.action_id,
        decision,
        actor,
        actor_meta,
        req.channel,
        req.reason,
        req.instruction,
    )
    if outcome == "not_found":
        raise HTTPException(status_code=404, detail=detail)
    if outcome == "corrupt":
        raise HTTPException(status_code=500, detail=detail)
    if outcome == "halted":
        raise HTTPException(status_code=423, detail=detail)
    if outcome in ("conflict", "expired"):
        raise HTTPException(status_code=409, detail=detail)

    if decision == "approved":
        try:
            meta = _attach_actor_audit(
                {"action_id": req.action_id, "channel": req.channel, "reason": req.reason},
                actor_meta,
            )
            await machine.trigger("approved", actor, meta)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=f"Cannot transition to approved: {exc}")
        return {
            "status": "approved",
            "action_id": req.action_id,
            "incident_id": incident_id,
            "actor": actor,
            "message": f"Action '{req.action_id}' approved successfully.",
        }
    elif decision == "denied":
        from services.api_server.sag.approval import record_denial_notification
        record_denial_notification(
            redis_client=redis_client,
            incident_id=incident_id,
            action_id=req.action_id,
            actor=actor,
            channel=req.channel,
            reason=req.reason,
        )
        if req.channel != "telegram":
            from services.api_server.notifications import dispatch_notification_background
            cfg = getattr(request.app.state, "config", None)
            sys_cfg = getattr(cfg, "system", cfg)
            dispatch_notification_background(
                event="denial_notification",
                incident_id=incident_id,
                data={
                    "action_id": req.action_id,
                    "actor": actor,
                    "channel": req.channel,
                    "reason": req.reason,
                },
                config=sys_cfg,
            )
        try:
            meta = _attach_actor_audit(
                {"action_id": req.action_id, "channel": req.channel, "reason": req.reason},
                actor_meta,
            )
            await machine.trigger("denied", actor, meta)
        except ValueError:
            # approved/EXECUTING (or other state) – deny must still win
            try:
                late_meta = _attach_actor_audit(
                    {"reason": "denied_after_approval", "action_id": req.action_id, "channel": req.channel},
                    actor_meta,
                )
                await machine.trigger("escalate", actor, late_meta)
            except ValueError as exc:
                logger.warning("Failed to escalate incident %s after late denial: %s", incident_id, exc)
        return {
            "status": "denied",
            "action_id": req.action_id,
            "incident_id": incident_id,
            "actor": actor,
            "message": f"Action '{req.action_id}' denied.",
        }
    else:
        # Steer: record steering instruction and loop back to REMEDIATION
        from services.api_server.sag.approval import record_steering_instruction
        record_steering_instruction(
            redis_client=redis_client,
            incident_id=incident_id,
            instruction=req.instruction,
            actor=actor,
            channel=req.channel,
            action_id=req.action_id,
        )
        try:
            meta = _attach_actor_audit(
                {"action_id": req.action_id, "channel": req.channel, "instruction": req.instruction},
                actor_meta,
            )
            await machine.trigger("steer", actor, meta)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {
            "status": "steered",
            "action_id": req.action_id,
            "incident_id": incident_id,
            "actor": actor,
            "instruction": req.instruction,
            "message": f"Action '{req.action_id}' superseded by steering instruction. Queued for re-planning.",
        }

@router.post("/incidents/{incident_id}/steer")
async def steer_incident(incident_id: str, req: SteerRequest, request: Request):
    redis_client = getattr(request.app.state, "redis", None)
    await _verify_not_emergency_halt(redis_client)
    incident = await asyncio.to_thread(get_incident, redis_client, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    incident_id = incident.get("incident_id", incident_id)

    if not req.instruction or not req.instruction.strip():
        raise HTTPException(status_code=400, detail="instruction cannot be empty")

    actor, actor_meta = resolve_request_actor(
        request,
        req.actor,
        req.channel,
        req.telegram_user_id,
        req.telegram_username,
        req.telegram_full_name,
    )

    from services.api_server.sag.approval import atomic_decide_action, record_steering_instruction

    if req.action_id and redis_client:
        outcome, _rec, detail = await asyncio.to_thread(
            atomic_decide_action,
            redis_client,
            incident_id,
            req.action_id,
            "steer",
            actor,
            actor_meta,
            req.channel,
            None,
            req.instruction,
        )
        if outcome == "halted":
            raise HTTPException(status_code=423, detail=detail)
        if outcome == "conflict":
            raise HTTPException(status_code=409, detail=detail)
        if outcome == "corrupt":
            raise HTTPException(status_code=500, detail=detail)

    await asyncio.to_thread(
        record_steering_instruction,
        redis_client=redis_client,
        incident_id=incident_id,
        instruction=req.instruction,
        actor=actor,
        channel=req.channel,
        action_id=req.action_id,
    )

    machine = load_machine(incident_id, redis_client)
    try:
        meta = _attach_actor_audit(
            {"instruction": req.instruction, "channel": req.channel, "action_id": req.action_id},
            actor_meta,
        )
        await machine.trigger("steer", actor, meta)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    return {
        "status": "steered",
        "incident_id": incident_id,
        "state": machine.state,
        "instruction": req.instruction,
        "channel": req.channel,
        "actor": actor,
        "message": "Steering instruction applied. Machine queued for remediation with guidance.",
    }

@router.get("/incidents/{incident_id}/steering")
async def get_incident_steering(incident_id: str, request: Request):
    redis_client = getattr(request.app.state, "redis", None)
    incident = await asyncio.to_thread(get_incident, redis_client, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    incident_id = incident.get("incident_id", incident_id)

    from services.api_server.sag.approval import get_steering_instructions
    return await asyncio.to_thread(get_steering_instructions, redis_client, incident_id)


