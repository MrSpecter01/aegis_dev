import asyncio
from datetime import datetime, timezone, timedelta
import inspect
import json
import logging
import threading
import uuid
from typing import Any, Dict, List, Optional, Tuple

import redis

from shared.config.loader import ConfigManager
from shared.models.actions import ActionProposal, ApprovalRequest
from shared.sag.halt import (
    GLOBAL_HALT_EPOCH_KEY,
    GLOBAL_HALT_KEY,
    _parse_epoch_value,
    check_global_halt,
    get_halt_epoch,
    get_halt_epoch_sync,
    parse_global_halt_state,
)
from shared.sag.validator import is_record_expired

logger = logging.getLogger("aegis.sag.approval")
_DECISION_LOCK = threading.Lock()


def _has_usable_pttl(redis_client: Any) -> bool:
    """Return True if redis_client supports PTTL without crashing on uninitialized redis.Redis subclasses."""
    if getattr(redis_client, "connection_pool", None) is not None:
        return True
    if not isinstance(redis_client, redis.Redis):
        return callable(getattr(redis_client, "pttl", None))
    return type(redis_client).pttl is not redis.Redis.pttl


def _set_preserving_ttl_sync(redis_client: Any, key: str, value: str, fallback_key: Optional[str] = None) -> None:
    """Write a key while preserving any existing positive TTL."""
    if _has_usable_pttl(redis_client):
        pttl = redis_client.pttl(key)
        if (not isinstance(pttl, int) or pttl <= 0) and fallback_key:
            pttl = redis_client.pttl(fallback_key)
        if isinstance(pttl, int) and pttl > 0:
            redis_client.set(key, value, px=pttl)
            return
        redis_client.set(key, value)
        return

    exp = getattr(redis_client, "expirations", {}).get(key)
    if not exp and fallback_key:
        exp = getattr(redis_client, "expirations", {}).get(fallback_key)
    if isinstance(exp, int) and exp > 0:
        redis_client.set(key, value, ex=exp)
    else:
        redis_client.set(key, value)


async def _set_preserving_ttl_async(redis_client: Any, key: str, value: str, fallback_key: Optional[str] = None) -> None:
    """Async-safe write that preserves any existing positive TTL."""
    set_fn = getattr(redis_client, "set", None)
    if asyncio.iscoroutinefunction(set_fn):
        if _has_usable_pttl(redis_client):
            pttl_res = redis_client.pttl(key)
            pttl = await pttl_res if inspect.isawaitable(pttl_res) else pttl_res
            if isinstance(pttl, int) and pttl > 0:
                await redis_client.set(key, value, px=pttl)
                return
        await redis_client.set(key, value)
    else:
        await asyncio.to_thread(_set_preserving_ttl_sync, redis_client, key, value, fallback_key)


async def emit_approval_request(
    redis_client: Any,
    incident_id: str,
    action_proposal: ActionProposal,
    severity: str = "P2",
    timeout_seconds: Optional[int] = None,
    action_id: Optional[str] = None,
    schedule_timeout: bool = False,
    auto_approve: bool = False,
) -> ApprovalRequest:
    """
    Emit an approval request for an ActionProposal.
    
    1. Writes action record to Redis with configurable TTL per severity.
       If auto_approve is True, status is set to 'approved' and decided_by to 'policy'.
    2. Exposes pending action to dashboard and notification channels.
    3. If schedule_timeout is True and not auto_approve, starts an asynchronous timeout task.
    """
    act_id = action_id or f"act-{incident_id}-{uuid.uuid4().hex[:8]}"

    retention_seconds = 3600
    if timeout_seconds is None:
        try:
            cfg = ConfigManager().sag
            timeout_seconds = cfg.get_timeout_seconds(severity)
            retention_seconds = getattr(cfg, "record_retention_seconds", 3600)
        except Exception:
            timeout_seconds = 900  # Default P2: 15 min
    else:
        try:
            cfg = ConfigManager().sag
            retention_seconds = getattr(cfg, "record_retention_seconds", 3600)
        except Exception:
            retention_seconds = 3600

    ttl_seconds = timeout_seconds + retention_seconds
    now_iso = datetime.now(timezone.utc).isoformat()
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=timeout_seconds)

    halt_epoch = await get_halt_epoch(redis_client, strict=True) if redis_client is not None else 0
    if auto_approve and redis_client is not None:
        paused, halt_reason, unavail, halt_details = await check_global_halt(redis_client)
        details_epoch = halt_details.get("halt_epoch") if isinstance(halt_details, dict) else None
        epoch_mismatch = details_epoch is not None and _parse_epoch_value(details_epoch) != halt_epoch
        if paused or unavail or epoch_mismatch:
            logger.warning(
                "Downgrading auto-approval for action %s on %s to pending due to global halt state (%s)",
                act_id,
                incident_id,
                halt_reason or "epoch_mismatch",
            )
            auto_approve = False

    status = "approved" if auto_approve else "pending"
    record: Dict[str, Any] = {
        "action_id": act_id,
        "incident_id": incident_id,
        "status": status,
        "severity": severity,
        "halt_epoch": halt_epoch,
        "proposal": action_proposal.model_dump(mode="json"),
        "runbook_citations": [c.model_dump(mode="json") for c in action_proposal.runbook_citations],
        "expires_at": expires_at.isoformat(),
        "expires_at_epoch": expires_at.timestamp(),
        "timeout_seconds": timeout_seconds,
        "created_at": now_iso,
    }
    if auto_approve:
        record["decided_by"] = "policy"
        record["channel"] = "pre_approved"
        record["decided_at"] = now_iso
        record["approved_halt_epoch"] = halt_epoch

    raw_json = json.dumps(record)

    if redis_client is not None:
        # Write primary action record
        primary_key = f"incident:{incident_id}:action:{act_id}"
        alias_key = f"incident:{incident_id}:action"
        pending_list_key = f"incident:{incident_id}:pending_actions"

        # Check if redis_client is async or sync
        if asyncio.iscoroutinefunction(getattr(redis_client, "set", None)):
            await redis_client.set(primary_key, raw_json, ex=ttl_seconds)
            await redis_client.set(alias_key, raw_json, ex=ttl_seconds)
            if hasattr(redis_client, "rpush"):
                await redis_client.rpush(pending_list_key, act_id)
        else:
            redis_client.set(primary_key, raw_json, ex=ttl_seconds)
            redis_client.set(alias_key, raw_json, ex=ttl_seconds)
            if hasattr(redis_client, "rpush"):
                redis_client.rpush(pending_list_key, act_id)

    approval_request = ApprovalRequest(
        request_id=act_id,
        incident_id=incident_id,
        proposal=action_proposal,
        channel_notified=["dashboard", "telegram"],
        expires_at=expires_at,
    )

    if not auto_approve and schedule_timeout and timeout_seconds > 0:
        asyncio.create_task(
            handle_approval_timeout(redis_client, incident_id, act_id, timeout_seconds)
        )

    return approval_request


async def handle_approval_timeout(
    redis_client: Any,
    incident_id: str,
    action_id: str,
    timeout_seconds: float,
) -> None:
    """Coroutine that auto-escalates an incident if an action times out without approval."""
    import logging
    logger = logging.getLogger("aegis.sag.approval")

    await asyncio.sleep(timeout_seconds)

    if redis_client is None:
        return

    primary_key = f"incident:{incident_id}:action:{action_id}"
    raw = None
    if asyncio.iscoroutinefunction(getattr(redis_client, "get", None)):
        raw = await redis_client.get(primary_key)
    else:
        raw = redis_client.get(primary_key)

    if not raw:
        logger.warning("approval record %s missing at timeout; escalating", action_id)
        try:
            from services.api_server.state_machine import load_machine
            machine = load_machine(incident_id, redis_client)
            await machine.trigger(
                "escalate",
                actor="sag_approval_timer",
                metadata={"reason": "approval_record_missing", "action_id": action_id},
            )
        except Exception as exc:
            logger.warning("timeout escalate skipped for %s: %s", incident_id, exc)
        return

    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")

    try:
        record = json.loads(raw)
    except Exception as exc:
        logger.warning("Failed to decode approval record for %s: %s", action_id, exc, exc_info=True)
        return

    # If action is still pending, auto-escalate (hard rule: never auto-approve)
    if record.get("status") == "pending":
        record["status"] = "timed_out"
        record["timeout_at"] = datetime.now(timezone.utc).isoformat()
        updated_json = json.dumps(record)

        await _set_preserving_ttl_async(redis_client, primary_key, updated_json)

        # Trigger state machine escalate transition
        try:
            from services.api_server.state_machine import load_machine
            machine = load_machine(incident_id, redis_client)
            await machine.trigger(
                "escalate",
                actor="sag_approval_timer",
                metadata={"reason": "approval_timeout", "action_id": action_id},
            )
        except Exception as exc:
            logger.warning("timeout escalate skipped for %s: %s", incident_id, exc)


def record_denial_notification(
    redis_client: Any,
    incident_id: str,
    action_id: str,
    actor: str,
    channel: str,
    reason: Optional[str] = None,
) -> Dict[str, Any]:
    """Record cross-channel denial notification payload in Redis."""
    target_channel = "dashboard" if channel == "telegram" else "telegram"
    notification = {
        "action_id": action_id,
        "incident_id": incident_id,
        "actor": actor,
        "denied_via": channel,
        "target_channel": target_channel,
        "message": f"Action {action_id} was denied by {actor} via {channel}",
        "reason": reason,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    if redis_client is not None:
        key = f"incident:{incident_id}:denial_notification"
        raw = json.dumps(notification)
        if hasattr(redis_client, "set"):
            redis_client.set(key, raw)

    return notification


def record_steering_instruction(
    redis_client: Any,
    incident_id: str,
    instruction: str,
    actor: str,
    channel: str,
    action_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Record operator steering instructions in Redis.
    Persists to list 'incident:{id}:steering' and updates 'incident:{id}:context'
    so agent retrieves guidance upon starting or resuming.
    """
    instruction_id = f"str-{uuid.uuid4().hex[:8]}"
    record = {
        "instruction_id": instruction_id,
        "incident_id": incident_id,
        "action_id": action_id,
        "instruction": instruction,
        "actor": actor,
        "channel": channel,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    raw = json.dumps(record)

    if redis_client is not None:
        key = f"incident:{incident_id}:steering"
        if hasattr(redis_client, "set"):
            redis_client.set(key, raw)

        # Also update incident context
        ctx_key = f"incident:{incident_id}:context"
        ctx_raw = redis_client.get(ctx_key) if hasattr(redis_client, "get") else None
        context = {}
        if ctx_raw:
            try:
                if isinstance(ctx_raw, (bytes, bytearray)):
                    ctx_raw = ctx_raw.decode("utf-8")
                context = json.loads(ctx_raw) if isinstance(ctx_raw, str) else ctx_raw
            except Exception:
                context = {}

        steering_list = context.get("steering_instructions", [])
        steering_list.append(record)
        context["steering_instructions"] = steering_list
        context["latest_steering"] = instruction
        if hasattr(redis_client, "set"):
            redis_client.set(ctx_key, json.dumps(context))

    return record


def get_steering_instructions(
    redis_client: Any,
    incident_id: str,
) -> List[Dict[str, Any]]:
    """Retrieve all steering instructions recorded for an incident."""
    if redis_client is None:
        return []

    key = f"incident:{incident_id}:steering"
    instructions = []
    if hasattr(redis_client, "get"):
        item = redis_client.get(key)
        if item:
            try:
                if isinstance(item, (bytes, bytearray)):
                    item = item.decode("utf-8")
                instructions.append(json.loads(item) if isinstance(item, str) else item)
            except Exception as exc:
                logger.warning("Failed to parse steering item for incident %s: %s", incident_id, exc)
    return instructions


async def rearm_pending_approval_timers(redis_client: Any) -> int:
    """
    Startup sweep: iterate pending action lists in Redis, re-arm timers for
    still-pending records or escalate already-expired ones.
    """
    import logging
    logger = logging.getLogger("aegis.sag.approval")
    if redis_client is None:
        return 0

    rearmed_count = 0
    try:
        keys = []
        if hasattr(redis_client, "keys"):
            if asyncio.iscoroutinefunction(redis_client.keys):
                keys = await redis_client.keys("incident:*:pending_actions")
            else:
                keys = redis_client.keys("incident:*:pending_actions")

        for k in keys:
            if isinstance(k, (bytes, bytearray)):
                k = k.decode("utf-8")
            parts = k.split(":")
            if len(parts) < 3:
                continue
            incident_id = parts[1]

            action_ids = []
            if hasattr(redis_client, "lrange"):
                if asyncio.iscoroutinefunction(redis_client.lrange):
                    action_ids = await redis_client.lrange(k, 0, -1)
                else:
                    action_ids = redis_client.lrange(k, 0, -1)

            for act_id in action_ids:
                if isinstance(act_id, (bytes, bytearray)):
                    act_id = act_id.decode("utf-8")
                primary_key = f"incident:{incident_id}:action:{act_id}"
                raw = None
                if hasattr(redis_client, "get"):
                    if asyncio.iscoroutinefunction(redis_client.get):
                        raw = await redis_client.get(primary_key)
                    else:
                        raw = redis_client.get(primary_key)
                if not raw:
                    continue
                if isinstance(raw, (bytes, bytearray)):
                    raw = raw.decode("utf-8")
                try:
                    record = json.loads(raw)
                except Exception as exc:
                    logger.warning("Failed to decode pending action record %s: %s", act_id, exc, exc_info=True)
                    continue

                if record.get("status") == "pending":
                    now = datetime.now(timezone.utc)
                    expires_at_str = record.get("expires_at")
                    try:
                        expires_at = datetime.fromisoformat(expires_at_str) if expires_at_str else None
                    except Exception as exc:
                        logger.warning("Failed to parse expires_at '%s' for action %s: %s", expires_at_str, act_id, exc)
                        expires_at = None

                    if expires_at and expires_at <= now:
                        # Already expired while offline -> escalate now
                        record["status"] = "timed_out"
                        record["timeout_at"] = now.isoformat()
                        updated_json = json.dumps(record)
                        await _set_preserving_ttl_async(redis_client, primary_key, updated_json)
                        try:
                            from services.api_server.state_machine import load_machine
                            machine = load_machine(incident_id, redis_client)
                            await machine.trigger(
                                "escalate",
                                actor="startup_sweep",
                                metadata={"reason": "approval_timeout_on_startup", "action_id": act_id},
                            )
                        except Exception as exc:
                            logger.warning("Startup sweep escalate skipped for %s: %s", incident_id, exc)
                    else:
                        remaining_seconds = (expires_at - now).total_seconds() if expires_at else 0.0
                        asyncio.create_task(
                            handle_approval_timeout(redis_client, incident_id, act_id, max(0.0, remaining_seconds))
                        )
                        rearmed_count += 1
    except Exception as exc:
        logger.warning("Failed during pending action sweep: %s", exc)

    return rearmed_count




def _apply_decision_transition(
    raw: Any,
    action_id: str,
    decision: str,
    actor: str,
    actor_meta: Dict[str, Any],
    channel: str,
    reason: Optional[str] = None,
    instruction: Optional[str] = None,
    halt_epoch: Optional[int] = None,
) -> Tuple[str, Optional[Dict[str, Any]], str]:
    """Validate and apply an approval/denial/steer transition in-memory."""
    if not raw:
        return "not_found", None, f"Action proposal '{action_id}' not found"

    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")

    try:
        record = json.loads(raw) if isinstance(raw, str) else dict(raw)
    except Exception as exc:
        return "corrupt", None, f"Corrupt action record in store: {exc}"

    if not isinstance(record, dict):
        return "corrupt", None, "Corrupt action record in store: expected JSON object"

    current_status = record.get("status")
    non_overridable = {"steered", "timed_out", "expired", "cancelled"}
    if (
        current_status == "denied"
        or (current_status == "approved" and decision == "approved")
        or (current_status in non_overridable and decision != "denied")
    ):
        return (
            "conflict",
            record,
            f"Action '{action_id}' has already been decided: '{current_status}'",
        )

    if decision == "approved":
        expired, exp_reason = is_record_expired(record)
        if expired:
            return "expired", record, f"Action '{action_id}' has expired: {exp_reason}"

    now_iso = datetime.now(timezone.utc).isoformat()
    updated = dict(record)
    updated["status"] = "steered" if decision == "steer" else decision
    updated["decided_by"] = actor
    updated["decided_by_meta"] = actor_meta
    if actor_meta.get("key_id"):
        updated["auth_key_id"] = actor_meta["key_id"]
    updated["channel"] = channel
    updated["decided_at"] = now_iso
    if decision == "approved" and halt_epoch is not None:
        updated["approved_halt_epoch"] = halt_epoch
    if reason:
        updated["reason"] = reason
    if instruction:
        updated["instruction"] = instruction
    return "ok", updated, ""


def atomic_decide_action(
    redis_client: Any,
    incident_id: str,
    action_id: str,
    decision: str,
    actor: str,
    actor_meta: Dict[str, Any],
    channel: str,
    reason: Optional[str] = None,
    instruction: Optional[str] = None,
) -> Tuple[str, Optional[Dict[str, Any]], str]:
    """Atomically validate and persist an approval decision while preserving TTL.

    Uses Redis WATCH/MULTI optimistic CAS on real Redis clients and a thread lock
    fallback on in-memory fake/mock Redis clients.
    """
    if redis_client is None:
        return "not_found", None, f"Action proposal '{action_id}' not found"

    action_key = f"incident:{incident_id}:action:{action_id}"
    alias_key = f"incident:{incident_id}:action"
    approved_set_key = f"incident:{incident_id}:approved_actions"

    has_pool = getattr(redis_client, "connection_pool", None) is not None
    if has_pool:
        for _attempt in range(8):
            try:
                with redis_client.pipeline() as pipe:
                    pipe.watch(action_key, GLOBAL_HALT_KEY, GLOBAL_HALT_EPOCH_KEY)
                    raw = pipe.get(action_key)
                    raw_halt = pipe.get(GLOBAL_HALT_KEY)
                    raw_ep = pipe.get(GLOBAL_HALT_EPOCH_KEY)
                    try:
                        current_epoch = _parse_epoch_value(raw_ep)
                    except ValueError as exc:
                        pipe.unwatch()
                        return "corrupt", None, f"Corrupt global halt epoch: {exc}"
                    if decision == "approved":
                        paused, halt_reason, unavail, halt_details = parse_global_halt_state(raw_halt)
                        if paused or unavail:
                            pipe.unwatch()
                            return (
                                "halted",
                                None,
                                f"Cannot approve action '{action_id}' while system is globally paused: {halt_reason}",
                            )
                        if isinstance(halt_details, dict) and halt_details.get("halt_epoch") is not None:
                            try:
                                if _parse_epoch_value(halt_details["halt_epoch"]) != current_epoch:
                                    pipe.unwatch()
                                    return (
                                        "halted",
                                        None,
                                        f"Global halt state/epoch mismatch while approving action '{action_id}'",
                                    )
                            except ValueError:
                                pipe.unwatch()
                                return (
                                    "halted",
                                    None,
                                    f"Corrupt global halt state epoch while approving action '{action_id}'",
                                )
                    outcome, updated, detail = _apply_decision_transition(
                        raw,
                        action_id=action_id,
                        decision=decision,
                        actor=actor,
                        actor_meta=actor_meta,
                        channel=channel,
                        reason=reason,
                        instruction=instruction,
                        halt_epoch=current_epoch,
                    )
                    if outcome != "ok" or updated is None:
                        pipe.unwatch()
                        return outcome, updated, detail

                    pttl = pipe.pttl(action_key)
                    raw_to_save = json.dumps(updated)
                    pipe.multi()
                    if isinstance(pttl, int) and pttl > 0:
                        pipe.set(action_key, raw_to_save, px=pttl)
                        pipe.set(alias_key, raw_to_save, px=pttl)
                    else:
                        pipe.set(action_key, raw_to_save)
                        pipe.set(alias_key, raw_to_save)

                    if decision == "approved":
                        pipe.sadd(approved_set_key, action_id)
                    elif decision in ("denied", "steer", "cancelled"):
                        pipe.srem(approved_set_key, action_id)

                    pipe.execute()
                    return "ok", updated, ""
            except redis.WatchError:
                continue
        return "conflict", None, f"Concurrent decision conflict for action '{action_id}'"

    with _DECISION_LOCK:
        raw = redis_client.get(action_key)
        raw_halt = redis_client.get(GLOBAL_HALT_KEY)
        try:
            current_epoch = get_halt_epoch_sync(redis_client, strict=True)
        except PermissionError as exc:
            return "corrupt", None, str(exc)
        if decision == "approved":
            paused, halt_reason, unavail, halt_details = parse_global_halt_state(raw_halt)
            if paused or unavail:
                return (
                    "halted",
                    None,
                    f"Cannot approve action '{action_id}' while system is globally paused: {halt_reason}",
                )
            if isinstance(halt_details, dict) and halt_details.get("halt_epoch") is not None:
                try:
                    if _parse_epoch_value(halt_details["halt_epoch"]) != current_epoch:
                        return (
                            "halted",
                            None,
                            f"Global halt state/epoch mismatch while approving action '{action_id}'",
                        )
                except ValueError:
                    return (
                        "halted",
                        None,
                        f"Corrupt global halt state epoch while approving action '{action_id}'",
                    )
        outcome, updated, detail = _apply_decision_transition(
            raw,
            action_id=action_id,
            decision=decision,
            actor=actor,
            actor_meta=actor_meta,
            channel=channel,
            reason=reason,
            instruction=instruction,
            halt_epoch=current_epoch,
        )
        if outcome != "ok" or updated is None:
            return outcome, updated, detail

        raw_to_save = json.dumps(updated)
        _set_preserving_ttl_sync(redis_client, action_key, raw_to_save)
        _set_preserving_ttl_sync(redis_client, alias_key, raw_to_save, fallback_key=action_key)
        if decision == "approved" and hasattr(redis_client, "sadd"):
            redis_client.sadd(approved_set_key, action_id)
        elif decision in ("denied", "steer", "cancelled") and hasattr(redis_client, "srem"):
            redis_client.srem(approved_set_key, action_id)
        return "ok", updated, ""


def cancel_active_action_on_drop(
    redis_client: Any,
    incident_id: str,
    reason: str,
) -> None:
    """Cancel pending/approved action on incident drop without overriding denied actions."""
    if redis_client is None:
        return
    alias_key = f"incident:{incident_id}:action"
    approved_set_key = f"incident:{incident_id}:approved_actions"

    with _DECISION_LOCK:
        raw_act = redis_client.get(alias_key)
        if not raw_act:
            return
        if isinstance(raw_act, (bytes, bytearray)):
            raw_act = raw_act.decode("utf-8")
        try:
            act_data = json.loads(raw_act) if isinstance(raw_act, str) else dict(raw_act)
        except Exception:
            return
        if not isinstance(act_data, dict):
            return
        if act_data.get("status") not in ("pending", "approved"):
            return

        act_id = act_data.get("action_id")
        act_key = f"incident:{incident_id}:action:{act_id}" if act_id else None
        if act_key:
            raw_primary = redis_client.get(act_key)
            if raw_primary:
                if isinstance(raw_primary, (bytes, bytearray)):
                    raw_primary = raw_primary.decode("utf-8")
                try:
                    primary_data = json.loads(raw_primary) if isinstance(raw_primary, str) else dict(raw_primary)
                    if isinstance(primary_data, dict) and primary_data.get("status") not in ("pending", "approved"):
                        return
                    if isinstance(primary_data, dict):
                        act_data = primary_data
                except Exception:
                    pass

        act_data["status"] = "cancelled"
        act_data["cancelled_at"] = datetime.now(timezone.utc).isoformat()
        act_data["reason"] = f"Incident dropped: {reason}"
        saved = json.dumps(act_data)
        _set_preserving_ttl_sync(redis_client, alias_key, saved, fallback_key=act_key)
        if act_key:
            _set_preserving_ttl_sync(redis_client, act_key, saved, fallback_key=alias_key)
            if hasattr(redis_client, "srem"):
                redis_client.srem(approved_set_key, act_id)
