import asyncio
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import logging
import threading
from typing import Dict, List, Optional, Any, Set, Tuple
import uuid

import redis

from shared.config.schemas import IngestionConfig
from shared.ledger import append_ledger_entry, compute_entry_hash
from shared.ledger.writer import _extract_hash_from_raw
from shared.models.alerts import Alert, AlertGroup
from shared.models.enums import IncidentState, Severity
from shared.models.ledger import LedgerEntry
from services.api_server.incident_store import (
    build_incident_state,
    generate_incident_id,
    create_incident,
    get_incident,
)
from services.api_server.state_machine import load_machine
from services.api_server.topology.store import TopologyStore
from services.api_server.topology.query import get_adjacent_services, get_node

logger = logging.getLogger("aegis.ingestion.correlator")
_IDEM_LOCK = threading.Lock()
_RELEASE_IDEM_CLAIM_LUA = """
if redis.call("GET", KEYS[1]) == ARGV[1] then
  return redis.call("DEL", KEYS[1])
end
return 0
"""
_FINALIZE_IDEM_CLAIM_LUA = """
if redis.call("GET", KEYS[1]) == ARGV[1] then
  redis.call("SET", KEYS[1], ARGV[2], "EX", tonumber(ARGV[3]))
  return 1
end
return 0
"""
_RENEW_IDEM_CLAIM_LUA = """
if redis.call("GET", KEYS[1]) == ARGV[1] then
  return redis.call("EXPIRE", KEYS[1], tonumber(ARGV[2]))
end
return 0
"""
_TAKEOVER_PENDING_RESUME_LUA = """
if redis.call("GET", KEYS[1]) == ARGV[1] then
  redis.call("SET", KEYS[1], ARGV[2], "EX", tonumber(ARGV[3]))
  return 1
end
return 0
"""
_MARK_PENDING_RESUME_LUA = """
if redis.call("GET", KEYS[1]) == ARGV[1] then
  redis.call("SET", KEYS[1], ARGV[2], "EX", tonumber(ARGV[3]))
  return 1
end
return 0
"""
_MAX_RESOLVED_RETRIES = 16


class AlertCorrelator:
    """
    Ingestion & Correlation Engine.
    Deduplicates, flap-detects, groups by topology adjacency within time windows,
    assigns severities, and drives state machine transitions.
    """

    def __init__(
        self,
        redis_client: Any,
        config: IngestionConfig,
        topology_store: Optional[TopologyStore] = None,
        allowed_namespaces: Optional[List[str]] = None,
    ) -> None:
        self.redis = redis_client
        self.config = config
        self.topology_store = topology_store
        self.allowed_namespaces: Optional[List[str]] = (
            [str(ns).strip().lower() for ns in allowed_namespaces if str(ns).strip()]
            if isinstance(allowed_namespaces, list) and allowed_namespaces
            else None
        )

    def _map_severity(self, alert: Alert) -> Severity:
        """Map raw Alertmanager label severity to internal Severity enum."""
        raw_sev = str(alert.labels.get("severity", "")).lower().strip()
        if raw_sev in self.config.severity_map:
            sev_str = self.config.severity_map[raw_sev]
            try:
                return Severity(sev_str)
            except ValueError as exc:
                logger.warning("Invalid mapped severity '%s' for raw severity '%s': %s", sev_str, raw_sev, exc)
        if raw_sev.upper() in Severity.__members__:
            return Severity(raw_sev.upper())
        return Severity.P3

    def _compute_fingerprint(self, alert: Alert) -> str:
        """Get or compute a stable fingerprint string for an alert."""
        if alert.fingerprint:
            return alert.fingerprint
        key_str = f"{alert.alertname}:{alert.service}:{alert.namespace}"
        return hashlib.sha256(key_str.encode("utf-8")).hexdigest()[:16]

    def _check_flapping(self, fingerprint: str) -> bool:
        """
        Increment flap counter for fingerprint.
        Returns True if alert is flapping (> flap_threshold within flap_window_seconds).
        """
        key = f"flap:count:{fingerprint}"
        count = self.redis.incr(key)
        if count == 1:
            self.redis.expire(key, self.config.flap_window_seconds)
        return count > self.config.flap_threshold

    def get_alert_group(self, incident_id: str) -> Optional[AlertGroup]:
        """Fetch AlertGroup for an incident from Redis."""
        raw = self.redis.get(f"incident:{incident_id}:alert_group")
        if not raw:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        try:
            return AlertGroup.model_validate_json(raw)
        except Exception as e:
            logger.error(f"Failed to deserialise AlertGroup for {incident_id}: {e}")
            return None

    def save_alert_group(self, incident_id: str, group: AlertGroup) -> None:
        """Persist AlertGroup for an incident to Redis."""
        self.redis.set(f"incident:{incident_id}:alert_group", group.model_dump_json())

    def _is_real_redis(self) -> bool:
        return (
            getattr(self.redis, "connection_pool", None) is not None
            and type(self.redis).__module__.startswith("redis.")
        )

    def _read_idempotency_value(self, idem_key: str) -> Optional[str]:
        raw = self.redis.get(idem_key)
        if raw is None:
            return None
        if isinstance(raw, (bytes, bytearray)):
            return raw.decode("utf-8")
        return str(raw)

    def _existing_incident_from_idem(self, idem_key: Optional[str]) -> Optional[str]:
        if not idem_key:
            return None
        val = self._read_idempotency_value(idem_key)
        if not val or val.startswith(("in_progress:", "pending_workflow:", "pending_resume:")):
            return None
        return val

    def _owns_idempotency_claim(self, idem_key: Optional[str], claim_token: Optional[str]) -> bool:
        if not idem_key or not claim_token:
            return True
        return self._read_idempotency_value(idem_key) == claim_token

    def _set_key_with_ttl(self, key: str, value: str, ttl_seconds: int) -> None:
        try:
            self.redis.set(key, value, ex=ttl_seconds)
        except TypeError:
            self.redis.set(key, value)
            if hasattr(self.redis, "expire"):
                self.redis.expire(key, ttl_seconds)

    def _persist_correlation_keys(
        self,
        incident_id: str,
        group: AlertGroup,
        fingerprint: str,
        ns_key: Optional[str],
        idem_key: Optional[str] = None,
        claim_token: Optional[str] = None,
        incident_state_data: Optional[Dict[str, Any]] = None,
        recurrence_update: Optional[Tuple[str, str, int]] = None,
        set_fp: bool = True,
        idem_value: Optional[str] = None,
        idem_ttl: Optional[int] = None,
    ) -> bool:
        """Atomically persist related correlation keys, guarded by claim ownership."""
        state_key = f"incident:{incident_id}:state"
        group_key = f"incident:{incident_id}:alert_group"
        group_json = group.model_dump_json()
        fp_key = f"incident:fingerprints:{fingerprint}"
        target_idem_val = idem_value if idem_value is not None else incident_id
        target_idem_ttl = idem_ttl if idem_ttl is not None else self.config.fingerprint_ttl_seconds

        def _queue_pipe_writes(pipe: Any) -> None:
            if incident_state_data is not None:
                pipe.set(state_key, json.dumps(incident_state_data))
            if recurrence_update is not None:
                rec_key, rec_json, rec_ttl = recurrence_update
                pipe.set(rec_key, rec_json)
                pipe.expire(rec_key, rec_ttl)
            pipe.set(group_key, group_json)
            if set_fp:
                pipe.set(fp_key, incident_id)
            pipe.expire(fp_key, self.config.fingerprint_ttl_seconds)
            if ns_key:
                pipe.sadd(ns_key, incident_id)
                pipe.expire(ns_key, self.config.correlation_window_seconds * 2)

        if self._is_real_redis():
            if idem_key and claim_token:
                with self.redis.pipeline() as pipe:
                    try:
                        pipe.watch(idem_key)
                        cur_raw = pipe.get(idem_key)
                        if isinstance(cur_raw, (bytes, bytearray)):
                            cur_raw = cur_raw.decode("utf-8")
                        if cur_raw != claim_token:
                            pipe.unwatch()
                            logger.warning(
                                "Lost idempotency claim ownership for %s before persisting correlation keys",
                                idem_key,
                            )
                            return False
                        pipe.multi()
                        _queue_pipe_writes(pipe)
                        pipe.set(idem_key, target_idem_val, ex=target_idem_ttl)
                        pipe.execute()
                        return True
                    except redis.WatchError:
                        logger.warning(
                            "Idempotency claim %s changed concurrently before persisting correlation keys",
                            idem_key,
                        )
                        return False

            with self.redis.pipeline(transaction=True) as pipe:
                _queue_pipe_writes(pipe)
                if idem_key:
                    pipe.set(idem_key, target_idem_val)
                    pipe.expire(idem_key, target_idem_ttl)
                pipe.execute()
            return True

        with _IDEM_LOCK:
            if idem_key and claim_token:
                cur = self._read_idempotency_value(idem_key)
                if cur != claim_token:
                    logger.warning(
                        "Lost idempotency claim ownership for %s before persisting correlation keys",
                        idem_key,
                    )
                    return False

            if incident_state_data is not None:
                self.redis.set(state_key, json.dumps(incident_state_data))
            if recurrence_update is not None:
                rec_key, rec_json, rec_ttl = recurrence_update
                self.redis.set(rec_key, rec_json)
                if hasattr(self.redis, "expire"):
                    self.redis.expire(rec_key, rec_ttl)
            self.redis.set(group_key, group_json)
            if set_fp:
                self.redis.set(fp_key, incident_id)
            if hasattr(self.redis, "expire"):
                self.redis.expire(fp_key, self.config.fingerprint_ttl_seconds)
            if ns_key:
                self.redis.sadd(ns_key, incident_id)
                if hasattr(self.redis, "expire"):
                    self.redis.expire(ns_key, self.config.correlation_window_seconds * 2)
            if idem_key:
                self._set_key_with_ttl(idem_key, target_idem_val, target_idem_ttl)
            return True

    def _persist_resolved_signal(
        self,
        incident_id: str,
        entry: LedgerEntry,
        sig_payload: str,
        idem_key: Optional[str] = None,
        claim_token: Optional[str] = None,
    ) -> bool:
        """Atomically persist resolved-signal ledger entry, signal payload, and idempotency finalization."""
        if self._is_real_redis():
            ledger_key = f"incident:{incident_id}:ledger"
            sig_key = f"incident:{incident_id}:resolved_signals"
            for _attempt in range(_MAX_RESOLVED_RETRIES):
                try:
                    with self.redis.pipeline() as pipe:
                        watch_keys = [ledger_key]
                        if idem_key and claim_token:
                            watch_keys.append(idem_key)
                        pipe.watch(*watch_keys)
                        if idem_key and claim_token:
                            cur_raw = pipe.get(idem_key)
                            if isinstance(cur_raw, (bytes, bytearray)):
                                cur_raw = cur_raw.decode("utf-8")
                            if cur_raw != claim_token:
                                pipe.unwatch()
                                logger.warning(
                                    "Lost idempotency claim ownership for %s before persisting resolved signal",
                                    idem_key,
                                )
                                return False
                        raw_tail = pipe.lindex(ledger_key, -1)
                        prev_hash = _extract_hash_from_raw(raw_tail)
                        entry.prev_hash = prev_hash
                        entry.entry_hash = compute_entry_hash(entry, prev_hash)
                        entry_json = entry.model_dump_json()
                        pipe.multi()
                        pipe.rpush(ledger_key, entry_json)
                        pipe.rpush(sig_key, sig_payload)
                        if idem_key:
                            pipe.set(idem_key, incident_id, ex=self.config.fingerprint_ttl_seconds)
                        pipe.execute()
                        return True
                except redis.WatchError:
                    continue
            raise RuntimeError(f"Failed to persist resolved signal for {incident_id} due to concurrent updates")

        with _IDEM_LOCK:
            if idem_key and claim_token and self._read_idempotency_value(idem_key) != claim_token:
                logger.warning(
                    "Lost idempotency claim ownership for %s before persisting resolved signal",
                    idem_key,
                )
                return False
            append_ledger_entry(self.redis, incident_id, entry)
            if hasattr(self.redis, "rpush"):
                self.redis.rpush(f"incident:{incident_id}:resolved_signals", sig_payload)
            if idem_key:
                self._set_key_with_ttl(idem_key, incident_id, self.config.fingerprint_ttl_seconds)
            return True

    def _collect_open_namespace_incidents(self, namespace: str, ns_key: str) -> Set[str]:
        """Load active candidate IDs and recover any open incidents in Redis missing from active:namespace."""
        active_candidates: Set[str] = set()

        raw_candidates = self.redis.smembers(ns_key)
        if raw_candidates:
            for item in raw_candidates:
                if isinstance(item, bytes):
                    item = item.decode("utf-8")
                active_candidates.add(item)

        try:
            for raw_key in self.redis.scan_iter("incident:*"):
                key = raw_key.decode("utf-8") if isinstance(raw_key, bytes) else str(raw_key)
                if not key.endswith(":state"):
                    continue
                cand_id = key[len("incident:"):-len(":state")]
                if not cand_id or cand_id in active_candidates:
                    continue
                cand_inc = get_incident(self.redis, cand_id)
                if not cand_inc or cand_inc.get("state") == "CLOSED":
                    continue
                cand_ns = cand_inc.get("affected_namespace")
                if not cand_ns:
                    cand_group = self.get_alert_group(cand_id)
                    cand_ns = cand_group.affected_namespace if cand_group else None
                if cand_ns == namespace:
                    active_candidates.add(cand_id)
                    self.redis.sadd(ns_key, cand_id)
        except Exception as exc:
            logger.debug("Open incident scan failed for namespace %s: %s", namespace, exc)

        return active_candidates

    def _prepare_recurrence_update(
        self,
        alert: Alert,
        incident_id: str,
        now: datetime,
    ) -> Tuple[bool, int, List[Dict[str, Any]], Tuple[str, str, int]]:
        """Compute recurrence state and pending Redis write without mutating Redis yet."""
        window_seconds = max(1, int(getattr(self.config, "recurrence_window_seconds", 900)))
        threshold = max(2, int(getattr(self.config, "recurrence_threshold", 3)))
        rec_key = f"recurrence:history:{alert.namespace}:{alert.service}:{alert.alertname}"
        now_ts = now.timestamp()

        history: List[Dict[str, Any]] = []
        raw_hist = self.redis.get(rec_key)
        if raw_hist:
            if isinstance(raw_hist, bytes):
                raw_hist = raw_hist.decode("utf-8")
            try:
                parsed = json.loads(raw_hist)
                if isinstance(parsed, list):
                    history = parsed
            except Exception:
                history = []

        # Prune stale history outside recurrence_window_seconds & store bounded causal metadata
        allowed_fields = (
            "incident_id", "timestamp", "alertname", "service",
            "state", "outcome", "hypothesis", "last_action_tool", "action_rationale",
        )
        fresh_history: List[Dict[str, Any]] = []
        for entry in history:
            if not isinstance(entry, dict):
                continue
            try:
                ts = float(entry.get("timestamp", 0.0))
            except (TypeError, ValueError):
                continue
            if (now_ts - ts) <= window_seconds:
                sanitized = {k: entry[k] for k in allowed_fields if k in entry}
                prev_id = sanitized.get("incident_id")
                if prev_id and prev_id != incident_id:
                    prev_inc = get_incident(self.redis, str(prev_id))
                    if prev_inc and prev_inc.get("state"):
                        sanitized["state"] = prev_inc["state"]
                    if "hypothesis" not in sanitized:
                        try:
                            raw_ctx = self.redis.get(f"incident:{prev_id}:context")
                            if raw_ctx:
                                if isinstance(raw_ctx, bytes):
                                    raw_ctx = raw_ctx.decode("utf-8")
                                ctx_obj = json.loads(raw_ctx)
                                hyp_val = str(ctx_obj.get("primary_hypothesis") or "").strip()
                                if hyp_val:
                                    sanitized["hypothesis"] = hyp_val
                        except Exception:
                            pass
                    if "last_action_tool" not in sanitized or "action_rationale" not in sanitized:
                        try:
                            raw_prop = self.redis.get(f"incident:{prev_id}:proposal")
                            if raw_prop:
                                if isinstance(raw_prop, bytes):
                                    raw_prop = raw_prop.decode("utf-8")
                                prop_obj = json.loads(raw_prop)
                                acts = prop_obj.get("actions") or []
                                if acts and isinstance(acts[0], dict):
                                    if "last_action_tool" not in sanitized and acts[0].get("tool_name"):
                                        sanitized["last_action_tool"] = str(acts[0]["tool_name"])
                                    if "action_rationale" not in sanitized and acts[0].get("rationale"):
                                        sanitized["action_rationale"] = str(acts[0]["rationale"])
                        except Exception:
                            pass
                if "hypothesis" in sanitized:
                    sanitized["hypothesis"] = str(sanitized["hypothesis"])
                if "action_rationale" in sanitized:
                    sanitized["action_rationale"] = str(sanitized["action_rationale"])
                fresh_history.append(sanitized)

        prior_within_window = [dict(e) for e in fresh_history if e.get("incident_id") != incident_id]

        fresh_history.append({
            "incident_id": incident_id,
            "timestamp": now_ts,
            "alertname": alert.alertname,
            "service": alert.service,
            "state": "NEW",
        })

        recurrence_count = len(fresh_history)
        is_chronic = recurrence_count >= threshold
        return is_chronic, recurrence_count, prior_within_window[-3:], (
            rec_key,
            json.dumps(fresh_history),
            window_seconds,
        )

    def _record_and_check_recurrence(
        self,
        alert: Alert,
        incident_id: str,
        now: datetime,
    ) -> Tuple[bool, int, List[Dict[str, Any]]]:
        """Track recurring incidents within recurrence_window_seconds, pruning stale entries."""
        is_chronic, recurrence_count, prior_within_window, (rec_key, rec_json, window_seconds) = (
            self._prepare_recurrence_update(alert, incident_id, now)
        )
        self.redis.set(rec_key, rec_json)
        self.redis.expire(rec_key, window_seconds)
        return is_chronic, recurrence_count, prior_within_window

    def _claim_idempotency(
        self,
        idem_key: str,
        claim_token: str,
        claim_ttl: int = 120,
    ) -> Tuple[bool, Optional[str]]:
        """Atomically claim an event_id before correlation, returning (claimed, existing_incident_id)."""
        store = getattr(self.redis, "store", None)
        is_real = (
            getattr(self.redis, "connection_pool", None) is not None
            and type(self.redis).__module__.startswith("redis.")
        )
        if not is_real and isinstance(store, dict):
            with _IDEM_LOCK:
                claimed = self.redis.set(idem_key, claim_token, nx=True, ex=claim_ttl)
                if claimed:
                    return True, None
                existing = self.redis.get(idem_key)
                if isinstance(existing, (bytes, bytearray)):
                    existing = existing.decode("utf-8")
                if not existing or str(existing).startswith(("in_progress:", "pending_workflow:", "pending_resume:")):
                    return False, None
                return False, str(existing)

        claimed = self.redis.set(idem_key, claim_token, nx=True, ex=claim_ttl)
        if claimed:
            return True, None
        existing = self.redis.get(idem_key)
        if isinstance(existing, (bytes, bytearray)):
            existing = existing.decode("utf-8")
        if not existing or str(existing).startswith(("in_progress:", "pending_workflow:", "pending_resume:")):
            return False, None
        return False, str(existing)

    def _claim_or_resume_idempotency(
        self,
        idem_key: str,
        claim_token: str,
        claim_ttl: int = 120,
    ) -> Tuple[bool, Optional[str], Optional[str], str]:
        """Claim a fresh event or atomically resume an incident left in pending_resume state."""
        claimed, existing_inc = self._claim_idempotency(idem_key, claim_token, claim_ttl=claim_ttl)
        if claimed:
            return True, None, None, claim_token
        if existing_inc is not None:
            return False, existing_inc, None, claim_token

        val = self._read_idempotency_value(idem_key)
        if val and val.startswith("pending_resume:"):
            resume_inc_id = val[len("pending_resume:"):]
            resume_token = f"pending_workflow:{resume_inc_id}:{uuid.uuid4().hex}"
            if self._is_real_redis() and callable(getattr(self.redis, "eval", None)):
                took_over = bool(
                    self.redis.eval(_TAKEOVER_PENDING_RESUME_LUA, 1, idem_key, val, resume_token, claim_ttl)
                )
            else:
                with _IDEM_LOCK:
                    if self._read_idempotency_value(idem_key) == val:
                        self._set_key_with_ttl(idem_key, resume_token, claim_ttl)
                        took_over = True
                    else:
                        took_over = False
            if took_over:
                return True, None, resume_inc_id, resume_token
        return False, self._existing_incident_from_idem(idem_key), None, claim_token

    def _mark_pending_resume(
        self,
        idem_key: Optional[str],
        pending_token: Optional[str],
        incident_id: str,
    ) -> None:
        """Transition an owned pending_workflow token to pending_resume:<incident_id> on failure."""
        if not idem_key or not pending_token:
            return
        resume_val = f"pending_resume:{incident_id}"
        ttl = self.config.fingerprint_ttl_seconds
        if self._is_real_redis() and callable(getattr(self.redis, "eval", None)):
            self.redis.eval(_MARK_PENDING_RESUME_LUA, 1, idem_key, pending_token, resume_val, ttl)
            return
        with _IDEM_LOCK:
            if self._read_idempotency_value(idem_key) == pending_token:
                self._set_key_with_ttl(idem_key, resume_val, ttl)

    def _renew_idempotency_claim(
        self,
        idem_key: Optional[str],
        claim_token: Optional[str],
        claim_ttl: int = 120,
    ) -> bool:
        """Renew TTL for an in-progress idempotency claim only if owned by claim_token."""
        if not idem_key or not claim_token:
            return False
        if self._is_real_redis() and callable(getattr(self.redis, "eval", None)):
            res = self.redis.eval(_RENEW_IDEM_CLAIM_LUA, 1, idem_key, claim_token, claim_ttl)
            return bool(res)
        with _IDEM_LOCK:
            if self._read_idempotency_value(idem_key) != claim_token:
                return False
            if hasattr(self.redis, "expire"):
                self.redis.expire(idem_key, claim_ttl)
            return True

    def _finalize_idempotency(
        self,
        idem_key: Optional[str],
        incident_id: str,
        claim_token: Optional[str] = None,
    ) -> bool:
        """Finalize an idempotency key with incident_id only if still owned by claim_token."""
        if not idem_key:
            return True
        ttl = self.config.fingerprint_ttl_seconds
        if not claim_token:
            self._set_key_with_ttl(idem_key, incident_id, ttl)
            return True
        if self._is_real_redis() and callable(getattr(self.redis, "eval", None)):
            res = self.redis.eval(_FINALIZE_IDEM_CLAIM_LUA, 1, idem_key, claim_token, incident_id, ttl)
            if not res:
                logger.warning("Lost idempotency claim ownership for %s before finalizing %s", idem_key, incident_id)
                return False
            return True
        with _IDEM_LOCK:
            if self._read_idempotency_value(idem_key) != claim_token:
                logger.warning("Lost idempotency claim ownership for %s before finalizing %s", idem_key, incident_id)
                return False
            self._set_key_with_ttl(idem_key, incident_id, ttl)
            return True

    def _release_idempotency_claim(self, idem_key: Optional[str], claim_token: Optional[str]) -> None:
        """Release an in-progress idempotency claim only if owned by claim_token."""
        if not idem_key or not claim_token:
            return
        if self._is_real_redis() and callable(getattr(self.redis, "eval", None)):
            self.redis.eval(_RELEASE_IDEM_CLAIM_LUA, 1, idem_key, claim_token)
            return
        with _IDEM_LOCK:
            cur = self._read_idempotency_value(idem_key)
            if cur == claim_token and hasattr(self.redis, "delete"):
                self.redis.delete(idem_key)

    async def process(
        self,
        raw_payload: Dict[str, Any],
        ingest_meta: Optional[Dict[str, Any]] = None,
        event_id: Optional[str] = None,
        claim_ttl: int = 120,
    ) -> Optional[str]:
        """
        Process a raw Alertmanager webhook payload.
        Returns incident_id if processed/merged, or None if suppressed due to flapping.
        """
        idem_key = f"alert:idempotency:{event_id}" if event_id else None
        claim_token: Optional[str] = None
        resume_incident_id: Optional[str] = None
        if idem_key:
            initial_token = f"in_progress:{uuid.uuid4().hex}"
            claimed, existing_inc, resume_incident_id, claim_token = self._claim_or_resume_idempotency(
                idem_key,
                initial_token,
                claim_ttl=claim_ttl,
            )
            if not claimed:
                if existing_inc is not None:
                    return existing_inc
                cur = self._read_idempotency_value(idem_key)
                if cur and cur.startswith("pending_workflow:"):
                    for _ in range(50):
                        await asyncio.sleep(0.02)
                        cur = self._read_idempotency_value(idem_key)
                        if not cur:
                            return None
                        if not cur.startswith(("in_progress:", "pending_workflow:", "pending_resume:")):
                            return cur
                        if cur.startswith("pending_resume:"):
                            claimed, existing_inc, resume_incident_id, claim_token = self._claim_or_resume_idempotency(
                                idem_key,
                                initial_token,
                                claim_ttl=claim_ttl,
                            )
                            if claimed:
                                break
                            return existing_inc
                if not claimed:
                    return None

        active_claim: List[Optional[str]] = [claim_token]
        renewal_task: Optional[asyncio.Task[None]] = None
        if idem_key and active_claim[0]:
            async def _renew_loop() -> None:
                interval = max(0.05, float(claim_ttl) / 3.0)
                while True:
                    await asyncio.sleep(interval)
                    cur_tok = active_claim[0]
                    if not cur_tok:
                        return
                    renewed = await asyncio.to_thread(
                        self._renew_idempotency_claim,
                        idem_key,
                        cur_tok,
                        claim_ttl,
                    )
                    if not renewed:
                        if active_claim[0] != cur_tok:
                            continue
                        return

            renewal_task = asyncio.create_task(_renew_loop())

        try:
            if resume_incident_id:
                alert_group = self.get_alert_group(resume_incident_id)
                if alert_group is not None:
                    return await self._complete_new_incident_workflow(
                        incident_id=resume_incident_id,
                        alert_group=alert_group,
                        first_alert=alert_group.primary_alert,
                        severity=alert_group.severity,
                        ingest_meta=ingest_meta,
                        idem_key=idem_key,
                        claim_token=active_claim[0],
                    )
            return await self._process_claimed(
                raw_payload=raw_payload,
                ingest_meta=ingest_meta,
                idem_key=idem_key,
                claim_token=active_claim[0],
                claim_ttl=claim_ttl,
                active_claim=active_claim,
            )
        except Exception:
            if renewal_task is not None:
                renewal_task.cancel()
                try:
                    await renewal_task
                except asyncio.CancelledError:
                    pass
            cur_tok = active_claim[0]
            if cur_tok and cur_tok.startswith("pending_workflow:"):
                parts = cur_tok.split(":", 2)
                if len(parts) >= 2 and parts[1]:
                    self._mark_pending_resume(idem_key, cur_tok, parts[1])
                else:
                    self._release_idempotency_claim(idem_key, cur_tok)
            else:
                self._release_idempotency_claim(idem_key, cur_tok)
            raise
        finally:
            if renewal_task is not None and not renewal_task.done():
                renewal_task.cancel()
                try:
                    await renewal_task
                except asyncio.CancelledError:
                    pass

    async def _process_claimed(
        self,
        raw_payload: Dict[str, Any],
        ingest_meta: Optional[Dict[str, Any]],
        idem_key: Optional[str],
        claim_token: Optional[str],
        claim_ttl: int = 120,
        active_claim: Optional[List[Optional[str]]] = None,
    ) -> Optional[str]:
        alerts_data = raw_payload.get("alerts", [])
        if not alerts_data:
            logger.warning("Received empty alerts payload")
            self._release_idempotency_claim(idem_key, claim_token)
            return None

        parsed_alerts = [Alert.model_validate(a) for a in alerts_data]
        firing_alerts = [a for a in parsed_alerts if str(a.status).lower() != "resolved"]
        if not firing_alerts:
            # Never create a new incident from resolved-only Alertmanager webhooks,
            # but record the recovery signal on any matching open incident.
            for resolved_alert in parsed_alerts:
                fp = self._compute_fingerprint(resolved_alert)
                existing_inc_id = self.redis.get(f"incident:fingerprints:{fp}")
                if existing_inc_id:
                    if isinstance(existing_inc_id, bytes):
                        existing_inc_id = existing_inc_id.decode("utf-8")
                    inc = get_incident(self.redis, existing_inc_id)
                    if inc and inc.get("state") != "CLOSED":
                        if not self._owns_idempotency_claim(idem_key, claim_token):
                            return self._existing_incident_from_idem(idem_key)
                        logger.info(
                            "Received resolved alert %s for open incident %s",
                            fp,
                            existing_inc_id,
                        )
                        try:
                            curr_state = IncidentState(str(inc.get("state") or "MONITORING"))
                        except ValueError:
                            curr_state = IncidentState.MONITORING
                        entry = LedgerEntry(
                            entry_id=f"led-res-{uuid.uuid4().hex[:8]}",
                            incident_id=existing_inc_id,
                            state=curr_state,
                            event_type="alert_resolved_signal",
                            source="correlator",
                            details={
                                "fingerprint": fp,
                                "alertname": resolved_alert.alertname,
                                "service": resolved_alert.service,
                                "namespace": resolved_alert.namespace,
                            },
                        )
                        sig_payload = json.dumps({
                            "fingerprint": fp,
                            "alertname": resolved_alert.alertname,
                            "service": resolved_alert.service,
                            "namespace": resolved_alert.namespace,
                            "received_at": datetime.now(timezone.utc).isoformat(),
                        })
                        if self._is_real_redis():
                            committed = await asyncio.to_thread(
                                self._persist_resolved_signal,
                                existing_inc_id,
                                entry,
                                sig_payload,
                                idem_key,
                                claim_token,
                            )
                        else:
                            committed = self._persist_resolved_signal(
                                existing_inc_id,
                                entry,
                                sig_payload,
                                idem_key=idem_key,
                                claim_token=claim_token,
                            )
                        if not committed:
                            return self._existing_incident_from_idem(idem_key)
                        return existing_inc_id
            logger.info("Ignoring resolved-only alert payload with no open incident")
            self._release_idempotency_claim(idem_key, claim_token)
            return None

        if self.allowed_namespaces:
            from shared.audit.tracker import record_dropped_alert_async
            allowed_set = set(self.allowed_namespaces)
            in_scope: List[Alert] = []
            for alert_item in firing_alerts:
                if alert_item.namespace.strip().lower() in allowed_set:
                    in_scope.append(alert_item)
                else:
                    await record_dropped_alert_async(
                        self.redis,
                        alertname=alert_item.alertname,
                        service=alert_item.service,
                        namespace=alert_item.namespace,
                        allowed_namespaces=self.allowed_namespaces,
                        fingerprint=alert_item.fingerprint or "",
                        ingested_by=(ingest_meta or {}).get("ingested_by", ""),
                        key_id=(ingest_meta or {}).get("ingested_key_id", ""),
                        reason="namespace_not_monitored",
                    )
            firing_alerts = in_scope
            if not firing_alerts:
                self._release_idempotency_claim(idem_key, claim_token)
                return None

        first_alert = firing_alerts[0]
        additional_alerts = firing_alerts[1:]
        fingerprint = self._compute_fingerprint(first_alert)
        severity = self._map_severity(first_alert)

        # 1. Flap detection
        if self._check_flapping(fingerprint):
            logger.warning(
                f"Alert {fingerprint} for {first_alert.service} is flapping. Suppressing incident cycle."
            )
            existing_inc_id = self.redis.get(f"incident:fingerprints:{fingerprint}")
            if existing_inc_id:
                if isinstance(existing_inc_id, bytes):
                    existing_inc_id = existing_inc_id.decode("utf-8")
                grp = self.get_alert_group(existing_inc_id)
                if grp:
                    grp.flapping = True
                    self.save_alert_group(existing_inc_id, grp)
            self._release_idempotency_claim(idem_key, claim_token)
            return None

        # 2. Deduplication check (ignore closed/escalated/reporting incidents so re-alerts open fresh incidents)
        existing_inc_id = self.redis.get(f"incident:fingerprints:{fingerprint}")
        if existing_inc_id:
            if isinstance(existing_inc_id, bytes):
                existing_inc_id = existing_inc_id.decode("utf-8")
            grp = self.get_alert_group(existing_inc_id)
            inc = get_incident(self.redis, existing_inc_id)
            inc_state = str(inc.get("state") or "") if inc else ""
            if grp and inc and inc_state not in ("CLOSED", "ESCALATED", "REPORTING"):
                if not self._owns_idempotency_claim(idem_key, claim_token):
                    return self._existing_incident_from_idem(idem_key)
                known = {a.fingerprint or self._compute_fingerprint(a) for a in [grp.primary_alert, *grp.related_alerts]}
                for a in [first_alert, *additional_alerts]:
                    if (a.fingerprint or self._compute_fingerprint(a)) not in known:
                        grp.related_alerts.append(a)
                if fingerprint not in grp.fingerprints:
                    grp.fingerprints.append(fingerprint)
                pending_token: Optional[str] = None
                if inc_state in ("NEW", "GROUPING") and idem_key and claim_token:
                    pending_token = f"pending_workflow:{existing_inc_id}:{uuid.uuid4().hex}"
                if not self._persist_correlation_keys(
                    existing_inc_id,
                    grp,
                    fingerprint,
                    ns_key=None,
                    idem_key=idem_key,
                    claim_token=claim_token,
                    set_fp=False,
                    idem_value=pending_token,
                    idem_ttl=claim_ttl if pending_token else None,
                ):
                    return self._existing_incident_from_idem(idem_key)
                if inc_state in ("NEW", "GROUPING"):
                    if pending_token and active_claim is not None:
                        active_claim[0] = pending_token
                    res = await self._complete_new_incident_workflow(
                        incident_id=existing_inc_id,
                        alert_group=grp,
                        first_alert=grp.primary_alert,
                        severity=grp.severity,
                        ingest_meta=ingest_meta,
                        idem_key=idem_key,
                        claim_token=pending_token or claim_token,
                    )
                    if res is not None:
                        return res
                    return self._existing_incident_from_idem(idem_key)
                logger.info(f"Deduplicated alert {fingerprint} into existing incident {existing_inc_id}")
                return existing_inc_id

        # 3. Origin-anchored correlation within fixed window + awaiting/mutation handling
        namespace = first_alert.namespace
        ns_key = f"active:namespace:{namespace}"
        active_candidates = self._collect_open_namespace_incidents(namespace, ns_key)

        now = datetime.now(timezone.utc)
        matched_incident_id: Optional[str] = None
        mutation_delta_msg: Optional[str] = None
        matched_state: str = ""
        max_hops = max(1, int(getattr(self.config, "topology_max_hops", 2)))
        curr_service = first_alert.service
        curr_adj = (
            get_adjacent_services(self.topology_store, curr_service, max_hops=max_hops)
            if self.topology_store
            else frozenset()
        )
        cascade_states = ("", "NEW", "GROUPING", "TRIAGE", "MERGING", "REMEDIATION")
        hold_states = ("AWAITING_APPROVAL", "REMEDIATION", "EXECUTING", "MONITORING", "STANDBY")

        for cand_id in sorted(active_candidates):
            cand_inc = get_incident(self.redis, cand_id)
            cand_state = str(cand_inc.get("state") or "") if cand_inc else ""
            if not cand_inc or cand_state in ("CLOSED", "ESCALATED", "REPORTING"):
                self.redis.srem(ns_key, cand_id)
                continue

            cand_group = self.get_alert_group(cand_id)
            if not cand_group:
                self.redis.srem(ns_key, cand_id)
                continue

            # Fixed window measured from incident creation time (never reset on merge)
            age = (now - cand_group.created_at).total_seconds()
            origin_service = cand_group.affected_service or cand_group.primary_alert.service
            cand_known_services = {origin_service} | {
                a.service
                for a in [cand_group.primary_alert, *cand_group.related_alerts]
                if a.service
            }
            cand_alertnames = {
                a.alertname
                for a in [cand_group.primary_alert, *cand_group.related_alerts]
                if a.alertname
            }

            if age <= self.config.correlation_window_seconds and cand_state in cascade_states:
                # 2-hop topology matching anchored strictly on origin_service to prevent transitive creep
                if curr_service == origin_service:
                    matched_incident_id = cand_id
                    matched_state = cand_state
                    break

                if self.topology_store:
                    origin_adj = get_adjacent_services(self.topology_store, origin_service, max_hops=max_hops)
                    if (
                        origin_service in curr_adj
                        or f"{origin_service}.{namespace}" in curr_adj
                        or curr_service in origin_adj
                        or f"{curr_service}.{namespace}" in origin_adj
                    ):
                        matched_incident_id = cand_id
                        matched_state = cand_state
                        break

            # Past fixed 180s window OR waiting on approval/execution/monitoring
            if cand_state in hold_states:
                if curr_service in cand_known_services and first_alert.alertname in cand_alertnames:
                    matched_incident_id = cand_id
                    matched_state = cand_state
                    break

                if (
                    curr_service == origin_service
                    and first_alert.alertname not in cand_alertnames
                    and cand_state in ("AWAITING_APPROVAL", "REMEDIATION")
                ):
                    matched_incident_id = cand_id
                    matched_state = cand_state
                    mutation_delta_msg = (
                        f"Alert signature on origin service '{origin_service}' mutated from "
                        f"{sorted(cand_alertnames)} to '{first_alert.alertname}' while in state {cand_state}."
                    )
                    break

            if age > self.config.correlation_window_seconds * 2 and cand_state not in ("AWAITING_APPROVAL", "EXECUTING", "MONITORING", "STANDBY"):
                self.redis.srem(ns_key, cand_id)

        if matched_incident_id:
            # Group into matched active incident without resetting created_at
            matched_group = self.get_alert_group(matched_incident_id)
            if matched_group:
                matched_group.related_alerts.append(first_alert)
                matched_group.related_alerts.extend(additional_alerts)
                if fingerprint not in matched_group.fingerprints:
                    matched_group.fingerprints.append(fingerprint)

                # Escalate severity if incoming is higher priority (P1 > P2 > P3)
                sev_order = {"P1": 1, "P2": 2, "P3": 3}
                if sev_order.get(severity.value, 3) < sev_order.get(matched_group.severity.value, 3):
                    matched_group.severity = severity

                if not self._persist_correlation_keys(
                    matched_incident_id,
                    matched_group,
                    fingerprint,
                    ns_key,
                    idem_key=idem_key,
                    claim_token=claim_token,
                ):
                    return self._existing_incident_from_idem(idem_key)

                if mutation_delta_msg:
                    self.redis.set(f"incident:{matched_incident_id}:mutation_delta", mutation_delta_msg)
                    logger.warning("Incident %s mutation detected by correlator: %s", matched_incident_id, mutation_delta_msg)
                    if matched_state == "AWAITING_APPROVAL":
                        try:
                            m_inc = load_machine(matched_incident_id, self.redis)
                            if m_inc.state == "AWAITING_APPROVAL":
                                await m_inc.trigger(
                                    "steer",
                                    "correlator",
                                    {"mutation_delta": mutation_delta_msg, "new_alertname": first_alert.alertname},
                                )
                        except Exception as steer_exc:
                            logger.warning(
                                "Failed to trigger mutation re-plan on %s: %s",
                                matched_incident_id,
                                steer_exc,
                            )

                logger.info(
                    f"Correlated alert {fingerprint} ({first_alert.service}) into incident {matched_incident_id}"
                )
                return matched_incident_id

        # 4. Correlation Miss -> Create new incident
        # Check if service is known in topology
        correlation_warning = False
        if self.topology_store:
            node = get_node(self.topology_store, first_alert.service)
            if node is None:
                correlation_warning = True

        all_fps = [fingerprint]
        for a in additional_alerts:
            fp = self._compute_fingerprint(a)
            if fp not in all_fps:
                all_fps.append(fp)

        if not self._owns_idempotency_claim(idem_key, claim_token):
            logger.warning("Lost idempotency claim ownership for %s before creating incident", idem_key)
            return self._existing_incident_from_idem(idem_key)

        incident_id = generate_incident_id(self.redis)
        is_chronic, rec_count, recent_recs, recurrence_update = self._prepare_recurrence_update(
            first_alert,
            incident_id,
            now,
        )

        alert_group = AlertGroup(
            group_id=raw_payload.get("groupKey", f"group-{fingerprint}"),
            primary_alert=first_alert,
            related_alerts=additional_alerts,
            severity=severity,
            affected_service=first_alert.service,
            affected_namespace=first_alert.namespace,
            flapping=False,
            correlation_warning=correlation_warning,
            chronic_recurrence=is_chronic,
            recurrence_count=rec_count,
            recent_recurrences=recent_recs,
            fingerprints=all_fps,
            ingested_by=(ingest_meta or {}).get("ingested_by"),
            ingested_key_id=(ingest_meta or {}).get("ingested_key_id"),
            ingested_entity_type=(ingest_meta or {}).get("ingested_entity_type"),
        )

        incident_state_data = build_incident_state(incident_id, alert_group)
        pending_token: Optional[str] = None
        if idem_key and claim_token:
            pending_token = f"pending_workflow:{incident_id}:{uuid.uuid4().hex}"
        if not self._persist_correlation_keys(
            incident_id,
            alert_group,
            fingerprint,
            ns_key,
            idem_key=idem_key,
            claim_token=claim_token,
            incident_state_data=incident_state_data,
            recurrence_update=recurrence_update,
            idem_value=pending_token,
            idem_ttl=claim_ttl if pending_token else None,
        ):
            return self._existing_incident_from_idem(idem_key)

        if pending_token and active_claim is not None:
            active_claim[0] = pending_token

        return await self._complete_new_incident_workflow(
            incident_id=incident_id,
            alert_group=alert_group,
            first_alert=first_alert,
            severity=severity,
            ingest_meta=ingest_meta,
            idem_key=idem_key,
            claim_token=pending_token or claim_token,
        )

    async def _complete_new_incident_workflow(
        self,
        incident_id: str,
        alert_group: AlertGroup,
        first_alert: Alert,
        severity: Severity,
        ingest_meta: Optional[Dict[str, Any]],
        idem_key: Optional[str],
        claim_token: Optional[str],
    ) -> Optional[str]:
        """Drive NEW -> GROUPING -> TRIAGE transitions, audit/notify once, and finalize idempotency."""
        machine = load_machine(incident_id, self.redis)
        alert_received_meta: Dict[str, Any] = {"alert_group": alert_group.model_dump(mode="json")}
        if ingest_meta:
            alert_received_meta["ingest_meta"] = ingest_meta
        if machine.state == "NEW":
            await machine.trigger(
                "alert_received",
                (ingest_meta or {}).get("ingested_by") or "correlator",
                alert_received_meta,
            )

        if machine.state == "GROUPING":
            await machine.trigger(
                "grouping_complete",
                "correlator",
                {"incident_id": incident_id},
            )

        if ingest_meta:
            should_record_interaction = True
            try:
                should_record_interaction = bool(
                    self.redis.set(
                        f"incident:{incident_id}:interaction_recorded",
                        "1",
                        nx=True,
                        ex=self.config.fingerprint_ttl_seconds,
                    )
                )
            except TypeError:
                pass
            if should_record_interaction:
                from shared.audit.tracker import record_interaction_async
                await record_interaction_async(
                    self.redis,
                    direction="inbound",
                    category="alert_incident_created",
                    actor=ingest_meta.get("ingested_by") or "webhook",
                    entity_type=ingest_meta.get("ingested_entity_type") or "webhook",
                    key_id=ingest_meta.get("ingested_key_id"),
                    target=f"incident:{incident_id}",
                    action="create_incident",
                    external=True,
                    incident_id=incident_id,
                    details={"service": first_alert.service, "severity": severity.value},
                )

        should_notify = True
        try:
            should_notify = bool(
                self.redis.set(
                    f"incident:{incident_id}:notified",
                    "1",
                    nx=True,
                    ex=self.config.fingerprint_ttl_seconds,
                )
            )
        except TypeError:
            pass
        if should_notify:
            inc_record = get_incident(self.redis, incident_id)
            from services.api_server.notifications import dispatch_notification_background
            dispatch_notification_background(
                event="incident_created",
                incident_id=incident_id,
                data={"incident": inc_record or {}},
            )

        if idem_key and not self._finalize_idempotency(idem_key, incident_id, claim_token=claim_token):
            return self._existing_incident_from_idem(idem_key)

        fingerprint = first_alert.fingerprint or self._compute_fingerprint(first_alert)
        logger.info(
            f"Created incident {incident_id} for alert {fingerprint} ({first_alert.service}), state: {machine.state}"
        )
        return incident_id
