"""Atomic Redis idempotency, claim-ownership, and crash-recovery helpers for AlertCorrelator."""

import logging
import threading
from typing import Any, Optional, Tuple
import uuid

from shared.redis_runtime import require_real_redis_in_production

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
_RELEASE_WORKFLOW_LOCK_LUA = """
if redis.call("GET", KEYS[1]) == ARGV[1] then
  return redis.call("DEL", KEYS[1])
end
return 0
"""

_NON_FINAL_PREFIXES = ("in_progress:", "pending_workflow:", "pending_resume:")


class CorrelatorIdempotencyStore:
    """Manages per-event idempotency leases, crash-resume tokens, and workflow locks."""

    def __init__(self, redis_client: Any, fingerprint_ttl_seconds: int) -> None:
        self.redis = redis_client
        self.fingerprint_ttl_seconds = fingerprint_ttl_seconds

    def is_real_redis(self, operation: str = "correlator_idempotency") -> bool:
        """Check whether Redis is a real pooled client, failing closed in production."""
        return require_real_redis_in_production(
            self.redis,
            operation,
            require_eval=True,
            exc_cls=RuntimeError,
        )

    def read_value(self, idem_key: str) -> Optional[str]:
        raw = self.redis.get(idem_key)
        if raw is None:
            return None
        if isinstance(raw, (bytes, bytearray)):
            return raw.decode("utf-8")
        return str(raw)

    def existing_incident_from_idem(self, idem_key: Optional[str]) -> Optional[str]:
        if not idem_key:
            return None
        val = self.read_value(idem_key)
        if not val or val.startswith(_NON_FINAL_PREFIXES):
            return None
        return val

    def owns_claim(self, idem_key: Optional[str], claim_token: Optional[str]) -> bool:
        if not idem_key or not claim_token:
            return True
        return self.read_value(idem_key) == claim_token

    def set_key_with_ttl(self, key: str, value: str, ttl_seconds: int) -> None:
        try:
            self.redis.set(key, value, ex=ttl_seconds)
        except TypeError:
            self.redis.set(key, value)
            if hasattr(self.redis, "expire"):
                self.redis.expire(key, ttl_seconds)

    def claim_idempotency(
        self,
        idem_key: str,
        claim_token: str,
        claim_ttl: int = 120,
    ) -> Tuple[bool, Optional[str]]:
        """Atomically claim an event_id before correlation, returning (claimed, existing_incident_id)."""
        is_real = self.is_real_redis("claim_idempotency")
        if not is_real:
            with _IDEM_LOCK:
                return self._claim_nx(idem_key, claim_token, claim_ttl)
        return self._claim_nx(idem_key, claim_token, claim_ttl)

    def _claim_nx(self, idem_key: str, claim_token: str, claim_ttl: int) -> Tuple[bool, Optional[str]]:
        claimed = self.redis.set(idem_key, claim_token, nx=True, ex=claim_ttl)
        if claimed:
            return True, None
        existing = self.read_value(idem_key)
        if not existing or existing.startswith(_NON_FINAL_PREFIXES):
            return False, None
        return False, existing

    def claim_or_resume_idempotency(
        self,
        idem_key: str,
        claim_token: str,
        claim_ttl: int = 120,
    ) -> Tuple[bool, Optional[str], Optional[str], str]:
        """Claim a fresh event or atomically resume an incident left in pending_resume state."""
        claimed, existing_inc = self.claim_idempotency(idem_key, claim_token, claim_ttl=claim_ttl)
        if claimed:
            return True, None, None, claim_token
        if existing_inc is not None:
            return False, existing_inc, None, claim_token

        val = self.read_value(idem_key)
        if val and val.startswith("pending_resume:"):
            resume_inc_id = val[len("pending_resume:"):]
            resume_token = f"pending_workflow:{resume_inc_id}:{uuid.uuid4().hex}"
            if self.is_real_redis("claim_or_resume_idempotency"):
                took_over = bool(
                    self.redis.eval(_TAKEOVER_PENDING_RESUME_LUA, 1, idem_key, val, resume_token, claim_ttl)
                )
            else:
                with _IDEM_LOCK:
                    if self.read_value(idem_key) == val:
                        self.set_key_with_ttl(idem_key, resume_token, claim_ttl)
                        took_over = True
                    else:
                        took_over = False
            if took_over:
                return True, None, resume_inc_id, resume_token
        return False, self.existing_incident_from_idem(idem_key), None, claim_token

    def mark_pending_resume(
        self,
        idem_key: Optional[str],
        pending_token: Optional[str],
        incident_id: str,
    ) -> None:
        """Transition an owned pending_workflow token to pending_resume:<incident_id> on failure."""
        if not idem_key or not pending_token:
            return
        resume_val = f"pending_resume:{incident_id}"
        ttl = self.fingerprint_ttl_seconds
        if self.is_real_redis("mark_pending_resume"):
            self.redis.eval(_MARK_PENDING_RESUME_LUA, 1, idem_key, pending_token, resume_val, ttl)
            return
        with _IDEM_LOCK:
            if self.read_value(idem_key) == pending_token:
                self.set_key_with_ttl(idem_key, resume_val, ttl)

    def renew_claim(
        self,
        idem_key: Optional[str],
        claim_token: Optional[str],
        claim_ttl: int = 120,
    ) -> bool:
        """Renew TTL for an in-progress idempotency claim only if owned by claim_token."""
        if not idem_key or not claim_token:
            return False
        if self.is_real_redis("renew_idempotency_claim"):
            res = self.redis.eval(_RENEW_IDEM_CLAIM_LUA, 1, idem_key, claim_token, claim_ttl)
            return bool(res)
        with _IDEM_LOCK:
            if self.read_value(idem_key) != claim_token:
                return False
            if hasattr(self.redis, "expire"):
                self.redis.expire(idem_key, claim_ttl)
            return True

    def finalize_claim(
        self,
        idem_key: Optional[str],
        incident_id: str,
        claim_token: Optional[str] = None,
    ) -> bool:
        """Finalize an idempotency key with incident_id only if still owned by claim_token."""
        if not idem_key:
            return True
        ttl = self.fingerprint_ttl_seconds
        if not claim_token:
            self.set_key_with_ttl(idem_key, incident_id, ttl)
            return True
        if self.is_real_redis("finalize_idempotency"):
            res = self.redis.eval(_FINALIZE_IDEM_CLAIM_LUA, 1, idem_key, claim_token, incident_id, ttl)
            if not res:
                logger.warning("Lost idempotency claim ownership for %s before finalizing %s", idem_key, incident_id)
                return False
            return True
        with _IDEM_LOCK:
            if self.read_value(idem_key) != claim_token:
                logger.warning("Lost idempotency claim ownership for %s before finalizing %s", idem_key, incident_id)
                return False
            self.set_key_with_ttl(idem_key, incident_id, ttl)
            return True

    def release_claim(self, idem_key: Optional[str], claim_token: Optional[str]) -> None:
        """Release an in-progress idempotency claim only if owned by claim_token."""
        if not idem_key or not claim_token:
            return
        if self.is_real_redis("release_idempotency_claim"):
            self.redis.eval(_RELEASE_IDEM_CLAIM_LUA, 1, idem_key, claim_token)
            return
        with _IDEM_LOCK:
            cur = self.read_value(idem_key)
            if cur == claim_token and hasattr(self.redis, "delete"):
                self.redis.delete(idem_key)

    def acquire_workflow_lock(self, incident_id: str, lock_token: str, ttl_seconds: int = 30) -> bool:
        """Acquire a short-lived lock serializing NEW->GROUPING->TRIAGE transitions for an incident."""
        lock_key = f"incident:{incident_id}:workflow_lock"
        is_real = self.is_real_redis("acquire_workflow_lock")
        if is_real:
            return bool(self.redis.set(lock_key, lock_token, nx=True, ex=ttl_seconds))
        with _IDEM_LOCK:
            try:
                return bool(self.redis.set(lock_key, lock_token, nx=True, ex=ttl_seconds))
            except TypeError:
                if self.redis.get(lock_key) is not None:
                    return False
                self.set_key_with_ttl(lock_key, lock_token, ttl_seconds)
                return True

    def release_workflow_lock(self, incident_id: str, lock_token: str) -> None:
        """Release the workflow lock only if still owned by `lock_token`."""
        lock_key = f"incident:{incident_id}:workflow_lock"
        if self.is_real_redis("release_workflow_lock"):
            self.redis.eval(_RELEASE_WORKFLOW_LOCK_LUA, 1, lock_key, lock_token)
            return
        with _IDEM_LOCK:
            if self.read_value(lock_key) == lock_token and hasattr(self.redis, "delete"):
                self.redis.delete(lock_key)
