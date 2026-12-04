"""Shared fail-closed global emergency halt verification for Aegis."""

import asyncio
import inspect
import json
import logging
import threading
from typing import Any, Dict, Tuple

logger = logging.getLogger("aegis.sag.halt")

GLOBAL_HALT_KEY = "system:status:paused"
GLOBAL_HALT_EPOCH_KEY = "system:status:halt_epoch"
_HALT_TRANSITION_LOCK = threading.Lock()

_SET_HALT_STATE_LUA = """
local ok, payload = pcall(cjson.decode, ARGV[1])
if (not ok) or (type(payload) ~= "table") then
  return redis.error_reply("ERR invalid halt payload")
end
local new_epoch = redis.call("INCR", KEYS[2])
payload["halt_epoch"] = new_epoch
local encoded = cjson.encode(payload)
redis.call("SET", KEYS[1], encoded)
return {new_epoch, encoded}
"""


def _parse_epoch_value(raw: Any) -> int:
    if raw is None:
        return 0
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return int(raw)
    if isinstance(raw, str) and raw.strip().lstrip("-").isdigit():
        return int(raw.strip())
    raise ValueError(f"Invalid halt epoch value: {raw!r}")


def get_halt_epoch_sync(redis_client: Any, strict: bool = True) -> int:
    """Read current monotonic global halt epoch counter."""
    if redis_client is None:
        if strict:
            raise PermissionError("Redis client unavailable to read halt epoch")
        return 0
    try:
        raw = redis_client.get(GLOBAL_HALT_EPOCH_KEY)
        return _parse_epoch_value(raw)
    except Exception as exc:
        if strict:
            raise PermissionError(f"Failed to read global halt epoch: {exc}") from exc
        logger.warning("Failed to read global halt epoch: %s", exc)
        return 0


async def get_halt_epoch(redis_client: Any, strict: bool = True) -> int:
    """Async-safe read of the monotonic global halt epoch counter."""
    if redis_client is None:
        if strict:
            raise PermissionError("Redis client unavailable to read halt epoch")
        return 0
    get_fn = getattr(redis_client, "get", None)
    try:
        if asyncio.iscoroutinefunction(get_fn):
            raw = await get_fn(GLOBAL_HALT_EPOCH_KEY)
        elif callable(get_fn):
            raw = await asyncio.to_thread(get_fn, GLOBAL_HALT_EPOCH_KEY)
            if inspect.isawaitable(raw):
                raw = await raw
        else:
            if strict:
                raise PermissionError("Redis client unavailable to read halt epoch")
            return 0
        return _parse_epoch_value(raw)
    except Exception as exc:
        if strict:
            raise PermissionError(f"Failed to read global halt epoch: {exc}") from exc
        logger.warning("Failed to read global halt epoch: %s", exc)
        return 0


async def bump_halt_epoch(redis_client: Any) -> int:
    """Atomically increment the global halt epoch on pause/resume transitions."""
    if redis_client is None:
        raise PermissionError("Redis client unavailable to bump global halt epoch")
    incr_fn = getattr(redis_client, "incr", None)
    if not callable(incr_fn):
        raise PermissionError("Redis client does not support atomic INCR for global halt epoch")
    try:
        if asyncio.iscoroutinefunction(incr_fn):
            res = await incr_fn(GLOBAL_HALT_EPOCH_KEY)
        else:
            res = await asyncio.to_thread(incr_fn, GLOBAL_HALT_EPOCH_KEY)
            if inspect.isawaitable(res):
                res = await res
    except Exception as exc:
        raise PermissionError(f"Failed to atomically increment global halt epoch: {exc}") from exc

    if isinstance(res, int) and not isinstance(res, bool):
        return res
    raise PermissionError(f"Unexpected non-integer INCR result for global halt epoch: {res!r}")


async def set_global_halt_state(
    redis_client: Any,
    paused: bool,
    payload: Dict[str, Any],
) -> Tuple[int, Dict[str, Any]]:
    """Atomically increment halt epoch and persist global pause/resume state."""
    if redis_client is None:
        raise PermissionError("Redis client unavailable to update global halt state")

    body = dict(payload)
    body["paused"] = bool(paused)
    encoded_input = json.dumps(body)

    is_real = (
        getattr(redis_client, "connection_pool", None) is not None
        and type(redis_client).__module__.startswith("redis.")
        and callable(getattr(redis_client, "eval", None))
    )
    if is_real:
        eval_fn = getattr(redis_client, "eval")
        eval_args = (_SET_HALT_STATE_LUA, 2, GLOBAL_HALT_KEY, GLOBAL_HALT_EPOCH_KEY, encoded_input)
        try:
            if asyncio.iscoroutinefunction(eval_fn):
                res = await eval_fn(*eval_args)
            else:
                res = await asyncio.to_thread(eval_fn, *eval_args)
                if inspect.isawaitable(res):
                    res = await res
        except Exception as exc:
            raise PermissionError(f"Failed to atomically update global halt state: {exc}") from exc

        if not isinstance(res, (list, tuple)) or len(res) != 2:
            raise PermissionError(f"Unexpected atomic halt state response: {res!r}")
        raw_epoch, raw_payload = res[0], res[1]
        if isinstance(raw_payload, (bytes, bytearray)):
            raw_payload = raw_payload.decode("utf-8")
        try:
            new_epoch = _parse_epoch_value(raw_epoch)
            persisted = json.loads(raw_payload) if isinstance(raw_payload, str) else dict(raw_payload)
        except Exception as exc:
            raise PermissionError(f"Invalid atomic halt state payload: {exc}") from exc
        if not isinstance(persisted, dict):
            raise PermissionError("Invalid atomic halt state payload: expected JSON object")
        return new_epoch, persisted

    incr_fn = getattr(redis_client, "incr", None)
    set_fn = getattr(redis_client, "set", None)
    if not callable(incr_fn) or not callable(set_fn):
        raise PermissionError("Redis client does not support INCR/SET for global halt state")

    if asyncio.iscoroutinefunction(incr_fn) or asyncio.iscoroutinefunction(set_fn):
        try:
            res = await incr_fn(GLOBAL_HALT_EPOCH_KEY) if asyncio.iscoroutinefunction(incr_fn) else await asyncio.to_thread(incr_fn, GLOBAL_HALT_EPOCH_KEY)
            if inspect.isawaitable(res):
                res = await res
            if not (isinstance(res, int) and not isinstance(res, bool)):
                raise PermissionError(f"Unexpected non-integer INCR result for global halt epoch: {res!r}")
            body["halt_epoch"] = res
            set_res = await set_fn(GLOBAL_HALT_KEY, json.dumps(body)) if asyncio.iscoroutinefunction(set_fn) else await asyncio.to_thread(set_fn, GLOBAL_HALT_KEY, json.dumps(body))
            if inspect.isawaitable(set_res):
                await set_res
            return res, body
        except PermissionError:
            raise
        except Exception as exc:
            raise PermissionError(f"Failed to update global halt state: {exc}") from exc

    def _apply_sync() -> Tuple[int, Dict[str, Any]]:
        with _HALT_TRANSITION_LOCK:
            res = incr_fn(GLOBAL_HALT_EPOCH_KEY)
            if not (isinstance(res, int) and not isinstance(res, bool)):
                raise PermissionError(f"Unexpected non-integer INCR result for global halt epoch: {res!r}")
            updated = dict(body)
            updated["halt_epoch"] = res
            set_fn(GLOBAL_HALT_KEY, json.dumps(updated))
            return res, updated

    try:
        return await asyncio.to_thread(_apply_sync)
    except PermissionError:
        raise
    except Exception as exc:
        raise PermissionError(f"Failed to update global halt state: {exc}") from exc


def parse_global_halt_state(raw: Any) -> Tuple[bool, str, bool, Dict[str, Any]]:
    """Parse raw Redis payload for global halt state, failing closed on malformed data.

    Returns:
        (paused, reason, unavailable, details)
    """
    if raw is None:
        return False, "", False, {}

    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            return (
                True,
                "Malformed global halt state (invalid UTF-8)",
                True,
                {"error": "malformed_halt_state"},
            )

    if isinstance(raw, str):
        if not raw.strip():
            return (
                True,
                "Malformed global halt state (empty payload)",
                True,
                {"error": "malformed_halt_state"},
            )
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return (
                True,
                "Malformed global halt state (invalid JSON)",
                True,
                {"error": "malformed_halt_state"},
            )
    elif isinstance(raw, dict):
        data = raw
    else:
        return (
            True,
            "Malformed global halt state (invalid payload type)",
            True,
            {"error": "malformed_halt_state"},
        )

    if not isinstance(data, dict):
        return (
            True,
            "Malformed global halt state (invalid payload type)",
            True,
            {"error": "malformed_halt_state"},
        )

    paused_val = data.get("paused")
    if not isinstance(paused_val, bool):
        return (
            True,
            "Malformed global halt state ('paused' boolean required)",
            True,
            data,
        )

    if paused_val is True:
        reason = str(data.get("reason") or "Global system pause active")
        return True, reason, False, data

    return False, "", False, data


def check_global_halt_sync(redis_client: Any) -> Tuple[bool, str, bool, Dict[str, Any]]:
    """Synchronously read and verify global halt state, failing closed on error or unavailability."""
    if redis_client is None:
        return (
            True,
            "Redis client unavailable to verify global halt state",
            True,
            {"error": "redis_unavailable"},
        )

    try:
        raw = redis_client.get(GLOBAL_HALT_KEY)
    except Exception as exc:
        logger.warning("Failed to verify global halt state: %s", exc, exc_info=True)
        return (
            True,
            f"Failed to verify global halt state: {exc}",
            True,
            {"error": "redis_error"},
        )

    return parse_global_halt_state(raw)


async def check_global_halt(redis_client: Any) -> Tuple[bool, str, bool, Dict[str, Any]]:
    """Asynchronously read and verify global halt state, failing closed on error or unavailability."""
    if redis_client is None:
        return (
            True,
            "Redis client unavailable to verify global halt state",
            True,
            {"error": "redis_unavailable"},
        )

    try:
        get_fn = getattr(redis_client, "get", None)
        if asyncio.iscoroutinefunction(get_fn):
            raw = await redis_client.get(GLOBAL_HALT_KEY)
        elif callable(get_fn):
            raw = await asyncio.to_thread(get_fn, GLOBAL_HALT_KEY)
            if inspect.isawaitable(raw):
                raw = await raw
        else:
            return (
                True,
                "Redis client unavailable to verify global halt state",
                True,
                {"error": "redis_unavailable"},
            )
    except Exception as exc:
        logger.warning("Failed to verify global halt state: %s", exc, exc_info=True)
        return (
            True,
            f"Failed to verify global halt state: {exc}",
            True,
            {"error": "redis_error"},
        )

    return parse_global_halt_state(raw)


async def assert_not_globally_halted(redis_client: Any, tool_name: str = "") -> None:
    """Raise PermissionError if the system is globally paused or halt state cannot be verified."""
    paused, reason, _unavail, _details = await check_global_halt(redis_client)
    if paused:
        if tool_name:
            raise PermissionError(f"System is in global standby. Write tool '{tool_name}' blocked: {reason}")
        raise PermissionError(f"System is in global standby: {reason}")
