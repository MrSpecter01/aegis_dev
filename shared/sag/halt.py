"""Shared fail-closed global emergency halt verification for Aegis."""

import asyncio
import inspect
import json
import logging
from typing import Any, Dict, Tuple

logger = logging.getLogger("aegis.sag.halt")

GLOBAL_HALT_KEY = "system:status:paused"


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
