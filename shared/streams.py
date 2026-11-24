"""Shared Redis Stream helpers (reclaiming stale pending entries)."""

import logging
from typing import Any, Dict, List, Tuple

import redis

logger = logging.getLogger("aegis.streams")


def _has_usable_xautoclaim(redis_client: Any) -> bool:
    if redis_client is None:
        return False
    if getattr(redis_client, "connection_pool", None) is not None:
        return True
    if not isinstance(redis_client, redis.Redis):
        return callable(getattr(redis_client, "xautoclaim", None))
    cls_method = getattr(type(redis_client), "xautoclaim", None)
    if cls_method is None:
        return callable(getattr(redis_client, "xautoclaim", None))
    return cls_method is not redis.Redis.xautoclaim


def reclaim_stale_messages(
    redis_client: Any,
    stream_key: str,
    group_name: str,
    consumer_name: str,
    min_idle_ms: int = 30000,
    count: int = 10,
) -> List[Tuple[Any, Dict[Any, Any]]]:
    """Reclaim stale pending stream messages via XAUTOCLAIM so failed/crashed work retries."""
    if not _has_usable_xautoclaim(redis_client):
        return []

    try:
        res = redis_client.xautoclaim(
            stream_key,
            group_name,
            consumer_name,
            min_idle_time=min_idle_ms,
            start_id="0-0",
            count=count,
        )
    except Exception as exc:
        logger.warning(
            "XAUTOCLAIM failed for %s (%s/%s): %s",
            stream_key,
            group_name,
            consumer_name,
            exc,
        )
        return []

    if isinstance(res, (tuple, list)) and len(res) >= 2:
        messages = res[1]
        if isinstance(messages, list):
            return messages
    return []

