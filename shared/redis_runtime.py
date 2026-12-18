"""Shared helpers for verifying real Redis clients and failing closed in production."""

import os
from typing import Any, Type


def is_production_env() -> bool:
    """Return True when AEGIS_ENV is explicitly set to production."""
    return (os.getenv("AEGIS_ENV") or "").strip().lower() == "production"


def is_real_redis_client(redis_client: Any, *, require_eval: bool = False) -> bool:
    """Return True when `redis_client` is a real redis-py client backed by a connection pool."""
    if redis_client is None:
        return False
    has_pool = (
        getattr(redis_client, "connection_pool", None) is not None
        and type(redis_client).__module__.startswith("redis.")
    )
    if not has_pool:
        return False
    if require_eval and not callable(getattr(redis_client, "eval", None)):
        return False
    return True


def require_real_redis_in_production(
    redis_client: Any,
    operation: str,
    *,
    require_eval: bool = True,
    exc_cls: Type[Exception] = PermissionError,
) -> bool:
    """
    Return whether `redis_client` supports atomic real-Redis execution.

    In production (`AEGIS_ENV=production`), fail closed with `exc_cls` instead of
    silently falling back to non-atomic/in-process test shims.
    """
    is_real = is_real_redis_client(redis_client, require_eval=require_eval)
    if not is_real and is_production_env():
        raise exc_cls(
            f"Production environment requires a real Redis client with atomic Lua/transaction support for {operation}."
        )
    return is_real
