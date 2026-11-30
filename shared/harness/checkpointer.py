"""Lightweight Redis-backed LangGraph checkpointer with zero new dependencies."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
from typing import Any, AsyncIterator, Dict, Iterator, List, Optional, Sequence, Tuple

from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    get_checkpoint_id,
    get_checkpoint_metadata,
)
from langgraph.checkpoint.memory import MemorySaver
from langchain_core.runnables import RunnableConfig
import redis

logger = logging.getLogger("aegis.harness.checkpointer")


def _encode_typed(val: Tuple[str, bytes]) -> Dict[str, str]:
    type_name, raw_bytes = val
    return {
        "t": type_name,
        "b": base64.b64encode(raw_bytes).decode("ascii"),
    }


def _decode_typed(payload: Dict[str, str]) -> Tuple[str, bytes]:
    return payload["t"], base64.b64decode(payload["b"].encode("ascii"))


def _decode_redis_text(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray)):
        return raw.decode("utf-8")
    return str(raw)


def _supports_redis_hashes(redis_client: Any) -> bool:
    if redis_client is None:
        return False
    mod = type(redis_client).__module__
    if mod.startswith("unittest.mock"):
        return False
    if mod.startswith("redis.") and getattr(redis_client, "connection_pool", None) is not None:
        return True
    if not isinstance(redis_client, redis.Redis):
        return all(
            callable(getattr(redis_client, m, None))
            for m in ("hset", "hget", "hgetall", "set", "get", "delete")
        )
    return all(
        getattr(type(redis_client), m, None) is not getattr(redis.Redis, m)
        for m in ("hset", "hget", "hgetall", "set", "get", "delete")
    )


class RedisCheckpointSaver(BaseCheckpointSaver):
    """Persist LangGraph checkpoints and pending writes in standard Redis Hashes."""

    def __init__(self, redis_client: Any, ttl_seconds: int = 86400) -> None:
        super().__init__()
        self.redis = redis_client
        self.ttl_seconds = ttl_seconds

    def _cp_hash_key(self, thread_id: str, checkpoint_ns: str) -> str:
        return f"aegis:lg:cp:{thread_id}:{checkpoint_ns}"

    def _latest_key(self, thread_id: str, checkpoint_ns: str) -> str:
        return f"aegis:lg:cp:latest:{thread_id}:{checkpoint_ns}"

    def _ns_set_key(self, thread_id: str) -> str:
        return f"aegis:lg:cp:ns:{thread_id}"

    def _writes_key(self, thread_id: str, checkpoint_ns: str, checkpoint_id: str) -> str:
        return f"aegis:lg:writes:{thread_id}:{checkpoint_ns}:{checkpoint_id}"

    def _apply_ttl(self, key: str) -> None:
        if self.ttl_seconds > 0 and callable(getattr(self.redis, "expire", None)):
            try:
                self.redis.expire(key, self.ttl_seconds)
            except Exception as exc:
                logger.debug("Ignoring expire error on %s: %s", key, exc)

    def _load_pending_writes(
        self,
        thread_id: str,
        checkpoint_ns: str,
        checkpoint_id: str,
    ) -> List[Tuple[str, str, Any]]:
        wkey = self._writes_key(thread_id, checkpoint_ns, checkpoint_id)
        raw_map = self.redis.hgetall(wkey) or {}
        decoded_entries: List[Tuple[int, str, str, Any]] = []
        for raw_val in raw_map.values():
            text = _decode_redis_text(raw_val)
            if not text:
                continue
            item = json.loads(text)
            val = self.serde.loads_typed(_decode_typed(item["val"]))
            decoded_entries.append((int(item.get("idx", 0)), item["task_id"], item["channel"], val))
        decoded_entries.sort(key=lambda entry: entry[0])
        return [(task_id, ch, val) for _idx, task_id, ch, val in decoded_entries]

    def _build_tuple(
        self,
        thread_id: str,
        checkpoint_ns: str,
        checkpoint_id: str,
        raw_envelope: str,
    ) -> CheckpointTuple:
        env = json.loads(raw_envelope)
        checkpoint: Checkpoint = self.serde.loads_typed(_decode_typed(env["checkpoint"]))
        metadata: CheckpointMetadata = self.serde.loads_typed(_decode_typed(env["metadata"]))
        parent_id: Optional[str] = env.get("parent_id")
        pending_writes = self._load_pending_writes(thread_id, checkpoint_ns, checkpoint_id)
        return CheckpointTuple(
            config={
                "configurable": {
                    "thread_id": thread_id,
                    "checkpoint_ns": checkpoint_ns,
                    "checkpoint_id": checkpoint_id,
                }
            },
            checkpoint=checkpoint,
            metadata=metadata,
            parent_config=(
                {
                    "configurable": {
                        "thread_id": thread_id,
                        "checkpoint_ns": checkpoint_ns,
                        "checkpoint_id": parent_id,
                    }
                }
                if parent_id
                else None
            ),
            pending_writes=pending_writes,
        )

    def get_tuple(self, config: RunnableConfig) -> Optional[CheckpointTuple]:
        configurable = config.get("configurable", {})
        thread_id = configurable.get("thread_id")
        if not thread_id:
            return None
        checkpoint_ns = configurable.get("checkpoint_ns", "")
        checkpoint_id = get_checkpoint_id(config)
        if not checkpoint_id:
            checkpoint_id = _decode_redis_text(self.redis.get(self._latest_key(thread_id, checkpoint_ns)))
        if not checkpoint_id:
            return None

        raw = _decode_redis_text(
            self.redis.hget(self._cp_hash_key(thread_id, checkpoint_ns), checkpoint_id)
        )
        if not raw:
            return None
        return self._build_tuple(thread_id, checkpoint_ns, checkpoint_id, raw)

    def list(
        self,
        config: Optional[RunnableConfig],
        *,
        filter: Optional[Dict[str, Any]] = None,
        before: Optional[RunnableConfig] = None,
        limit: Optional[int] = None,
    ) -> Iterator[CheckpointTuple]:
        if not config:
            return
        configurable = config.get("configurable", {})
        thread_id = configurable.get("thread_id")
        if not thread_id:
            return

        req_ns = configurable.get("checkpoint_ns")
        if req_ns is not None:
            namespaces = [req_ns]
        elif callable(getattr(self.redis, "smembers", None)):
            raw_ns = self.redis.smembers(self._ns_set_key(thread_id)) or set()
            namespaces = sorted({_decode_redis_text(ns) or "" for ns in raw_ns} | {""})
        else:
            namespaces = [""]

        config_cp_id = get_checkpoint_id(config)
        before_cp_id = get_checkpoint_id(before) if before else None
        remaining = limit

        for ns in namespaces:
            raw_map = self.redis.hgetall(self._cp_hash_key(thread_id, ns)) or {}
            items = [(_decode_redis_text(k) or "", _decode_redis_text(v) or "") for k, v in raw_map.items()]
            items.sort(key=lambda pair: pair[0], reverse=True)
            for cp_id, raw_env in items:
                if not cp_id or not raw_env:
                    continue
                if config_cp_id and cp_id != config_cp_id:
                    continue
                if before_cp_id and cp_id >= before_cp_id:
                    continue
                tup = self._build_tuple(thread_id, ns, cp_id, raw_env)
                if filter and not all(
                    tup.metadata.get(k) == v for k, v in filter.items()
                ):
                    continue
                if remaining is not None:
                    if remaining <= 0:
                        return
                    remaining -= 1
                yield tup

    def put(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        del new_versions
        configurable = config["configurable"]
        thread_id = configurable["thread_id"]
        checkpoint_ns = configurable.get("checkpoint_ns", "")
        parent_id = configurable.get("checkpoint_id")

        envelope = {
            "checkpoint": _encode_typed(self.serde.dumps_typed(checkpoint.copy())),
            "metadata": _encode_typed(self.serde.dumps_typed(get_checkpoint_metadata(config, metadata))),
            "parent_id": parent_id,
        }
        cp_id = checkpoint["id"]
        hkey = self._cp_hash_key(thread_id, checkpoint_ns)
        lkey = self._latest_key(thread_id, checkpoint_ns)

        self.redis.hset(hkey, cp_id, json.dumps(envelope))
        if self.ttl_seconds > 0:
            self.redis.set(lkey, cp_id, ex=self.ttl_seconds)
            self._apply_ttl(hkey)
        else:
            self.redis.set(lkey, cp_id)

        if callable(getattr(self.redis, "sadd", None)):
            ns_key = self._ns_set_key(thread_id)
            self.redis.sadd(ns_key, checkpoint_ns)
            self._apply_ttl(ns_key)

        return {
            "configurable": {
                "thread_id": thread_id,
                "checkpoint_ns": checkpoint_ns,
                "checkpoint_id": cp_id,
            }
        }

    def put_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[Tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        del task_path
        configurable = config["configurable"]
        thread_id = configurable["thread_id"]
        checkpoint_ns = configurable.get("checkpoint_ns", "")
        checkpoint_id = configurable["checkpoint_id"]
        wkey = self._writes_key(thread_id, checkpoint_ns, checkpoint_id)

        for idx, (channel, val) in enumerate(writes):
            mapped_idx = WRITES_IDX_MAP.get(channel, idx)
            field = f"{task_id}:{mapped_idx}"
            if mapped_idx >= 0 and self.redis.hget(wkey, field) is not None:
                continue
            item = {
                "idx": mapped_idx,
                "task_id": task_id,
                "channel": channel,
                "val": _encode_typed(self.serde.dumps_typed(val)),
            }
            self.redis.hset(wkey, field, json.dumps(item))

        self._apply_ttl(wkey)

    def delete_thread(self, thread_id: str) -> None:
        namespaces = {""}
        if callable(getattr(self.redis, "smembers", None)):
            raw_ns = self.redis.smembers(self._ns_set_key(thread_id)) or set()
            namespaces.update(_decode_redis_text(ns) or "" for ns in raw_ns)

        keys_to_delete: List[str] = [self._ns_set_key(thread_id)]
        for ns in namespaces:
            hkey = self._cp_hash_key(thread_id, ns)
            raw_map = self.redis.hgetall(hkey) or {}
            for cp_id in raw_map.keys():
                cp_str = _decode_redis_text(cp_id)
                if cp_str:
                    keys_to_delete.append(self._writes_key(thread_id, ns, cp_str))
            keys_to_delete.append(hkey)
            keys_to_delete.append(self._latest_key(thread_id, ns))

        if keys_to_delete:
            self.redis.delete(*keys_to_delete)

    async def aget_tuple(self, config: RunnableConfig) -> Optional[CheckpointTuple]:
        return await asyncio.to_thread(self.get_tuple, config)

    async def alist(
        self,
        config: Optional[RunnableConfig],
        *,
        filter: Optional[Dict[str, Any]] = None,
        before: Optional[RunnableConfig] = None,
        limit: Optional[int] = None,
    ) -> AsyncIterator[CheckpointTuple]:
        items = await asyncio.to_thread(
            lambda: list(self.list(config, filter=filter, before=before, limit=limit))
        )
        for item in items:
            yield item

    async def aput(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        return await asyncio.to_thread(self.put, config, checkpoint, metadata, new_versions)

    async def aput_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[Tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        await asyncio.to_thread(self.put_writes, config, writes, task_id, task_path)

    async def adelete_thread(self, thread_id: str) -> None:
        await asyncio.to_thread(self.delete_thread, thread_id)


def build_checkpointer(redis_client: Any, ttl_seconds: int = 86400) -> BaseCheckpointSaver:
    """Return RedisCheckpointSaver when Redis hash operations are supported, else MemorySaver."""
    if _supports_redis_hashes(redis_client):
        return RedisCheckpointSaver(redis_client=redis_client, ttl_seconds=ttl_seconds)
    return MemorySaver()

