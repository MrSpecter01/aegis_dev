"""Unit tests for modular WORM archive, Redis LangGraph checkpointer, and Halt Epoch lease."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import pytest
from fastapi.testclient import TestClient

from services.api_server.main import create_app
from shared.config.loader import load_system_config
from shared.config.schemas import LedgerArchiveConfig
from shared.ledger.archive import (
    LocalWormArchiver,
    build_archiver,
    list_registered_archivers,
    register_archiver,
)
from shared.ledger.writer import GENESIS_HASH, compute_entry_hash
from shared.models.enums import IncidentState
from shared.models.ledger import LedgerEntry
from shared.sag.halt import GLOBAL_HALT_EPOCH_KEY, GLOBAL_HALT_KEY
from shared.sag.validator import claim_action_execution


def _make_chained_entries(incident_id: str) -> list[LedgerEntry]:
    e1 = LedgerEntry(
        entry_id="e1",
        incident_id=incident_id,
        timestamp=datetime(2026, 11, 24, 12, 0, tzinfo=timezone.utc),
        state=IncidentState.NEW,
        event_type="incident_created",
        source="correlator",
        details={"service": "cartservice"},
        prev_hash=GENESIS_HASH,
    )
    e1.entry_hash = compute_entry_hash(e1, GENESIS_HASH)
    e2 = LedgerEntry(
        entry_id="e2",
        incident_id=incident_id,
        timestamp=datetime(2026, 11, 24, 12, 1, tzinfo=timezone.utc),
        state=IncidentState.CLOSED,
        event_type="incident_closed",
        source="scribe",
        details={"ok": True},
        prev_hash=e1.entry_hash,
    )
    e2.entry_hash = compute_entry_hash(e2, e1.entry_hash)
    return [e1, e2]


class _InMemoryHashRedis:
    """In-memory Redis double supporting Strings, Hashes, Sets, and INCR."""

    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}
        self.expirations: dict[str, int] = {}

    def get(self, key: str):
        return self.kv.get(key)

    def set(self, key: str, value: str, nx: bool = False, ex: int | None = None, px: int | None = None):
        if nx and key in self.kv:
            return False
        self.kv[key] = str(value)
        if ex is not None:
            self.expirations[key] = ex
        return True

    def incr(self, key: str) -> int:
        cur = int(self.kv.get(key, "0")) + 1
        self.kv[key] = str(cur)
        return cur

    def hset(self, key: str, field: str, value: str) -> int:
        bucket = self.hashes.setdefault(key, {})
        is_new = 0 if field in bucket else 1
        bucket[field] = str(value)
        return is_new

    def hget(self, key: str, field: str):
        return self.hashes.get(key, {}).get(field)

    def hgetall(self, key: str):
        return dict(self.hashes.get(key, {}))

    def sadd(self, key: str, *members: str) -> int:
        s = self.sets.setdefault(key, set())
        before = len(s)
        s.update(members)
        return len(s) - before

    def smembers(self, key: str):
        return set(self.sets.get(key, set()))

    def expire(self, key: str, ttl: int) -> bool:
        self.expirations[key] = ttl
        return True

    def delete(self, *keys: str) -> int:
        removed = 0
        for k in keys:
            if k in self.kv:
                del self.kv[k]
                removed += 1
            if k in self.hashes:
                del self.hashes[k]
                removed += 1
            if k in self.sets:
                del self.sets[k]
                removed += 1
        return removed

    def ping(self) -> bool:
        return True

    def scan_iter(self, *args, **kwargs):
        return iter(())

    def close(self) -> None:
        return None


def test_worm_local_archive_write_once_readonly_hmac_and_tamper(tmp_path: Path):
    entries = _make_chained_entries("inc-worm-01")
    cfg = LedgerArchiveConfig(
        enabled=True,
        backend="local",
        local_path=str(tmp_path),
        signing_key="super-secret-hmac-key",
        retention_days=30,
        enforce_readonly=True,
    )
    archiver = build_archiver(cfg)
    assert isinstance(archiver, LocalWormArchiver)

    res = archiver.export("inc-worm-01", entries)
    manifest_path = Path(res["manifest_path"])
    ledger_path = Path(res["archive_dir"]) / "ledger_full.json"
    assert manifest_path.exists()
    assert ledger_path.exists()

    # Read-only permission check (POSIX & Windows read-only bit)
    assert not (os.stat(manifest_path).st_mode & stat.S_IWRITE)
    assert not (os.stat(ledger_path).st_mode & stat.S_IWRITE)

    # Write-once enforcement: second export cannot overwrite
    with pytest.raises(FileExistsError):
        archiver.export("inc-worm-01", entries)

    # Valid verification with right key; fails with wrong or missing key
    ok, errs = archiver.verify("inc-worm-01")
    assert ok is True and errs == []

    bad_key_archiver = LocalWormArchiver(cfg.model_copy(update={"signing_key": "wrong-key"}))
    ok_bad, errs_bad = bad_key_archiver.verify("inc-worm-01")
    assert ok_bad is False and any("HMAC-SHA256" in e for e in errs_bad)

    # Tamper archived ledger -> caught by bundle_sha256
    os.chmod(ledger_path, stat.S_IREAD | stat.S_IWRITE)
    tampered = json.loads(ledger_path.read_text(encoding="utf-8"))
    tampered[0]["details"]["service"] = "hacked"
    ledger_path.write_text(json.dumps(tampered), encoding="utf-8")
    ok_tamper, errs_tamper = archiver.verify("inc-worm-01")
    assert ok_tamper is False and any("bundle_sha256" in e for e in errs_tamper)


def test_worm_modular_backend_registration_and_env_config(tmp_path: Path, monkeypatch):
    class CustomMemoryBackend:
        def __init__(self, cfg: LedgerArchiveConfig) -> None:
            self.cfg = cfg

        def export(self, incident_id, entries, report=None, topology_snapshot=None):
            return {"backend": "custom-s3", "bucket": self.cfg.backend_options.get("bucket")}

        def verify(self, incident_id: str, signing_key: str = ""):
            return True, []

    register_archiver("custom-s3", CustomMemoryBackend)
    assert "custom-s3" in list_registered_archivers()
    built = build_archiver(
        LedgerArchiveConfig(backend="custom-s3", backend_options={"bucket": "audit-worm"})
    )
    assert built.export("inc-1", []) == {"backend": "custom-s3", "bucket": "audit-worm"}

    monkeypatch.setenv("AEGIS_LEDGER_ARCHIVE_ENABLED", "true")
    monkeypatch.setenv("AEGIS_LEDGER_ARCHIVE_BACKEND", "local")
    monkeypatch.setenv("AEGIS_LEDGER_ARCHIVE_LOCAL_PATH", str(tmp_path))
    monkeypatch.setenv("AEGIS_LEDGER_SIGNING_KEY", "env-hmac-key")
    monkeypatch.setenv("AEGIS_LEDGER_ARCHIVE_RETENTION_DAYS", "365")

    loaded = load_system_config()
    assert loaded.ledger.archive.enabled is True
    assert loaded.ledger.archive.local_path == str(tmp_path)
    assert loaded.ledger.archive.signing_key == "env-hmac-key"
    assert loaded.ledger.archive.retention_days == 365


@pytest.mark.asyncio
async def test_redis_checkpointer_roundtrip_across_restart_and_fallback():
    from langgraph.checkpoint.memory import MemorySaver
    from shared.harness.checkpointer import RedisCheckpointSaver, build_checkpointer

    assert isinstance(build_checkpointer(None), MemorySaver)

    shared_redis = _InMemoryHashRedis()
    saver_before_restart = build_checkpointer(shared_redis, ttl_seconds=600)
    assert isinstance(saver_before_restart, RedisCheckpointSaver)

    cfg = {"configurable": {"thread_id": "inc-cp-01", "checkpoint_ns": ""}}
    checkpoint = {
        "v": 1,
        "id": "1ef00001-0000-0000-0000-000000000001",
        "ts": "2026-11-24T12:00:00+00:00",
        "channel_values": {"incident_id": "inc-cp-01", "outcome": "awaiting_approval"},
        "channel_versions": {"incident_id": 1, "outcome": 1},
        "versions_seen": {},
        "pending_sends": [],
    }
    saved_cfg = await saver_before_restart.aput(cfg, checkpoint, {"source": "loop", "step": 1}, {})
    await saver_before_restart.aput_writes(saved_cfg, [("approval_status", "approved")], task_id="task-1")

    # New checkpointer instance backed by the same Redis (simulates worker container restart)
    saver_after_restart = RedisCheckpointSaver(shared_redis, ttl_seconds=600)
    restored = await saver_after_restart.aget_tuple({"configurable": {"thread_id": "inc-cp-01"}})
    assert restored is not None
    assert restored.checkpoint["id"] == checkpoint["id"]
    assert restored.checkpoint["channel_values"]["outcome"] == "awaiting_approval"
    assert restored.pending_writes == [("task-1", "approval_status", "approved")]

    listed = [item async for item in saver_after_restart.alist({"configurable": {"thread_id": "inc-cp-01"}})]
    assert len(listed) == 1

    await saver_after_restart.adelete_thread("inc-cp-01")
    assert await saver_after_restart.aget_tuple({"configurable": {"thread_id": "inc-cp-01"}}) is None


@pytest.mark.asyncio
async def test_halt_epoch_invalidates_stale_approval_claim(mocker):
    r = _InMemoryHashRedis()
    mocker.patch("redis.from_url", return_value=r)
    app = create_app()
    app.state.redis = r
    headers = {"X-API-Key": app.state.config.system.system.api_key}

    # Simulate approval granted at epoch 0
    r.set(
        "incident:inc-ep-1:action:act-ep-1",
        json.dumps({"action_id": "act-ep-1", "status": "approved", "approved_halt_epoch": 0}),
    )

    with TestClient(app) as client:
        client.headers.update(headers)
        p_resp = client.post("/v1/system/pause", json={"actor": "admin", "reason": "maintenance"})
        assert p_resp.status_code == 200
        assert p_resp.json()["halt_epoch"] == 1

        # Blocked while paused
        with pytest.raises(PermissionError, match="global standby"):
            await claim_action_execution(r, "inc-ep-1", "act-ep-1", "restart_pod")

        r_resp = client.post("/v1/system/resume", json={"actor": "admin"})
        assert r_resp.status_code == 200
        assert r_resp.json()["halt_epoch"] == 2

    # Still blocked even after resume because approved_halt_epoch (0) != current epoch (2)
    with pytest.raises(PermissionError, match="epoch"):
        await claim_action_execution(r, "inc-ep-1", "act-ep-1", "restart_pod")

    # Fresh approval stamped with current epoch (2) succeeds and acquires lease
    r.set(
        "incident:inc-ep-1:action:act-ep-2",
        json.dumps({"action_id": "act-ep-2", "status": "approved", "approved_halt_epoch": 2}),
    )
    nonce = await claim_action_execution(r, "inc-ep-1", "act-ep-2", "restart_pod", lease_seconds=30)
    assert nonce
    assert r.get("incident:inc-ep-1:action:act-ep-2:lease:restart_pod") is not None
