import asyncio
from datetime import timezone
import hashlib
import inspect
import json
import logging
from pathlib import Path
from typing import Any, List, Optional, Set, Tuple
import redis

from shared.models.ledger import LedgerEntry, IncidentReport

logger = logging.getLogger(__name__)
GENESIS_HASH = "0" * 64
_PENDING_LEDGER_TASKS: Set[asyncio.Task[Any]] = set()


def compute_entry_hash(entry: LedgerEntry, prev_hash: str) -> str:
    """Compute deterministic SHA-256 digest over a LedgerEntry and its predecessor hash."""
    ts = entry.timestamp
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    payload = {
        "entry_id": entry.entry_id,
        "incident_id": entry.incident_id,
        "timestamp": ts.astimezone(timezone.utc).isoformat(),
        "state": entry.state.value,
        "event_type": entry.event_type,
        "source": entry.source,
        "details": entry.details,
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_ledger_chain(entries: List[LedgerEntry]) -> Tuple[bool, List[str]]:
    """Verify prev_hash linkage and SHA-256 integrity across ordered LedgerEntry items."""
    errors: List[str] = []
    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries):
        if entry.prev_hash != expected_prev:
            errors.append(
                f"Entry {idx} ({entry.entry_id}): prev_hash mismatch (expected {expected_prev[:12]}, got {str(entry.prev_hash)[:12]})"
            )
        expected_hash = compute_entry_hash(entry, expected_prev)
        if entry.entry_hash != expected_hash:
            errors.append(
                f"Entry {idx} ({entry.entry_id}): entry_hash mismatch (tampered or unchained)"
            )
        expected_prev = entry.entry_hash or expected_hash
    return (len(errors) == 0), errors


def _extract_hash_from_raw(raw: Any) -> str:
    if not isinstance(raw, (str, bytes, bytearray)):
        return GENESIS_HASH
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    try:
        parsed = json.loads(text)
    except Exception:
        return GENESIS_HASH
    if isinstance(parsed, dict) and isinstance(parsed.get("entry_hash"), str) and parsed["entry_hash"]:
        return parsed["entry_hash"]
    return GENESIS_HASH


def _read_last_entry_hash_sync(redis_client: Optional[Any], key: str) -> str:
    if redis_client is None:
        return GENESIS_HASH
    has_pool = getattr(redis_client, "connection_pool", None) is not None
    if has_pool or not isinstance(redis_client, redis.Redis):
        lindex_fn = getattr(redis_client, "lindex", None)
        if callable(lindex_fn) and not asyncio.iscoroutinefunction(lindex_fn):
            try:
                return _extract_hash_from_raw(lindex_fn(key, -1))
            except Exception:
                return GENESIS_HASH
    for attr in ("lists", "storage"):
        store = getattr(redis_client, attr, None)
        if isinstance(store, dict):
            lst = store.get(key)
            if isinstance(lst, list) and lst:
                return _extract_hash_from_raw(lst[-1])
    return GENESIS_HASH


async def _read_last_entry_hash_async(redis_client: Optional[Any], key: str) -> str:
    if redis_client is None:
        return GENESIS_HASH
    lindex_fn = getattr(redis_client, "lindex", None)
    if asyncio.iscoroutinefunction(lindex_fn):
        try:
            raw = await lindex_fn(key, -1)
            return _extract_hash_from_raw(raw)
        except Exception:
            return GENESIS_HASH
    if getattr(redis_client, "connection_pool", None) is not None:
        return await asyncio.to_thread(_read_last_entry_hash_sync, redis_client, key)
    return _read_last_entry_hash_sync(redis_client, key)


def _track_ledger_task(task: asyncio.Task[Any]) -> None:
    _PENDING_LEDGER_TASKS.add(task)

    def _on_done(t: asyncio.Task[Any]) -> None:
        _PENDING_LEDGER_TASKS.discard(t)
        if not t.cancelled():
            exc = t.exception()
            if exc is not None:
                logger.warning("Async ledger append task failed: %s", exc, exc_info=exc)

    task.add_done_callback(_on_done)


def append_ledger_entry(
    redis_client: Optional[Any],
    incident_id: str,
    entry: LedgerEntry,
) -> None:
    key = f"incident:{incident_id}:ledger"
    prev_hash = _read_last_entry_hash_sync(redis_client, key)
    entry.prev_hash = prev_hash
    entry.entry_hash = compute_entry_hash(entry, prev_hash)
    entry_json = entry.model_dump_json()
    if redis_client is not None:
        res = redis_client.rpush(key, entry_json)
        if inspect.isawaitable(res):
            try:
                loop = asyncio.get_running_loop()
                _track_ledger_task(loop.create_task(res))
            except RuntimeError:
                pass


async def append_ledger_entry_async(
    redis_client: Optional[Any],
    incident_id: str,
    entry: LedgerEntry,
) -> None:
    """Await-safe ledger append supporting both async and sync Redis clients."""
    if redis_client is None:
        return
    key = f"incident:{incident_id}:ledger"
    prev_hash = await _read_last_entry_hash_async(redis_client, key)
    entry.prev_hash = prev_hash
    entry.entry_hash = compute_entry_hash(entry, prev_hash)
    entry_json = entry.model_dump_json()
    rpush_fn = getattr(redis_client, "rpush", None)
    if asyncio.iscoroutinefunction(rpush_fn):
        await redis_client.rpush(key, entry_json)
    elif callable(rpush_fn):
        res = await asyncio.to_thread(rpush_fn, key, entry_json)
        if inspect.isawaitable(res):
            await res


def get_ledger_entries(
    redis_client: Optional[redis.Redis],
    incident_id: str,
) -> List[LedgerEntry]:
    if redis_client is None:
        return []
    key = f"incident:{incident_id}:ledger"
    raw_entries = redis_client.lrange(key, 0, -1)
    entries: List[LedgerEntry] = []
    for raw in raw_entries:
        try:
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8")
            entries.append(LedgerEntry.model_validate_json(raw))
        except Exception as exc:
            logger.warning("Failed to validate ledger entry for incident %s: %s", incident_id, exc)
    return entries


def dump_ledger_to_disk(
    storage_path: str,
    incident_id: str,
    entries: List[LedgerEntry],
    report: Optional[IncidentReport] = None,
    topology_snapshot: Optional[dict] = None,
) -> Path:
    target_path = Path(storage_path)
    # If path starts with /data but /data doesn't exist on host, fallback to ./data
    if str(target_path).startswith(("/data", "\\data")) and not Path("/data").exists():
        rel = str(target_path).lstrip("/\\").removeprefix("data").lstrip("/\\")
        target_path = (Path.cwd() / "data" / rel).resolve()

    inc_dir = target_path / incident_id
    inc_dir.mkdir(parents=True, exist_ok=True)

    # 1. Full ledger JSON dump
    ledger_file = inc_dir / "ledger_full.json"
    with open(ledger_file, "w", encoding="utf-8") as f:
        json.dump([e.model_dump(mode="json") for e in entries], f, indent=2)

    # 2. Report Markdown dump
    if report:
        report_file = inc_dir / "report.md"
        with open(report_file, "w", encoding="utf-8") as f:
            if getattr(report, "markdown_content", None):
                f.write(report.markdown_content.strip() + "\n")
            else:
                f.write(f"# Incident Report — {report.title}\n\n")
                f.write(f"- **Incident ID:** {report.incident_id}\n")
                f.write(f"- **Severity:** {report.severity}\n")
                f.write(f"- **Service:** {report.affected_service} ({report.affected_namespace})\n")
                f.write(f"- **Duration:** {report.duration_seconds:.1f}s\n\n")
                f.write(f"## Root Cause Summary\n{report.root_cause_summary}\n\n")
                f.write(f"## Remediation Summary\n{report.remediation_summary}\n\n")
                if report.timeline:
                    f.write("## Timeline\n\n")
                    f.write("| Time | State | Event | Source |\n")
                    f.write("|------|-------|-------|--------|\n")
                    for entry in report.timeline:
                        ts = entry.timestamp.strftime("%H:%M:%S")
                        f.write(f"| {ts} | {entry.state.value} | {entry.event_type} | {entry.source} |\n")
                    f.write("\n")
                if report.action_log:
                    f.write("## Actions Taken\n\n")
                    for action in report.action_log:
                        tool = action.get("tool_name", "unknown")
                        target = action.get("target_resource", "")
                        outcome = action.get("outcome", "")
                        approver = action.get("approver", "")
                        channel = action.get("channel", "")
                        f.write(f"- `{tool}` on `{target}` — approver: {approver} ({channel}) — {outcome}\n")
                    f.write("\n")
                if report.preventative_recommendations:
                    f.write("## Recommendations\n")
                    for rec in report.preventative_recommendations:
                        f.write(f"- {rec}\n")

    # 3. Topology snapshot
    if topology_snapshot:
        topo_file = inc_dir / "topology_snapshot.json"
        with open(topo_file, "w", encoding="utf-8") as f:
            json.dump(topology_snapshot, f, indent=2)

    return inc_dir
