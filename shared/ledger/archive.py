"""Modular Write-Once-Read-Many (WORM) archive exporters for Aegis ledgers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
from typing import Any, Callable, Dict, List, Optional, Protocol, Tuple, runtime_checkable

from shared.config.schemas import LedgerArchiveConfig
from shared.ledger.writer import GENESIS_HASH, verify_ledger_chain
from shared.models.ledger import IncidentReport, LedgerEntry


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def compute_bundle_sha256(entries: List[LedgerEntry]) -> str:
    """Compute deterministic SHA-256 digest of serialized LedgerEntry items."""
    serialized = [e.model_dump(mode="json") for e in entries]
    return hashlib.sha256(_canonical_json(serialized).encode("utf-8")).hexdigest()


def sign_manifest_hmac(manifest_without_sig: Dict[str, Any], signing_key: str) -> str:
    """Sign canonical manifest body using HMAC-SHA256."""
    body = _canonical_json(manifest_without_sig).encode("utf-8")
    return hmac.new(signing_key.encode("utf-8"), body, hashlib.sha256).hexdigest()


def build_archive_manifest(
    incident_id: str,
    entries: List[LedgerEntry],
    signing_key: str = "",
    retention_days: int = 90,
) -> Dict[str, Any]:
    """Construct a tamper-evident archive manifest for an incident ledger bundle."""
    chain_valid, _errors = verify_ledger_chain(entries)
    now = datetime.now(timezone.utc)
    retain_until = now + timedelta(days=max(1, int(retention_days)))
    tip_hash = (entries[-1].entry_hash or "") if entries else GENESIS_HASH

    manifest: Dict[str, Any] = {
        "incident_id": incident_id,
        "entry_count": len(entries),
        "chain_valid": chain_valid,
        "tip_hash": tip_hash,
        "bundle_sha256": compute_bundle_sha256(entries),
        "exported_at": now.isoformat(),
        "retain_until": retain_until.isoformat(),
    }
    if signing_key:
        manifest["hmac_sha256"] = sign_manifest_hmac(manifest, signing_key)
    return manifest


def _resolve_archive_root(storage_path: str) -> Path:
    target_path = Path(storage_path)
    if str(target_path).startswith(("/data", "\\data")) and not Path("/data").exists():
        rel = str(target_path).lstrip("/\\").removeprefix("data").lstrip("/\\")
        return (Path.cwd() / "data" / rel).resolve()
    return target_path


@runtime_checkable
class LedgerArchiver(Protocol):
    """Protocol implemented by all pluggable WORM ledger archive backends."""

    def export(
        self,
        incident_id: str,
        entries: List[LedgerEntry],
        report: Optional[IncidentReport] = None,
        topology_snapshot: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Persist an immutable ledger archive bundle and return metadata."""
        ...

    def verify(self, incident_id: str, signing_key: str = "") -> Tuple[bool, List[str]]:
        """Verify integrity, hash chain, and optional signature of an archived bundle."""
        ...


class LocalWormArchiver:
    """Write-once, read-only local filesystem ledger archiver."""

    def __init__(self, config: LedgerArchiveConfig) -> None:
        self.config = config
        self.base_dir = _resolve_archive_root(config.local_path)

    def _incident_dir(self, incident_id: str) -> Path:
        safe_id = Path(incident_id).name
        if not safe_id or safe_id in (".", "..") or safe_id != incident_id:
            raise ValueError(f"Invalid incident_id for archive path: '{incident_id}'")
        return self.base_dir / safe_id

    def export(
        self,
        incident_id: str,
        entries: List[LedgerEntry],
        report: Optional[IncidentReport] = None,
        topology_snapshot: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Write write-once archive bundle (`ledger_full.json`, `manifest.json`, optional artifacts)."""
        inc_dir = self._incident_dir(incident_id)
        manifest_path = inc_dir / "manifest.json"
        if manifest_path.exists():
            raise FileExistsError(
                f"WORM archive already exists for incident '{incident_id}' at {manifest_path}"
            )

        inc_dir.mkdir(parents=True, exist_ok=True)
        written_files: List[Path] = []

        ledger_path = inc_dir / "ledger_full.json"
        ledger_payload = [e.model_dump(mode="json") for e in entries]
        ledger_path.write_text(json.dumps(ledger_payload, indent=2), encoding="utf-8")
        written_files.append(ledger_path)

        if report is not None:
            report_path = inc_dir / "report.md"
            md_text = getattr(report, "markdown_content", None)
            if md_text:
                report_path.write_text(md_text.strip() + "\n", encoding="utf-8")
            else:
                report_path.write_text(
                    f"# Incident Report — {report.title}\n\n"
                    f"- **Incident ID:** {report.incident_id}\n"
                    f"- **Severity:** {report.severity}\n"
                    f"- **Service:** {report.affected_service} ({report.affected_namespace})\n\n"
                    f"## Root Cause Summary\n{report.root_cause_summary}\n",
                    encoding="utf-8",
                )
            written_files.append(report_path)

        if topology_snapshot is not None:
            topo_path = inc_dir / "topology_snapshot.json"
            topo_path.write_text(json.dumps(topology_snapshot, indent=2, default=str), encoding="utf-8")
            written_files.append(topo_path)

        manifest = build_archive_manifest(
            incident_id=incident_id,
            entries=entries,
            signing_key=self.config.signing_key,
            retention_days=self.config.retention_days,
        )
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        written_files.append(manifest_path)

        if self.config.enforce_readonly:
            ro_mode = stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH
            for path in written_files:
                os.chmod(path, ro_mode)

        return {
            "backend": "local",
            "archive_dir": str(inc_dir),
            "manifest_path": str(manifest_path),
            "manifest": manifest,
        }

    def verify(self, incident_id: str, signing_key: str = "") -> Tuple[bool, List[str]]:
        """Verify archived ledger bundle hash, SHA-256 chain, and HMAC signature."""
        errors: List[str] = []
        inc_dir = self._incident_dir(incident_id)
        ledger_path = inc_dir / "ledger_full.json"
        manifest_path = inc_dir / "manifest.json"

        if not ledger_path.exists():
            return False, [f"Missing archived ledger file: {ledger_path}"]
        if not manifest_path.exists():
            return False, [f"Missing archived manifest file: {manifest_path}"]

        try:
            raw_entries = json.loads(ledger_path.read_text(encoding="utf-8"))
            entries = [LedgerEntry.model_validate(item) for item in raw_entries]
        except Exception as exc:
            return False, [f"Failed to parse archived ledger: {exc}"]

        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return False, [f"Failed to parse archived manifest: {exc}"]

        if not isinstance(manifest, dict):
            return False, ["Manifest must be a JSON object"]

        if manifest.get("incident_id") != incident_id:
            errors.append(f"Manifest incident_id mismatch: {manifest.get('incident_id')} != {incident_id}")

        actual_bundle_hash = compute_bundle_sha256(entries)
        if manifest.get("bundle_sha256") != actual_bundle_hash:
            errors.append("bundle_sha256 mismatch against archived ledger_full.json")

        chain_ok, chain_errors = verify_ledger_chain(entries)
        if not chain_ok:
            errors.extend(chain_errors)

        expected_tip = (entries[-1].entry_hash or "") if entries else GENESIS_HASH
        if manifest.get("tip_hash") != expected_tip:
            errors.append("tip_hash mismatch against archived ledger tail")

        effective_key = signing_key or self.config.signing_key
        sig = manifest.get("hmac_sha256")
        if sig is not None:
            if not effective_key:
                errors.append("Manifest contains hmac_sha256 signature but no signing_key was provided")
            else:
                unsigned = {k: v for k, v in manifest.items() if k != "hmac_sha256"}
                expected_sig = sign_manifest_hmac(unsigned, effective_key)
                if not hmac.compare_digest(str(sig), expected_sig):
                    errors.append("HMAC-SHA256 signature verification failed")
        elif effective_key:
            errors.append("signing_key provided for verification, but manifest is unsigned")

        return (len(errors) == 0), errors


_ARCHIVER_REGISTRY: Dict[str, Callable[[LedgerArchiveConfig], LedgerArchiver]] = {}


def register_archiver(
    name: str,
    factory: Callable[[LedgerArchiveConfig], LedgerArchiver],
) -> None:
    """Register a modular WORM archive backend factory under `name`."""
    cleaned = name.strip().lower()
    if not cleaned:
        raise ValueError("Archiver backend name cannot be empty")
    _ARCHIVER_REGISTRY[cleaned] = factory


def list_registered_archivers() -> List[str]:
    """Return sorted registered archive backend identifiers."""
    return sorted(_ARCHIVER_REGISTRY.keys())


def build_archiver(config: LedgerArchiveConfig) -> LedgerArchiver:
    """Instantiate the configured WORM ledger archiver backend."""
    key = (config.backend or "local").strip().lower()
    factory = _ARCHIVER_REGISTRY.get(key)
    if factory is None:
        raise ValueError(
            f"Unsupported ledger archive backend '{config.backend}'. "
            f"Registered backends: {list_registered_archivers()}"
        )
    return factory(config)


register_archiver("local", LocalWormArchiver)

