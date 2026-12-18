"""Modular tamper-evident and WORM archive exporters for Aegis ledgers."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import stat
import time
from typing import Any, Callable, Dict, List, Optional, Protocol, Tuple, runtime_checkable
import uuid

from shared.config.schemas import LedgerArchiveConfig
from shared.ledger.writer import GENESIS_HASH, verify_ledger_chain
from shared.models.ledger import IncidentReport, LedgerEntry
from shared.redis_runtime import is_production_env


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
    chain_valid, errors = verify_ledger_chain(entries)
    if not chain_valid:
        raise ValueError(
            f"Refusing to archive incident '{incident_id}': broken ledger hash chain ({'; '.join(errors)})"
        )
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


def _validate_archive_incident_id(incident_id: str) -> str:
    safe_id = Path(incident_id).name
    if not safe_id or safe_id in (".", "..") or safe_id != incident_id:
        raise ValueError(f"Invalid incident_id for archive path: '{incident_id}'")
    return safe_id


def _render_report_markdown(report: IncidentReport) -> str:
    md_text = getattr(report, "markdown_content", None)
    if md_text:
        return md_text.strip() + "\n"
    return (
        f"# Incident Report — {report.title}\n\n"
        f"- **Incident ID:** {report.incident_id}\n"
        f"- **Severity:** {report.severity}\n"
        f"- **Service:** {report.affected_service} ({report.affected_namespace})\n\n"
        f"## Root Cause Summary\n{report.root_cause_summary}\n"
    )


def _require_signing_key_if_enforced(config: LedgerArchiveConfig) -> None:
    env_mode = (os.getenv("AEGIS_ENV") or "").strip().lower()
    require_key = env_mode == "production" or bool(getattr(config, "require_signing_key", False))
    if require_key and not (config.signing_key or "").strip():
        raise ValueError("Ledger archive signing_key is required in production or enforced mode")


def _verify_archive_bundle(
    incident_id: str,
    entries: List[LedgerEntry],
    manifest: Any,
    effective_signing_key: str,
) -> List[str]:
    """Validate manifest metadata, bundle digest, ledger chain, and HMAC signature."""
    if not isinstance(manifest, dict):
        return ["Manifest must be a JSON object"]

    errors: List[str] = []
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

    sig = manifest.get("hmac_sha256")
    if sig is not None:
        if not effective_signing_key:
            errors.append("Manifest contains hmac_sha256 signature but no signing_key was provided")
        else:
            unsigned = {k: v for k, v in manifest.items() if k != "hmac_sha256"}
            expected_sig = sign_manifest_hmac(unsigned, effective_signing_key)
            if not hmac.compare_digest(str(sig), expected_sig):
                errors.append("HMAC-SHA256 signature verification failed")
    elif effective_signing_key:
        errors.append("signing_key provided for verification, but manifest is unsigned")

    return errors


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
    """Tamper-evident local filesystem ledger archiver (not hardware/object-lock WORM)."""

    def __init__(self, config: LedgerArchiveConfig) -> None:
        self.config = config
        self.base_dir = _resolve_archive_root(config.local_path)

    def _incident_dir(self, incident_id: str) -> Path:
        return self.base_dir / _validate_archive_incident_id(incident_id)

    @staticmethod
    def _write_and_fsync(path: Path, content: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())

    @staticmethod
    def _cleanup_staging(staging_dir: Path) -> None:
        if not staging_dir.exists():
            return
        for root, dirs, files in os.walk(staging_dir):
            for name in files:
                try:
                    os.chmod(Path(root) / name, stat.S_IREAD | stat.S_IWRITE)
                except OSError:
                    pass
            for name in dirs:
                try:
                    os.chmod(Path(root) / name, stat.S_IRWXU)
                except OSError:
                    pass
        shutil.rmtree(staging_dir, ignore_errors=True)

    def export(
        self,
        incident_id: str,
        entries: List[LedgerEntry],
        report: Optional[IncidentReport] = None,
        topology_snapshot: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Atomically stage and publish a tamper-evident local archive bundle."""
        _require_signing_key_if_enforced(self.config)

        chain_valid, chain_errors = verify_ledger_chain(entries)
        if not chain_valid:
            raise ValueError(
                f"Refusing to export archive for incident '{incident_id}': broken ledger hash chain ({'; '.join(chain_errors)})"
            )

        inc_dir = self._incident_dir(incident_id)
        if inc_dir.exists():
            ok, errs = self.verify(incident_id)
            if ok:
                raise FileExistsError(
                    f"Verified archive already exists for incident '{incident_id}' at {inc_dir}"
                )
            raise RuntimeError(
                f"Existing archive directory for '{incident_id}' is partial or corrupt: {errs}"
            )

        self.base_dir.mkdir(parents=True, exist_ok=True)
        staging_dir = self.base_dir / f".staging-{inc_dir.name}-{uuid.uuid4().hex[:12]}"
        staging_dir.mkdir(parents=True, exist_ok=False)
        written_files: List[Path] = []

        try:
            ledger_path = staging_dir / "ledger_full.json"
            ledger_payload = [e.model_dump(mode="json") for e in entries]
            self._write_and_fsync(ledger_path, json.dumps(ledger_payload, indent=2))
            written_files.append(ledger_path)

            if report is not None:
                report_path = staging_dir / "report.md"
                self._write_and_fsync(report_path, _render_report_markdown(report))
                written_files.append(report_path)

            if topology_snapshot is not None:
                topo_path = staging_dir / "topology_snapshot.json"
                self._write_and_fsync(topo_path, json.dumps(topology_snapshot, indent=2, default=str))
                written_files.append(topo_path)

            manifest = build_archive_manifest(
                incident_id=incident_id,
                entries=entries,
                signing_key=self.config.signing_key,
                retention_days=self.config.retention_days,
            )
            staged_manifest_path = staging_dir / "manifest.json"
            self._write_and_fsync(staged_manifest_path, json.dumps(manifest, indent=2))
            written_files.append(staged_manifest_path)

            if self.config.enforce_readonly:
                ro_mode = stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH
                for path in written_files:
                    os.chmod(path, ro_mode)

            try:
                os.rename(staging_dir, inc_dir)
            except OSError as exc:
                if inc_dir.exists():
                    ok, errs = self.verify(incident_id)
                    if ok:
                        raise FileExistsError(
                            f"Verified archive already exists for incident '{incident_id}' at {inc_dir}"
                        ) from exc
                    raise RuntimeError(
                        f"Concurrent or partial archive directory exists for '{incident_id}': {errs}"
                    ) from exc
                raise
        except Exception:
            self._cleanup_staging(staging_dir)
            raise

        manifest_path = inc_dir / "manifest.json"
        return {
            "backend": "local",
            "storage_semantics": "tamper_evident_local",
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

        errors = _verify_archive_bundle(
            incident_id=incident_id,
            entries=entries,
            manifest=manifest,
            effective_signing_key=signing_key or self.config.signing_key,
        )
        return (len(errors) == 0), errors


class S3ObjectLockArchiver:
    """External S3 Object Lock WORM ledger archiver (AWS S3 or S3-compatible endpoint)."""

    def __init__(
        self,
        config: LedgerArchiveConfig,
        s3_client: Optional[Any] = None,
    ) -> None:
        self.config = config
        opts = dict(getattr(config, "backend_options", None) or {})
        self.bucket = str(opts.get("bucket") or "").strip()
        if not self.bucket:
            raise ValueError("S3ObjectLockArchiver requires backend_options['bucket']")
        raw_prefix = "aegis-ledger-archive" if opts.get("prefix") is None else str(opts.get("prefix"))
        self.prefix = raw_prefix.strip().strip("/")
        self.region = str(opts.get("region") or "").strip() or None
        self.endpoint_url = str(opts.get("endpoint_url") or "").strip() or None
        self.object_lock_mode = str(opts.get("object_lock_mode") or "COMPLIANCE").strip().upper()
        if self.object_lock_mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise ValueError(
                f"Invalid S3 object_lock_mode '{self.object_lock_mode}'; expected COMPLIANCE or GOVERNANCE"
            )
        self.kms_key_id = str(opts.get("kms_key_id") or "").strip() or None
        default_verify_bucket = is_production_env()
        self.verify_bucket_on_export = bool(opts.get("verify_bucket_on_export", default_verify_bucket))
        self._s3_client = s3_client

    def _get_client(self) -> Any:
        if self._s3_client is not None:
            return self._s3_client
        try:
            import boto3  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "boto3 is required for the 's3' ledger archive backend. "
                "Install with 'uv sync --extra s3' or 'pip install boto3'."
            ) from exc
        kwargs: Dict[str, Any] = {}
        if self.region:
            kwargs["region_name"] = self.region
        if self.endpoint_url:
            kwargs["endpoint_url"] = self.endpoint_url
        self._s3_client = boto3.client("s3", **kwargs)
        return self._s3_client

    def _object_key(self, incident_id: str, filename: str) -> str:
        safe_id = _validate_archive_incident_id(incident_id)
        if self.prefix:
            return f"{self.prefix}/{safe_id}/{filename}"
        return f"{safe_id}/{filename}"

    @staticmethod
    def _is_not_found(exc: Exception) -> bool:
        if isinstance(exc, FileNotFoundError):
            return True
        resp = getattr(exc, "response", None)
        if isinstance(resp, dict):
            code = str(resp.get("Error", {}).get("Code") or "")
            if code in ("404", "NoSuchKey", "NotFound"):
                return True
        return False

    @staticmethod
    def _is_precondition_failed(exc: Exception) -> bool:
        if isinstance(exc, FileExistsError):
            return True
        resp = getattr(exc, "response", None)
        if isinstance(resp, dict):
            code = str(resp.get("Error", {}).get("Code") or "")
            status = resp.get("ResponseMetadata", {}).get("HTTPStatusCode")
            if code in ("PreconditionFailed", "412", "ConditionalRequestConflict", "409") or status in (412, 409):
                return True
        return False

    def verify_bucket_configuration(self) -> Dict[str, Any]:
        """Verify that the target S3 bucket has Object Lock and Versioning enabled."""
        client = self._get_client()
        try:
            lock_resp = client.get_object_lock_configuration(Bucket=self.bucket)
        except Exception as exc:
            raise RuntimeError(
                f"S3 bucket '{self.bucket}' Object Lock configuration check failed: {exc}"
            ) from exc
        lock_cfg = lock_resp.get("ObjectLockConfiguration") if isinstance(lock_resp, dict) else None
        lock_enabled = (lock_cfg or {}).get("ObjectLockEnabled") if isinstance(lock_cfg, dict) else None
        if lock_enabled != "Enabled":
            raise RuntimeError(
                f"S3 bucket '{self.bucket}' does not have Object Lock enabled (ObjectLockEnabled={lock_enabled!r})"
            )

        try:
            ver_resp = client.get_bucket_versioning(Bucket=self.bucket)
        except Exception as exc:
            raise RuntimeError(
                f"S3 bucket '{self.bucket}' Versioning configuration check failed: {exc}"
            ) from exc
        ver_status = ver_resp.get("Status") if isinstance(ver_resp, dict) else None
        if ver_status != "Enabled":
            raise RuntimeError(
                f"S3 bucket '{self.bucket}' does not have Versioning enabled (Status={ver_status!r})"
            )

        return {
            "bucket": self.bucket,
            "object_lock_enabled": True,
            "versioning_status": ver_status,
        }

    def _put_locked_object(
        self,
        client: Any,
        key: str,
        text: str,
        content_type: str,
        retain_until: datetime,
        if_none_match: bool = True,
    ) -> None:
        body = text.encode("utf-8")
        checksum_sha256 = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
        put_kwargs: Dict[str, Any] = {
            "Bucket": self.bucket,
            "Key": key,
            "Body": body,
            "ContentType": content_type,
            "ObjectLockMode": self.object_lock_mode,
            "ObjectLockRetainUntilDate": retain_until,
            "ChecksumSHA256": checksum_sha256,
        }
        if if_none_match:
            put_kwargs["IfNoneMatch"] = "*"
        if self.kms_key_id:
            put_kwargs["ServerSideEncryption"] = "aws:kms"
            put_kwargs["SSEKMSKeyId"] = self.kms_key_id
        client.put_object(**put_kwargs)

    def _read_text_object(self, client: Any, key: str) -> str:
        resp = client.get_object(Bucket=self.bucket, Key=key)
        raw_body = resp["Body"].read()
        if isinstance(raw_body, (bytes, bytearray)):
            return raw_body.decode("utf-8")
        return str(raw_body)

    def export(
        self,
        incident_id: str,
        entries: List[LedgerEntry],
        report: Optional[IncidentReport] = None,
        topology_snapshot: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Validate, sign, and upload an Object-Lock-protected ledger bundle to S3."""
        _require_signing_key_if_enforced(self.config)
        safe_id = _validate_archive_incident_id(incident_id)

        chain_valid, chain_errors = verify_ledger_chain(entries)
        if not chain_valid:
            raise ValueError(
                f"Refusing to export archive for incident '{safe_id}': "
                f"broken ledger hash chain ({'; '.join(chain_errors)})"
            )

        client = self._get_client()
        if self.verify_bucket_on_export:
            self.verify_bucket_configuration()
        manifest_key = self._object_key(safe_id, "manifest.json")
        manifest_exists = False
        try:
            client.head_object(Bucket=self.bucket, Key=manifest_key)
            manifest_exists = True
        except Exception as exc:
            if not self._is_not_found(exc):
                raise

        if manifest_exists:
            ok, errs = self.verify(safe_id)
            if ok:
                raise FileExistsError(
                    f"Verified S3 WORM archive already exists for incident '{safe_id}' at s3://{self.bucket}/{manifest_key}"
                )
            raise RuntimeError(
                f"Existing S3 archive for '{safe_id}' is partial or corrupt: {errs}"
            )

        manifest = build_archive_manifest(
            incident_id=safe_id,
            entries=entries,
            signing_key=self.config.signing_key,
            retention_days=self.config.retention_days,
        )
        retain_until_dt = datetime.fromisoformat(manifest["retain_until"])

        ledger_payload = [e.model_dump(mode="json") for e in entries]
        try:
            self._put_locked_object(
                client,
                self._object_key(safe_id, "ledger_full.json"),
                json.dumps(ledger_payload, indent=2),
                "application/json",
                retain_until_dt,
            )
            if report is not None:
                self._put_locked_object(
                    client,
                    self._object_key(safe_id, "report.md"),
                    _render_report_markdown(report),
                    "text/markdown; charset=utf-8",
                    retain_until_dt,
                )
            if topology_snapshot is not None:
                self._put_locked_object(
                    client,
                    self._object_key(safe_id, "topology_snapshot.json"),
                    json.dumps(topology_snapshot, indent=2, default=str),
                    "application/json",
                    retain_until_dt,
                )
            self._put_locked_object(
                client,
                manifest_key,
                json.dumps(manifest, indent=2),
                "application/json",
                retain_until_dt,
            )
        except Exception as exc:
            if self._is_precondition_failed(exc):
                ok, errs = self.verify(safe_id)
                if not ok and any("Missing archived manifest object" in e for e in errs):
                    # Concurrent exporter may have just written ledger_full.json and be writing manifest.json.
                    for _ in range(3):
                        time.sleep(0.05)
                        ok, errs = self.verify(safe_id)
                        if ok:
                            break
                if ok:
                    raise FileExistsError(
                        f"Verified S3 WORM archive already exists for incident '{safe_id}' at s3://{self.bucket}/{manifest_key}"
                    ) from exc
                raise RuntimeError(
                    f"Concurrent or partial S3 archive write detected for '{safe_id}': {errs}"
                ) from exc
            raise

        incident_prefix = f"{self.prefix}/{safe_id}" if self.prefix else safe_id
        return {
            "backend": "s3",
            "storage_semantics": "s3_object_lock_worm",
            "bucket": self.bucket,
            "prefix": incident_prefix,
            "manifest_key": manifest_key,
            "object_lock_mode": self.object_lock_mode,
            "manifest": manifest,
        }

    def verify(self, incident_id: str, signing_key: str = "") -> Tuple[bool, List[str]]:
        """Download and verify archived S3 ledger bundle hash, chain, and HMAC signature."""
        safe_id = _validate_archive_incident_id(incident_id)
        client = self._get_client()
        ledger_key = self._object_key(safe_id, "ledger_full.json")
        manifest_key = self._object_key(safe_id, "manifest.json")

        try:
            raw_ledger = self._read_text_object(client, ledger_key)
        except Exception as exc:
            if self._is_not_found(exc):
                return False, [f"Missing archived ledger object: s3://{self.bucket}/{ledger_key}"]
            return False, [f"Failed to read archived ledger object: {exc}"]

        try:
            raw_manifest = self._read_text_object(client, manifest_key)
        except Exception as exc:
            if self._is_not_found(exc):
                return False, [f"Missing archived manifest object: s3://{self.bucket}/{manifest_key}"]
            return False, [f"Failed to read archived manifest object: {exc}"]

        try:
            parsed_entries = json.loads(raw_ledger)
            entries = [LedgerEntry.model_validate(item) for item in parsed_entries]
        except Exception as exc:
            return False, [f"Failed to parse archived ledger: {exc}"]

        try:
            manifest = json.loads(raw_manifest)
        except Exception as exc:
            return False, [f"Failed to parse archived manifest: {exc}"]

        errors = _verify_archive_bundle(
            incident_id=safe_id,
            entries=entries,
            manifest=manifest,
            effective_signing_key=signing_key or self.config.signing_key,
        )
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
register_archiver("s3", S3ObjectLockArchiver)
register_archiver("s3_object_lock", S3ObjectLockArchiver)

