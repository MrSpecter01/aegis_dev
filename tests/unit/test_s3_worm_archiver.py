"""Unit tests for the S3 Object Lock WORM ledger archive backend."""

from datetime import datetime, timezone
import json
from pathlib import Path
import threading
from typing import Any, Dict, List

import pytest

from shared.config.loader import load_system_config
from shared.config.schemas import LedgerArchiveConfig
from shared.ledger.archive import (
    S3ObjectLockArchiver,
    build_archiver,
    list_registered_archivers,
)
from shared.ledger.writer import GENESIS_HASH, compute_entry_hash
from shared.models.enums import IncidentState
from shared.models.ledger import IncidentReport, LedgerEntry


class _FakeBody:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self) -> bytes:
        return self._data


class _FakePreconditionError(Exception):
    def __init__(self, key: str) -> None:
        super().__init__(f"PreconditionFailed: {key}")
        self.response = {
            "Error": {"Code": "PreconditionFailed", "Message": "At least one pre-condition failed"},
            "ResponseMetadata": {"HTTPStatusCode": 412},
        }


class _FakeS3Client:
    def __init__(
        self,
        *,
        object_lock_enabled: str = "Enabled",
        versioning_status: str = "Enabled",
    ) -> None:
        self._lock = threading.Lock()
        self.objects: Dict[tuple[str, str], Dict[str, Any]] = {}
        self.versions: Dict[tuple[str, str], int] = {}
        self.put_calls: List[Dict[str, Any]] = []
        self.object_lock_enabled = object_lock_enabled
        self.versioning_status = versioning_status

    def put_object(self, **kwargs: Any) -> Dict[str, Any]:
        bucket = kwargs["Bucket"]
        key = kwargs["Key"]
        with self._lock:
            if kwargs.get("IfNoneMatch") == "*" and (bucket, key) in self.objects:
                raise _FakePreconditionError(key)
            self.put_calls.append(dict(kwargs))
            self.objects[(bucket, key)] = dict(kwargs)
            self.versions[(bucket, key)] = self.versions.get((bucket, key), 0) + 1
            return {"ETag": '"fake-etag"'}

    def head_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        with self._lock:
            if (Bucket, Key) not in self.objects:
                raise FileNotFoundError(f"NoSuchKey: {Bucket}/{Key}")
            return {"ContentLength": len(self.objects[(Bucket, Key)]["Body"])}

    def get_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        with self._lock:
            if (Bucket, Key) not in self.objects:
                raise FileNotFoundError(f"NoSuchKey: {Bucket}/{Key}")
            return {"Body": _FakeBody(self.objects[(Bucket, Key)]["Body"])}

    def get_object_lock_configuration(self, Bucket: str) -> Dict[str, Any]:
        return {"ObjectLockConfiguration": {"ObjectLockEnabled": self.object_lock_enabled}}

    def get_bucket_versioning(self, Bucket: str) -> Dict[str, Any]:
        return {"Status": self.versioning_status}


def _make_entry(incident_id: str, idx: int, prev_hash: str = GENESIS_HASH) -> LedgerEntry:
    entry = LedgerEntry(
        entry_id=f"led-s3-{idx}",
        incident_id=incident_id,
        timestamp=datetime(2026, 12, 15, 10, 0, idx % 60, tzinfo=timezone.utc),
        state=IncidentState.TRIAGE,
        event_type=f"evt_{idx}",
        source="unit_test",
        details={"idx": idx},
        prev_hash=prev_hash,
    )
    entry.entry_hash = compute_entry_hash(entry, prev_hash)
    return entry


def _make_report(incident_id: str) -> IncidentReport:
    now = datetime(2026, 12, 15, 10, 5, 0, tzinfo=timezone.utc)
    return IncidentReport(
        incident_id=incident_id,
        title="S3 WORM Postmortem",
        severity="P2",
        affected_service="cartservice",
        affected_namespace="boutique",
        start_time=now,
        end_time=now,
        duration_seconds=60.0,
        root_cause_summary="Transient OOM",
        timeline=[],
        remediation_summary="Restarted pod",
        lessons_learned=[],
        markdown_content="# Postmortem\nVerified.\n",
    )


def test_s3_worm_archiver_registered_and_buildable():
    registered = list_registered_archivers()
    assert "local" in registered
    assert "s3" in registered
    assert "s3_object_lock" in registered

    cfg = LedgerArchiveConfig(
        enabled=True,
        backend="s3",
        backend_options={"bucket": "aegis-worm-audit", "prefix": "prod/ledgers"},
    )
    archiver = build_archiver(cfg)
    assert isinstance(archiver, S3ObjectLockArchiver)
    assert archiver.bucket == "aegis-worm-audit"
    assert archiver.prefix == "prod/ledgers"
    assert archiver.object_lock_mode == "COMPLIANCE"


def test_s3_worm_archiver_validates_options():
    with pytest.raises(ValueError, match="backend_options\\['bucket'\\]"):
        S3ObjectLockArchiver(LedgerArchiveConfig(enabled=True, backend="s3", backend_options={}))

    with pytest.raises(ValueError, match="object_lock_mode"):
        S3ObjectLockArchiver(
            LedgerArchiveConfig(
                enabled=True,
                backend="s3",
                backend_options={"bucket": "b", "object_lock_mode": "INVALID"},
            )
        )


def test_s3_worm_export_and_verify_with_object_lock_and_hmac(monkeypatch):
    monkeypatch.delenv("AEGIS_ENV", raising=False)
    fake_s3 = _FakeS3Client()
    cfg = LedgerArchiveConfig(
        enabled=True,
        backend="s3",
        signing_key="super-secret-hmac-key",
        retention_days=365,
        backend_options={
            "bucket": "aegis-worm-bucket",
            "prefix": "/audit/incidents/",
            "object_lock_mode": "governance",
            "kms_key_id": "arn:aws:kms:us-east-1:123456789012:key/abc",
        },
    )
    archiver = S3ObjectLockArchiver(cfg, s3_client=fake_s3)

    inc_id = "inc-s3-001"
    e1 = _make_entry(inc_id, 1)
    e2 = _make_entry(inc_id, 2, prev_hash=e1.entry_hash or GENESIS_HASH)
    result = archiver.export(
        inc_id,
        [e1, e2],
        report=_make_report(inc_id),
        topology_snapshot={"nodes": ["cartservice"]},
    )

    assert result["backend"] == "s3"
    assert result["storage_semantics"] == "s3_object_lock_worm"
    assert result["bucket"] == "aegis-worm-bucket"
    assert result["object_lock_mode"] == "GOVERNANCE"
    assert result["manifest_key"] == "audit/incidents/inc-s3-001/manifest.json"

    uploaded_keys = [c["Key"] for c in fake_s3.put_calls]
    assert uploaded_keys == [
        "audit/incidents/inc-s3-001/ledger_full.json",
        "audit/incidents/inc-s3-001/report.md",
        "audit/incidents/inc-s3-001/topology_snapshot.json",
        "audit/incidents/inc-s3-001/manifest.json",
    ]
    for call in fake_s3.put_calls:
        assert call["ObjectLockMode"] == "GOVERNANCE"
        assert call["IfNoneMatch"] == "*"
        assert isinstance(call["ObjectLockRetainUntilDate"], datetime)
        assert call["ChecksumSHA256"]
        assert call["ServerSideEncryption"] == "aws:kms"
        assert call["SSEKMSKeyId"] == "arn:aws:kms:us-east-1:123456789012:key/abc"

    ok, errors = archiver.verify(inc_id)
    assert ok is True and errors == []

    # Wrong signing key fails verification
    ok_bad_sig, sig_errors = archiver.verify(inc_id, signing_key="wrong-key")
    assert ok_bad_sig is False
    assert any("HMAC-SHA256" in err for err in sig_errors)

    # Duplicate verified export raises FileExistsError
    with pytest.raises(FileExistsError, match="Verified S3 WORM archive already exists"):
        archiver.export(inc_id, [e1, e2])


def test_s3_worm_rejects_broken_chain_and_detects_tampering(monkeypatch):
    monkeypatch.delenv("AEGIS_ENV", raising=False)
    fake_s3 = _FakeS3Client()
    cfg = LedgerArchiveConfig(
        enabled=True,
        backend="s3",
        backend_options={"bucket": "aegis-worm-bucket"},
    )
    archiver = S3ObjectLockArchiver(cfg, s3_client=fake_s3)

    inc_id = "inc-s3-bad"
    e1 = _make_entry(inc_id, 1)
    e1.details["tampered"] = True
    with pytest.raises(ValueError, match="broken ledger hash chain"):
        archiver.export(inc_id, [e1])
    assert fake_s3.put_calls == []

    # Export valid bundle, then tamper with stored ledger object
    e_ok = _make_entry("inc-s3-tamper", 1)
    archiver.export("inc-s3-tamper", [e_ok])
    ledger_key = "aegis-ledger-archive/inc-s3-tamper/ledger_full.json"
    stored_list = json.loads(fake_s3.objects[("aegis-worm-bucket", ledger_key)]["Body"].decode("utf-8"))
    stored_list[0]["details"]["tampered"] = True
    fake_s3.objects[("aegis-worm-bucket", ledger_key)]["Body"] = json.dumps(stored_list).encode("utf-8")

    ok, errors = archiver.verify("inc-s3-tamper")
    assert ok is False
    assert any("bundle_sha256 mismatch" in err for err in errors)


def test_s3_worm_env_vars_populate_backend_options(tmp_path: Path, monkeypatch):
    cfg_path = tmp_path / "system.yaml"
    cfg_path.write_text("system:\n  environment: development\n", encoding="utf-8")

    monkeypatch.setenv("AEGIS_LEDGER_ARCHIVE_ENABLED", "true")
    monkeypatch.setenv("AEGIS_LEDGER_ARCHIVE_BACKEND", "s3")
    monkeypatch.setenv("AEGIS_LEDGER_ARCHIVE_S3_BUCKET", "env-worm-bucket")
    monkeypatch.setenv("AEGIS_LEDGER_ARCHIVE_S3_PREFIX", "custom-prefix")
    monkeypatch.setenv("AEGIS_LEDGER_ARCHIVE_S3_REGION", "us-west-2")
    monkeypatch.setenv("AEGIS_LEDGER_ARCHIVE_S3_ENDPOINT_URL", "http://minio:9000")
    monkeypatch.setenv("AEGIS_LEDGER_ARCHIVE_S3_OBJECT_LOCK_MODE", "GOVERNANCE")
    monkeypatch.setenv("AEGIS_LEDGER_ARCHIVE_S3_KMS_KEY_ID", "alias/aegis-worm")

    loaded = load_system_config(cfg_path)
    assert loaded.ledger.archive.enabled is True
    assert loaded.ledger.archive.backend == "s3"
    assert loaded.ledger.archive.backend_options == {
        "bucket": "env-worm-bucket",
        "prefix": "custom-prefix",
        "region": "us-west-2",
        "endpoint_url": "http://minio:9000",
        "object_lock_mode": "GOVERNANCE",
        "kms_key_id": "alias/aegis-worm",
    }


def test_s3_worm_concurrent_exports_prevent_multiple_versions(monkeypatch):
    monkeypatch.delenv("AEGIS_ENV", raising=False)
    fake_s3 = _FakeS3Client()
    barrier = threading.Barrier(2)
    orig_head = fake_s3.head_object

    def _racy_head(Bucket: str, Key: str):
        try:
            return orig_head(Bucket=Bucket, Key=Key)
        except FileNotFoundError:
            # Synchronize two concurrent exporters right after both observe no manifest
            barrier.wait(timeout=5)
            raise

    fake_s3.head_object = _racy_head  # type: ignore[method-assign]

    cfg = LedgerArchiveConfig(
        enabled=True,
        backend="s3",
        signing_key="race-key",
        backend_options={"bucket": "aegis-worm-bucket"},
    )
    archiver_a = S3ObjectLockArchiver(cfg, s3_client=fake_s3)
    archiver_b = S3ObjectLockArchiver(cfg, s3_client=fake_s3)

    inc_id = "inc-s3-race"
    e1 = _make_entry(inc_id, 1)

    outcomes: List[str] = []

    def _run(arch: S3ObjectLockArchiver) -> None:
        try:
            arch.export(inc_id, [e1])
            outcomes.append("created")
        except FileExistsError:
            outcomes.append("exists")

    t1 = threading.Thread(target=_run, args=(archiver_a,))
    t2 = threading.Thread(target=_run, args=(archiver_b,))
    t1.start()
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)

    assert sorted(outcomes) == ["created", "exists"]
    assert fake_s3.versions[("aegis-worm-bucket", f"aegis-ledger-archive/{inc_id}/ledger_full.json")] == 1
    assert fake_s3.versions[("aegis-worm-bucket", f"aegis-ledger-archive/{inc_id}/manifest.json")] == 1
    ok, errors = archiver_a.verify(inc_id)
    assert ok is True and errors == []


def test_s3_worm_concurrent_partial_conflict_raises_runtime_error(monkeypatch):
    monkeypatch.delenv("AEGIS_ENV", raising=False)
    fake_s3 = _FakeS3Client()
    inc_id = "inc-s3-partial-race"
    ledger_key = f"aegis-ledger-archive/{inc_id}/ledger_full.json"
    # Pre-seed ledger_full.json without manifest.json to simulate an in-flight writer
    fake_s3.put_object(Bucket="aegis-worm-bucket", Key=ledger_key, Body=b"[]")

    cfg = LedgerArchiveConfig(
        enabled=True,
        backend="s3",
        backend_options={"bucket": "aegis-worm-bucket"},
    )
    archiver = S3ObjectLockArchiver(cfg, s3_client=fake_s3)
    e1 = _make_entry(inc_id, 1)

    with pytest.raises(RuntimeError, match="Concurrent or partial S3 archive write detected"):
        archiver.export(inc_id, [e1])


def test_s3_worm_verify_bucket_configuration_checks_object_lock_and_versioning(monkeypatch):
    monkeypatch.delenv("AEGIS_ENV", raising=False)
    good_s3 = _FakeS3Client(object_lock_enabled="Enabled", versioning_status="Enabled")
    cfg = LedgerArchiveConfig(
        enabled=True,
        backend="s3",
        backend_options={"bucket": "aegis-worm-bucket", "verify_bucket_on_export": True},
    )
    good_archiver = S3ObjectLockArchiver(cfg, s3_client=good_s3)
    info = good_archiver.verify_bucket_configuration()
    assert info == {
        "bucket": "aegis-worm-bucket",
        "object_lock_enabled": True,
        "versioning_status": "Enabled",
    }
    res = good_archiver.export("inc-s3-cfg-ok", [_make_entry("inc-s3-cfg-ok", 1)])
    assert res["backend"] == "s3"

    no_lock_s3 = _FakeS3Client(object_lock_enabled="Disabled", versioning_status="Enabled")
    with pytest.raises(RuntimeError, match="Object Lock enabled"):
        S3ObjectLockArchiver(cfg, s3_client=no_lock_s3).export(
            "inc-s3-no-lock", [_make_entry("inc-s3-no-lock", 1)]
        )

    no_ver_s3 = _FakeS3Client(object_lock_enabled="Enabled", versioning_status="Suspended")
    with pytest.raises(RuntimeError, match="Versioning enabled"):
        S3ObjectLockArchiver(cfg, s3_client=no_ver_s3).export(
            "inc-s3-no-ver", [_make_entry("inc-s3-no-ver", 1)]
        )
