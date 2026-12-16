"""Opt-in live S3 Object Lock integration tests for Review 5 P2 hardening."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import os
import uuid

import pytest

from shared.config.schemas import LedgerArchiveConfig
from shared.ledger.archive import S3ObjectLockArchiver
from shared.ledger.writer import GENESIS_HASH, compute_entry_hash
from shared.models.enums import IncidentState
from shared.models.ledger import IncidentReport, LedgerEntry

_S3_ENDPOINT = (os.getenv("AEGIS_S3_INTEGRATION_ENDPOINT") or "").strip()
_S3_BUCKET = (os.getenv("AEGIS_S3_INTEGRATION_BUCKET") or "aegis-worm-it").strip()
_S3_REGION = (os.getenv("AWS_DEFAULT_REGION") or "us-east-1").strip()
_S3_MODE = (os.getenv("AEGIS_S3_INTEGRATION_LOCK_MODE") or "GOVERNANCE").strip().upper()

pytestmark = pytest.mark.skipif(
    not _S3_ENDPOINT,
    reason="Opt-in S3 Object Lock integration test requires AEGIS_S3_INTEGRATION_ENDPOINT",
)


@pytest.fixture()
def s3_archiver_ctx():
    boto3 = pytest.importorskip("boto3")
    from botocore.exceptions import ClientError

    client = boto3.client(
        "s3",
        endpoint_url=_S3_ENDPOINT,
        region_name=_S3_REGION,
        aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID") or "aegis-minio",
        aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY") or "aegis-minio-dev-secret",
    )

    try:
        client.head_bucket(Bucket=_S3_BUCKET)
    except ClientError:
        create_kwargs = {"Bucket": _S3_BUCKET, "ObjectLockEnabledForBucket": True}
        if _S3_REGION != "us-east-1":
            create_kwargs["CreateBucketConfiguration"] = {"LocationConstraint": _S3_REGION}
        client.create_bucket(**create_kwargs)

    prefix = f"r5-it/{uuid.uuid4().hex[:10]}"
    cfg = LedgerArchiveConfig(
        enabled=True,
        backend="s3",
        signing_key="r5-integration-hmac-key",
        retention_days=1,
        backend_options={
            "bucket": _S3_BUCKET,
            "prefix": prefix,
            "endpoint_url": _S3_ENDPOINT,
            "region": _S3_REGION,
            "object_lock_mode": _S3_MODE,
            "verify_bucket_on_export": True,
        },
    )
    archiver = S3ObjectLockArchiver(cfg, s3_client=client)
    return archiver, client, prefix


def _make_entries(incident_id: str) -> list[LedgerEntry]:
    e1 = LedgerEntry(
        entry_id=f"led-it-{uuid.uuid4().hex[:8]}",
        incident_id=incident_id,
        timestamp=datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc),
        state=IncidentState.TRIAGE,
        event_type="incident_opened",
        source="s3_integration",
        details={"step": 1},
        prev_hash=GENESIS_HASH,
    )
    e1.entry_hash = compute_entry_hash(e1, GENESIS_HASH)
    e2 = LedgerEntry(
        entry_id=f"led-it-{uuid.uuid4().hex[:8]}",
        incident_id=incident_id,
        timestamp=datetime(2026, 12, 15, 12, 1, 0, tzinfo=timezone.utc),
        state=IncidentState.CLOSED,
        event_type="report_delivered",
        source="s3_integration",
        details={"step": 2},
        prev_hash=e1.entry_hash,
    )
    e2.entry_hash = compute_entry_hash(e2, e1.entry_hash)
    return [e1, e2]


def _make_report(incident_id: str) -> IncidentReport:
    now = datetime(2026, 12, 15, 12, 1, 0, tzinfo=timezone.utc)
    return IncidentReport(
        incident_id=incident_id,
        title="Live S3 Object Lock Test",
        severity="P2",
        affected_service="cartservice",
        affected_namespace="boutique",
        start_time=now,
        end_time=now,
        duration_seconds=60.0,
        root_cause_summary="Integration verification",
        timeline=[],
        remediation_summary="Verified WORM lock",
        lessons_learned=[],
        markdown_content="# Integration Report\nVerified.\n",
    )


def test_r5_p2_live_s3_object_lock_export_verify_and_retention(s3_archiver_ctx):
    archiver, client, prefix = s3_archiver_ctx
    bucket_info = archiver.verify_bucket_configuration()
    assert bucket_info["object_lock_enabled"] is True
    assert bucket_info["versioning_status"] == "Enabled"

    inc_id = f"inc-it-{uuid.uuid4().hex[:8]}"
    entries = _make_entries(inc_id)
    res = archiver.export(inc_id, entries, report=_make_report(inc_id))
    assert res["backend"] == "s3"
    assert res["object_lock_mode"] == _S3_MODE

    ok, errors = archiver.verify(inc_id)
    assert ok is True and errors == []

    head = client.head_object(Bucket=_S3_BUCKET, Key=f"{prefix}/{inc_id}/manifest.json")
    assert head.get("ObjectLockMode") == _S3_MODE
    assert head.get("ObjectLockRetainUntilDate") is not None


def test_r5_p2_live_s3_concurrent_exports_create_single_version(s3_archiver_ctx):
    archiver, client, prefix = s3_archiver_ctx
    inc_id = f"inc-it-race-{uuid.uuid4().hex[:8]}"
    entries = _make_entries(inc_id)

    def _run_export(_idx: int) -> str:
        try:
            archiver.export(inc_id, entries)
            return "created"
        except (FileExistsError, RuntimeError):
            return "rejected"

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(_run_export, range(4)))

    assert outcomes.count("created") == 1
    assert outcomes.count("rejected") == 3

    ok, errors = archiver.verify(inc_id)
    assert ok is True and errors == []

    for filename in ("ledger_full.json", "manifest.json"):
        versions = client.list_object_versions(
            Bucket=_S3_BUCKET,
            Prefix=f"{prefix}/{inc_id}/{filename}",
        ).get("Versions", [])
        matching = [v for v in versions if v.get("Key") == f"{prefix}/{inc_id}/{filename}"]
        assert len(matching) == 1
