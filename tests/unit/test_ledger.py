import pytest
from datetime import datetime, timezone

from shared.models import LedgerEntry, IncidentReport, IncidentState
from shared.ledger import dump_ledger_to_disk


def test_dump_ledger_to_disk(tmp_path):
    storage_dir = str(tmp_path / "incidents")
    incident_id = "inc-20260830-test"

    entry = LedgerEntry(
        entry_id="led-001",
        incident_id=incident_id,
        state=IncidentState.NEW,
        event_type="alert_received",
        source="alertmanager",
    )
    report = IncidentReport(
        incident_id=incident_id,
        title="Test Incident Report",
        severity="P2",
        affected_service="cartservice",
        affected_namespace="boutique",
        start_time=datetime.now(timezone.utc),
        end_time=datetime.now(timezone.utc),
        duration_seconds=60.0,
        root_cause_summary="Memory leak in cartservice container",
        remediation_summary="Restarted pod via SAG",
        preventative_recommendations=["Increase memory limit to 512Mi"],
    )

    out_dir = dump_ledger_to_disk(
        storage_path=storage_dir,
        incident_id=incident_id,
        entries=[entry],
        report=report,
        topology_snapshot={"nodes": []},
    )

    assert (out_dir / "ledger_full.json").exists()
    assert (out_dir / "report.md").exists()
    assert (out_dir / "topology_snapshot.json").exists()


@pytest.mark.asyncio
async def test_ledger_hash_chain_and_tamper_detection():
    from shared.ledger import (
        GENESIS_HASH,
        append_ledger_entry,
        append_ledger_entry_async,
        get_ledger_entries,
        verify_ledger_chain,
    )
    from tests.unit.test_correlator import CorrelatorFakeRedis

    fake_redis = CorrelatorFakeRedis()
    inc_id = "inc-chain-01"
    e1 = LedgerEntry(entry_id="e1", incident_id=inc_id, state=IncidentState.NEW, event_type="detected", source="am")
    e2 = LedgerEntry(entry_id="e2", incident_id=inc_id, state=IncidentState.TRIAGE, event_type="triage", source="p1")
    e3 = LedgerEntry(entry_id="e3", incident_id=inc_id, state=IncidentState.EXECUTING, event_type="exec", source="p2")

    append_ledger_entry(fake_redis, inc_id, e1)
    append_ledger_entry(fake_redis, inc_id, e2)
    await append_ledger_entry_async(fake_redis, inc_id, e3)

    entries = get_ledger_entries(fake_redis, inc_id)
    assert len(entries) == 3
    assert entries[0].prev_hash == GENESIS_HASH
    assert entries[1].prev_hash == entries[0].entry_hash
    assert entries[2].prev_hash == entries[1].entry_hash

    ok, errs = verify_ledger_chain(entries)
    assert ok is True and errs == []

    # Tamper middle entry details -> verification must fail
    entries[1].details["tampered"] = True
    ok_bad, errs_bad = verify_ledger_chain(entries)
    assert ok_bad is False and len(errs_bad) >= 1

    # Delete middle entry -> linkage breaks
    ok_del, errs_del = verify_ledger_chain([entries[0], entries[2]])
    assert ok_del is False and len(errs_del) >= 1
