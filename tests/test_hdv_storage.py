from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

from hdv.maturity import Maturity, Verdict, derive_maturity
from hdv.models import (
    ExecutionRow,
    IncidentCheckRow,
    LayerEvidenceRecord,
    RunRow,
    StoredVerdict,
)
from hdv.storage import SqliteRepository

NOW = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)


def _repo(tmp_path):
    return SqliteRepository(tmp_path / "hdv.sqlite3")


def _run(run_id="run-1", **overrides):
    defaults = dict(
        run_id=run_id,
        scenario_id="SCN-AD-002",
        scenario_version="0.1.0",
        started_at=NOW,
        finished_at=NOW + timedelta(minutes=2),
        operator="tester",
        dry_run=False,
        approved=False,
        marker=f"HDV-{run_id}",
        status="EVALUATED",
        overall_verdict=Verdict.PASS,
        primary_reason_code=None,
        cleanup_status="NOT_REQUIRED",
        lab_state_after="CLEAN",
        detail="ok",
        details={"preflight": [{"name": "lab_clean", "ok": True}]},
    )
    defaults.update(overrides)
    return RunRow(**defaults)


def _verdict(run_id="run-1", **overrides):
    defaults = dict(
        run_id=run_id,
        detection_id="DET-AD-002",
        detection_version="0.1.0",
        scenario_id="SCN-AD-002",
        expected_outcome="alert",
        verdict=Verdict.PASS,
        reason_code=None,
        evidence_complete=True,
        finished_at=NOW + timedelta(minutes=2),
        detail="all layers matched",
    )
    defaults.update(overrides)
    return StoredVerdict(**defaults)


def _evidence(run_id="run-1", **overrides):
    defaults = dict(
        run_id=run_id,
        detection_id="DET-AD-002",
        layer="L1",
        query_text="Event | where EventID == 4769",
        window_start=NOW,
        window_end=NOW + timedelta(minutes=1),
        row_count=1,
        rows=[{"EventID": 4769, "Computer": "DC01"}],
        adapter="fake",
        matched=True,
        reason_code=None,
        detail="found",
        recorded_at=NOW + timedelta(minutes=2),
    )
    defaults.update(overrides)
    return LayerEvidenceRecord(**defaults)


def test_schema_has_exact_five_tables(tmp_path):
    repo = _repo(tmp_path)
    assert repo.table_names() == [
        "executions",
        "incident_checks",
        "layer_evidence",
        "runs",
        "verdicts",
    ]
    with sqlite3.connect(repo.path) as conn:
        names = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            if not row[0].startswith("sqlite_")
        }
    assert names == {"runs", "executions", "layer_evidence", "verdicts", "incident_checks"}


def test_run_roundtrip_and_upsert(tmp_path):
    repo = _repo(tmp_path)
    run = _run()
    repo.save_run(run)
    loaded = repo.get_run("run-1")
    assert loaded == run
    assert loaded.started_at.tzinfo == timezone.utc
    assert repo.latest_run() == run
    updated = _run(status="ABORTED", overall_verdict=Verdict.INCONCLUSIVE, primary_reason_code="EXECUTION_ERROR")
    repo.save_run(updated)
    assert repo.get_run("run-1") == updated
    assert len(repo.list_runs()) == 1
    assert repo.list_runs() == [updated]


def test_run_listing_order_and_missing(tmp_path):
    repo = _repo(tmp_path)
    assert repo.get_run("nope") is None
    assert repo.latest_run() is None
    repo.save_run(_run("run-b", started_at=NOW + timedelta(minutes=5)))
    repo.save_run(_run("run-a", started_at=NOW))
    assert [r.run_id for r in repo.list_runs()] == ["run-a", "run-b"]
    assert repo.latest_run().run_id == "run-b"


def test_execution_roundtrip_with_metadata_and_arguments(tmp_path):
    repo = _repo(tmp_path)
    ex = ExecutionRow(
        run_id="run-1",
        sequence=1,
        phase="scenario",
        executor_type="powershell",
        script="scenarios/scripts/ad/Request-LabRc4ServiceTicket.ps1",
        arguments=["-ServiceAccount", "[REDACTED]"],
        started_at=NOW,
        finished_at=NOW + timedelta(seconds=30),
        exit_code=0,
        status="success",
        error=None,
        stdout="ok",
        stderr="",
        metadata={"found": 0, "lines": [1, 2]},
    )
    repo.add_execution(ex)
    assert repo.get_executions("run-1") == [ex]
    assert repo.get_executions("other") == []


def test_evidence_roundtrip_and_filter(tmp_path):
    repo = _repo(tmp_path)
    l1 = _evidence()
    l2 = _evidence(layer="L2", rows=[{"a": 1, "b": [True, None]}], matched=False, reason_code="L2_NO_MATCH",
                   query_text="RuleQuery")
    repo.add_evidence(l1)
    repo.add_evidence(l2)
    repo.add_evidence(_evidence(detection_id="DET-AD-001"))
    loaded = repo.get_evidence("run-1", "DET-AD-002")
    assert loaded == [l1, l2]
    assert len(repo.get_evidence("run-1")) == 3
    assert loaded[0].window_start.tzinfo == timezone.utc


def test_verdict_upsert_and_delete_evaluation(tmp_path):
    repo = _repo(tmp_path)
    repo.save_run(_run())
    repo.add_execution(
        ExecutionRow("run-1", 1, "scenario", "powershell", "x.ps1", [], NOW, NOW, 0, "success")
    )
    repo.add_evidence(_evidence())
    repo.add_incident_check(
        IncidentCheckRow(
            run_id="run-1",
            detection_id="DET-AD-002",
            expected=True,
            status="PASS",
            reason_code=None,
            alert_id="alert-1",
            incident_id="incident-1",
            evidence=[{"IncidentId": "incident-1"}],
            checked_at=NOW,
            detail="ok",
        )
    )
    repo.save_verdict(_verdict())
    repo.save_verdict(_verdict(verdict=Verdict.FAIL, reason_code="L2_NO_MATCH", evidence_complete=False))
    verdicts = repo.get_verdicts(run_id="run-1")
    assert len(verdicts) == 1
    assert verdicts[0].verdict is Verdict.FAIL
    assert verdicts[0].reason_code == "L2_NO_MATCH"
    assert len(repo.get_incident_checks(run_id="run-1")) == 1
    assert repo.get_incident_checks(run_id="run-1")[0].expected is True

    repo.delete_evaluation("run-1")
    assert repo.get_evidence("run-1") == []
    assert repo.get_verdicts(run_id="run-1") == []
    assert repo.get_incident_checks(run_id="run-1") == []
    # executions and run metadata are preserved
    assert len(repo.get_executions("run-1")) == 1
    assert repo.get_run("run-1") is not None


def test_verdict_records_filter_version_and_feed_maturity(tmp_path):
    repo = _repo(tmp_path)
    repo.save_verdict(_verdict(run_id="r-old", detection_version="0.0.9", finished_at=NOW - timedelta(days=1)))
    repo.save_verdict(_verdict(run_id="r-1", finished_at=NOW))
    records = repo.verdict_records("DET-AD-002", "0.1.0")
    assert [r.run_id for r in records] == ["r-1"]
    maturity = derive_maturity(
        detection_id="DET-AD-002",
        detection_version="0.1.0",
        status="ready",
        linked_scenarios=["SCN-AD-002"],
        records=records,
    )
    assert maturity is Maturity.VALIDATED


def test_verdict_records_stable_requires_current_version(tmp_path):
    repo = _repo(tmp_path)
    for index, day in enumerate([0, 1, 1]):
        repo.save_verdict(
            _verdict(
                run_id=f"r-{index}",
                finished_at=datetime(2026, 12, 20 + day, 10, index, tzinfo=timezone.utc),
            )
        )
    records = repo.verdict_records("DET-AD-002", "0.1.0")
    maturity = derive_maturity(
        detection_id="DET-AD-002",
        detection_version="0.1.0",
        status="ready",
        linked_scenarios=["SCN-AD-002"],
        records=records,
    )
    assert maturity is Maturity.STABLE


def test_get_verdicts_and_incident_checks_optional_filters(tmp_path):
    repo = _repo(tmp_path)
    repo.save_verdict(_verdict(run_id="r-1"))
    repo.save_verdict(_verdict(run_id="r-2", detection_id="DET-AD-001"))
    assert len(repo.get_verdicts()) == 2
    assert [v.run_id for v in repo.get_verdicts(detection_id="DET-AD-001")] == ["r-2"]
    assert [v.run_id for v in repo.get_verdicts(run_id="r-1")] == ["r-1"]
    for run_id in ("r-1", "r-2"):
        repo.add_incident_check(
            IncidentCheckRow(
                run_id=run_id,
                detection_id="DET-AD-002",
                expected=False,
                status="NOT_EXPECTED",
                reason_code=None,
                alert_id=None,
                incident_id=None,
                evidence=[],
                checked_at=NOW,
            )
        )
    assert len(repo.get_incident_checks()) == 2
    assert len(repo.get_incident_checks(run_id="r-2")) == 1
    assert len(repo.get_incident_checks(detection_id="DET-AD-002")) == 2
