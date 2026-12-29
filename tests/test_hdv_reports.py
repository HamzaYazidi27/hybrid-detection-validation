from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from hdv.maturity import Verdict
from hdv.models import (
    IncidentCheckRow,
    LayerEvidenceRecord,
    RunRow,
    StoredVerdict,
)
from hdv.reasons import reason_description
from hdv.reports import ReportError, ReportGenerator
from hdv.storage import SqliteRepository

from hdv_support import build_catalog

NOW = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)


def _setup(tmp_path):
    repo = SqliteRepository(tmp_path / "hdv.sqlite3")
    catalog = build_catalog("SCN-AD-002")
    return repo, catalog


def _seed(
    repo,
    *,
    run_id="run-1",
    detection_id="DET-AD-002",
    version="0.1.0",
    verdict=Verdict.PASS,
    detail="all layers matched",
    rows=None,
    query_text="Event | where EventID == 4769",
):
    run = RunRow(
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
        overall_verdict=verdict,
        primary_reason_code=None if verdict is Verdict.PASS else "L2_NO_MATCH",
        cleanup_status="NOT_REQUIRED",
        lab_state_after="CLEAN",
        detail=detail,
        details={
            "preflight": [
                {"name": "lab_clean", "ok": True, "reason_code": None, "detail": "CLEAN"},
                {"name": "rule_exists_enabled", "ok": False, "reason_code": "PREFLIGHT_RULE_MISSING", "detail": "x"},
            ]
        },
    )
    repo.save_run(run)
    repo.save_verdict(
        StoredVerdict(
            run_id=run_id,
            detection_id=detection_id,
            detection_version=version,
            scenario_id="SCN-AD-002",
            expected_outcome="alert",
            verdict=verdict,
            reason_code=None if verdict is Verdict.PASS else "L2_NO_MATCH",
            evidence_complete=verdict is Verdict.PASS,
            finished_at=NOW + timedelta(minutes=2),
            detail=detail,
        )
    )
    repo.add_evidence(
        LayerEvidenceRecord(
            run_id=run_id,
            detection_id=detection_id,
            layer="L1",
            query_text=query_text,
            window_start=NOW,
            window_end=NOW + timedelta(minutes=1),
            row_count=1,
            rows=rows if rows is not None else [{"EventID": 4769, "Computer": "DC01"}],
            adapter="fake",
            matched=True,
            reason_code=None,
            detail="raw telemetry found",
            recorded_at=NOW + timedelta(minutes=2),
        )
    )
    repo.add_incident_check(
        IncidentCheckRow(
            run_id=run_id,
            detection_id=detection_id,
            expected=True,
            status="PASS",
            reason_code=None,
            alert_id="alert-123",
            incident_id="incident-1",
            evidence=[{"IncidentId": "incident-1"}],
            checked_at=NOW + timedelta(minutes=2),
            detail="incident found",
        )
    )
    return run


def test_write_report_all_runs_outputs_three_files(tmp_path):
    repo, catalog = _setup(tmp_path)
    _seed(repo)
    generator = ReportGenerator(repo, catalog)
    out = tmp_path / "out"
    paths = generator.write_report(out)
    assert paths.markdown == out / "report.md"
    assert paths.html == out / "report.html"
    assert paths.attack_layer == out / "attack-layer.json"
    assert paths.markdown.is_file() and paths.html.is_file() and paths.attack_layer.is_file()
    md = paths.markdown.read_text(encoding="utf-8")
    html = paths.html.read_text(encoding="utf-8")
    assert "Run `run-1`" in md
    assert "DET-AD-002" in md
    assert "all layers matched" in md
    assert "Incident checks (separate from verdict)" in md
    assert "PASS" in html
    assert "alert-123" in html
    assert "incident-1" in html


def test_write_report_selected_run_stem_and_unknown_run(tmp_path):
    repo, catalog = _setup(tmp_path)
    _seed(repo, run_id="run-2")
    generator = ReportGenerator(repo, catalog)
    paths = generator.write_report(tmp_path / "out", run_id="run-2")
    assert paths.markdown.name == "run-run-2.md"
    assert paths.html.name == "run-run-2.html"
    with pytest.raises(ReportError, match="unknown run"):
        generator.write_report(tmp_path / "out", run_id="missing")


def test_empty_report_is_valid(tmp_path):
    repo, catalog = _setup(tmp_path)
    generator = ReportGenerator(repo, catalog)
    paths = generator.write_report(tmp_path / "out")
    md = paths.markdown.read_text(encoding="utf-8")
    assert "No validation runs persisted" in md
    layer = json.loads(paths.attack_layer.read_text(encoding="utf-8"))
    assert layer["domain"] == "enterprise-attack"
    assert layer["techniques"]


def test_maturity_derived_from_current_version_verdicts(tmp_path):
    repo, catalog = _setup(tmp_path)
    detection = catalog.detection("DET-AD-002")
    generator = ReportGenerator(repo, catalog)
    # No verdicts yet -> unvalidated
    assert generator.maturity_by_detection()[detection.id].value == "unvalidated"
    _seed(repo, run_id="run-pass", detection_id=detection.id, version=detection.version)
    assert generator.maturity_by_detection()[detection.id].value == "validated"
    # Verdict for another version must not affect maturity
    _seed(
        repo,
        run_id="run-fail-old",
        detection_id=detection.id,
        version="9.9.9",
        verdict=Verdict.FAIL,
    )
    assert generator.maturity_by_detection()[detection.id].value == "validated"
    # A FAIL on the current version -> regressed (earlier PASS)
    _seed(repo, run_id="run-fail", detection_id=detection.id, version=detection.version, verdict=Verdict.FAIL)
    assert generator.maturity_by_detection()[detection.id].value == "regressed"


def test_failing_detection_maturity_without_prior_pass(tmp_path):
    repo, catalog = _setup(tmp_path)
    detection = catalog.detection("DET-AD-001")
    _seed(
        repo,
        run_id="run-fail",
        detection_id=detection.id,
        version=detection.version,
        verdict=Verdict.FAIL,
    )
    maturity = ReportGenerator(repo, catalog).maturity_by_detection()
    assert maturity[detection.id].value == "failing"


def test_attack_layer_contains_detection_techniques_and_scores(tmp_path):
    repo, catalog = _setup(tmp_path)
    generator = ReportGenerator(repo, catalog)
    layer = generator.attack_layer()
    assert layer["name"] == "HDV Detection Validation Coverage"
    assert layer["versions"]["attack"]
    assert layer["gradient"]["maxValue"] == 3
    techniques = {(t["techniqueID"], t["tactic"]): t for t in layer["techniques"]}
    assert ("T1558.003", "CredentialAccess") in techniques
    assert ("T1003.006", "CredentialAccess") in techniques
    assert ("T1098", "CredentialAccess") in techniques or any(
        tid == "T1098" for tid, _ in techniques
    )
    entry = techniques[("T1558.003", "CredentialAccess")]
    assert entry["score"] == 0
    assert "DET-AD-002" in entry["comment"]
    assert entry["enabled"] is True
    assert "DET-AD-002" in json.dumps(layer)


def test_html_escaping_of_untrusted_content(tmp_path):
    repo, catalog = _setup(tmp_path)
    _seed(
        repo,
        detail="<script>alert('x')</script> & stuff",
        rows=[{"TargetUserName": "<img src=x onerror=alert(1)>"}],
        query_text="Event | where Name == \"<b>bad</b>\"",
    )
    paths = ReportGenerator(repo, catalog).write_report(tmp_path / "out")
    html = paths.html.read_text(encoding="utf-8")
    md = paths.markdown.read_text(encoding="utf-8")
    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html
    assert "<img src=x" not in html
    assert "&lt;img" in html
    assert "&lt;b&gt;bad&lt;/b&gt;" in html


def test_report_redacts_secrets_and_tenant_id(tmp_path):
    repo, catalog = _setup(tmp_path)
    secret = "SuperSecret-Password-123!"
    _seed(
        repo,
        detail=f"used {secret} in tenant tenant-lab-0001",
        rows=[{"Password": secret, "Tenant": "tenant-lab-0001"}],
        query_text=f"Event | where Note == '{secret}'",
    )
    generator = ReportGenerator(repo, catalog, redact=[secret, "tenant-lab-0001"])
    paths = generator.write_report(tmp_path / "out")
    for path in (paths.markdown, paths.html, paths.attack_layer):
        text = path.read_text(encoding="utf-8")
        assert secret not in text
        assert "tenant-lab-0001" not in text
    for path in (paths.markdown, paths.html):
        assert "[REDACTED]" in path.read_text(encoding="utf-8")
    assert "[REDACTED]" in generator.sanitize(f"x {secret} y")
    assert generator.sanitize_obj({"a": [secret]}) == {"a": ["[REDACTED]"]}


def test_report_includes_reason_description(tmp_path):
    repo, catalog = _setup(tmp_path)
    _seed(repo, verdict=Verdict.FAIL, detail="no rule match")
    paths = ReportGenerator(repo, catalog).write_report(tmp_path / "out")
    md = paths.markdown.read_text(encoding="utf-8")
    assert "L2_NO_MATCH" in md
    assert reason_description("L2_NO_MATCH") in md
