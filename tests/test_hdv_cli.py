from __future__ import annotations

import io
import json
import shutil
from datetime import timedelta

import yaml

import hdv.cli as cli
from hdv.executors import DryRunExecutor, FakeExecutor, FakeResponse
from hdv.lab_state import LabState, State
from hdv.storage import SqliteRepository

from hdv_support import FakeClock, FakePlatform

RULE_ID_002 = "e1393a86-fd07-44aa-b89a-2b6b0cbb4dd7"


def _temp_root(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    shutil.copytree(cli.REPO_ROOT / "detections", root / "detections")
    shutil.copytree(cli.REPO_ROOT / "scenarios", root / "scenarios")
    for path in (root / "scenarios").glob("*.yml"):
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace("status: draft", "status: reviewed", 1), encoding="utf-8")
    return root


def _inventory_file(tmp_path, clock):
    now = clock.now()
    isolation = [
        {
            "id": check_id,
            "result": "PASS",
            "checked_at": (now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        for check_id in ("I1", "I2", "I3", "I4", "I5")
    ]
    data = {
        "tenant": {"tenant_id": "tenant-lab-0001"},
        "ad": {"dns_root": "lab.hdv.test"},
        "vms": {
            "DC01": {"ip": "172.27.60.10"},
            "SYNC01": {"ip": "172.27.60.11"},
            "WEC01": {"ip": "172.27.60.12"},
            "WS01": {"ip": "172.27.60.13"},
        },
        "validation": {
            "licensing_gates": {"LIC-001": "PASS", "LIC-002": "PASS"},
            "isolation_checks": isolation,
        },
    }
    path = tmp_path / "lab.local.yml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _platform(clock):
    platform = FakePlatform()
    platform.latest["Event"] = clock.now() - timedelta(minutes=5)
    from hdv.interfaces import RuleState

    platform.rules[RULE_ID_002] = RuleState(rule_id=RULE_ID_002, enabled=True, display_name="DET-AD-002")
    platform.query_handler = lambda kql, start, end: (
        [{"TargetUserName": "svc-hdv-spn"}]
        if "RuleQuery" in kql
        else [{"EventID": 4769, "Computer": "DC01", "TargetUserName": "svc-hdv-spn"}]
    )
    platform.alert_handler = lambda rule_id, start, end: [
        {
            "SystemAlertId": "alert-123",
            "AlertRuleId": rule_id,
            "TimeGenerated": clock.now(),
            "ExtendedProperties": {"TargetDescription": "DC01 svc-hdv-spn"},
        }
    ]
    platform.incident_handler = lambda rule_id, alert_id, start, end: [
        {"IncidentId": "incident-1", "AlertNumber": 42, "AlertIds": [alert_id]}
    ]
    return platform


def _argv(root, state, db, inventory, out, *rest):
    return [
        *rest[:1],
        "--root", str(root),
        "--state", str(state),
        "--db", str(db),
        "--inventory", str(inventory),
        "--out", str(out),
        *rest[1:],
    ]


def test_plan_text_and_json_on_real_content():
    out = io.StringIO()
    code = cli.main(["plan"], stdout=out)
    assert code == 0
    text = out.getvalue()
    assert "SCN-AD-001" in text and "DET-AD-002" in text and "SCN-AD-003" in text

    out = io.StringIO()
    code = cli.main(["plan", "--json", "--scenario", "SCN-AD-002"], stdout=out)
    assert code == 0
    rows = json.loads(out.getvalue())
    assert len(rows) == 1
    row = rows[0]
    assert row["scenario_id"] == "SCN-AD-002"
    assert row["detection_id"] == "DET-AD-002"
    assert row["rule_id"] == RULE_ID_002
    assert row["correlation"] == "entity_and_time_window"
    assert row["expected_outcome"] == "alert"


def test_plan_unknown_scenario_exit_2():
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["plan", "--scenario", "SCN-NOPE"], stdout=out, stderr=err)
    assert code == 2
    assert "error:" in err.getvalue()


def test_run_dry_run_is_default_and_creates_nothing(tmp_path):
    state = tmp_path / "state.json"
    db = tmp_path / "hdv.sqlite3"
    out_dir = tmp_path / "out"
    out = io.StringIO()
    code = cli.main(
        _argv(
            cli.REPO_ROOT, state, db, tmp_path / "missing.yml", out_dir,
            "run", "SCN-AD-002", "--input", "service_account=svc-hdv-spn",
        ),
        stdout=out,
        clock=FakeClock(),
    )
    assert code == 0
    text = out.getvalue()
    assert "DRY-RUN SCN-AD-002" in text
    assert "Request-LabRc4ServiceTicket.ps1" in text
    assert "svc-hdv-spn" in text
    assert "Nothing was executed" in text
    assert not state.exists()
    assert not db.exists()
    assert not out_dir.exists()


def test_run_dry_run_redacts_sensitive_input(tmp_path):
    root = _temp_root(tmp_path)
    path = root / "scenarios" / "SCN-AD-003.yml"
    text = path.read_text(encoding="utf-8")
    # mark member_sam sensitive in the copied YAML only
    text = text.replace(
        "  member_sam:\n    description:",
        "  member_sam:\n    sensitive: true\n    description:",
        1,
    )
    path.write_text(text, encoding="utf-8")
    secret = "TopSecretMemberValue"
    out = io.StringIO()
    code = cli.main(
        _argv(
            root, tmp_path / "s.json", tmp_path / "d.sqlite3", tmp_path / "missing.yml", tmp_path / "out",
            "run", "SCN-AD-003", "--input", "group_name=HDV-Groupe-Surveille", "--input", f"member_sam={secret}",
        ),
        stdout=out,
        clock=FakeClock(),
    )
    assert code == 0
    assert secret not in out.getvalue()
    assert "[REDACTED]" in out.getvalue()


def test_run_dry_run_missing_input_is_error(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(
        _argv(
            cli.REPO_ROOT, tmp_path / "s.json", tmp_path / "d.sqlite3", tmp_path / "missing.yml", tmp_path / "out",
            "run", "SCN-AD-002",
        ),
        stdout=out,
        stderr=err,
        clock=FakeClock(),
    )
    assert code == 2
    assert "missing required input" in err.getvalue()


def test_cli_run_execute_and_report(tmp_path):
    clock = FakeClock()
    root = _temp_root(tmp_path)
    state_path = tmp_path / ".hdv" / "lab-state.json"
    LabState(state_path).initialise("tester", "clean lab state for cli test")
    db = tmp_path / "hdv.sqlite3"
    out_dir = tmp_path / "reports"
    inventory = _inventory_file(tmp_path, clock)
    platform = _platform(clock)
    executor = FakeExecutor(queue=[FakeResponse(exit_code=0, stdout="ok")], clock=clock)
    out = io.StringIO()
    code = cli.main(
        _argv(
            root, state_path, db, inventory, out_dir,
            "run", "SCN-AD-002", "--execute", "--input", "service_account=svc-hdv-spn", "--operator", "hamza",
        ),
        platform=platform,
        executor=executor,
        clock=clock,
        stdout=out,
    )
    assert code == 0, out.getvalue()
    text = out.getvalue()
    assert "verdict=PASS" in text
    assert "lab_state=CLEAN" in text
    assert db.is_file()
    assert LabState(state_path).read().state is State.CLEAN
    latest = SqliteRepository(db).latest_run()
    assert latest is not None and latest.overall_verdict.value == "PASS"
    assert (out_dir / f"run-{latest.run_id}.md").is_file()
    assert (out_dir / f"run-{latest.run_id}.html").is_file()
    assert (out_dir / "attack-layer.json").is_file()
    assert "tenant-lab-0001" not in (out_dir / f"run-{latest.run_id}.md").read_text(encoding="utf-8")

    out_report = io.StringIO()
    code = cli.main(
        _argv(
            root, state_path, db, inventory, out_dir,
            "report", "--run-id", latest.run_id, "--redact", "svc-hdv-spn",
        ),
        stdout=out_report,
        clock=clock,
    )
    assert code == 0
    assert "markdown=" in out_report.getvalue()
    assert "attack_layer=" in out_report.getvalue()

    err = io.StringIO()
    code = cli.main(
        _argv(root, state_path, db, inventory, out_dir, "report", "--run-id", "missing"),
        stdout=io.StringIO(),
        stderr=err,
        clock=clock,
    )
    assert code == 2
    assert "unknown run" in err.getvalue()


def test_cli_run_no_evaluate_then_evaluate_and_sweep(tmp_path):
    clock = FakeClock()
    root = _temp_root(tmp_path)
    state_path = tmp_path / ".hdv" / "lab-state.json"
    LabState(state_path).initialise("tester", "clean lab state for cli test")
    db = tmp_path / "hdv.sqlite3"
    out_dir = tmp_path / "reports"
    inventory = _inventory_file(tmp_path, clock)
    platform = _platform(clock)
    executor = FakeExecutor(queue=[FakeResponse(exit_code=0)], clock=clock)
    out = io.StringIO()
    code = cli.main(
        _argv(
            root, state_path, db, inventory, out_dir,
            "run", "SCN-AD-002", "--execute", "--no-evaluate", "--no-report",
            "--input", "service_account=svc-hdv-spn",
        ),
        platform=platform,
        executor=executor,
        clock=clock,
        stdout=out,
    )
    assert code == 1
    assert "status=EXECUTED_PENDING_EVALUATION" in out.getvalue()
    run_id = SqliteRepository(db).latest_run().run_id

    out_eval = io.StringIO()
    code = cli.main(
        _argv(
            root, state_path, db, inventory, out_dir,
            "evaluate", "--run-id", run_id,
        ),
        platform=platform,
        executor=executor,
        clock=clock,
        stdout=out_eval,
    )
    assert code == 0
    assert "verdict=PASS" in out_eval.getvalue()

    # sweep dry-run on dirty lab stays dirty, then real sweep clears it
    state = LabState(state_path)
    state.mark_dirty("leftover from crashed test")
    sweep_executor = FakeExecutor(
        handler=lambda req: FakeResponse(
            exit_code=0,
            stdout='{"found": 0, "removed": 0}' if req.dry_run else '{"found": 1, "removed": 1}',
        ),
        clock=clock,
    )
    out_sweep = io.StringIO()
    code = cli.main(
        _argv(
            root, state_path, db, inventory, out_dir,
            "sweep", "--scenario", "SCN-AD-003",
            "--input", "group_name=HDV-Groupe-Surveille", "--input", "member_sam=m",
        ),
        executor=sweep_executor,
        clock=clock,
        stdout=out_sweep,
    )
    assert code == 0
    assert "state_before=DIRTY" in out_sweep.getvalue()
    assert "state_after=DIRTY" in out_sweep.getvalue()
    assert state.read().state is State.DIRTY

    out_sweep = io.StringIO()
    code = cli.main(
        _argv(
            root, state_path, db, inventory, out_dir,
            "sweep", "--execute", "--scenario", "SCN-AD-003",
            "--input", "group_name=HDV-Groupe-Surveille", "--input", "member_sam=m",
        ),
        executor=sweep_executor,
        clock=clock,
        stdout=out_sweep,
    )
    assert code == 0
    assert "state_after=CLEAN" in out_sweep.getvalue()
    assert state.read().state is State.CLEAN


def test_cli_dry_run_sweep_with_dry_run_executor(tmp_path):
    clock = FakeClock()
    root = _temp_root(tmp_path)
    state_path = tmp_path / "state.json"
    out = io.StringIO()
    code = cli.main(
        _argv(
            root, state_path, tmp_path / "db.sqlite3", tmp_path / "missing.yml", tmp_path / "out",
            "sweep", "--scenario", "SCN-AD-003", "--input", "group_name=g", "--input", "member_sam=m",
        ),
        executor=DryRunExecutor(clock),
        clock=clock,
        stdout=out,
    )
    assert code == 0
    assert "found=0" in out.getvalue()
    assert not state_path.exists()


def test_cli_report_missing_db_and_bad_usage(tmp_path):
    err = io.StringIO()
    code = cli.main(
        ["report", "--db", str(tmp_path / "missing.sqlite3")],
        stdout=io.StringIO(),
        stderr=err,
    )
    assert code == 2
    assert "database not found" in err.getvalue()
    assert cli.main(["nope"], stdout=io.StringIO(), stderr=io.StringIO()) == 2
    assert cli.main([], stdout=io.StringIO(), stderr=io.StringIO()) == 2


def test_cli_execute_without_inventory_or_live_env_fails_cleanly(tmp_path):
    clock = FakeClock()
    root = _temp_root(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(
        _argv(
            root, tmp_path / "state.json", tmp_path / "db.sqlite3", tmp_path / "missing.yml", tmp_path / "out",
            "run", "SCN-AD-002", "--execute", "--input", "service_account=svc-hdv-spn",
        ),
        stdout=out,
        stderr=err,
        clock=clock,
    )
    assert code == 2
    assert "inventory" in err.getvalue().lower()


def test_cli_preflight_reports_checks_read_only(tmp_path):
    clock = FakeClock()
    root = _temp_root(tmp_path)
    state_path = tmp_path / ".hdv" / "lab-state.json"
    LabState(state_path).initialise("tester", "clean lab state for cli test")
    inventory = _inventory_file(tmp_path, clock)
    platform = _platform(clock)
    out = io.StringIO()
    code = cli.main(
        _argv(
            root, state_path, tmp_path / "db.sqlite3", inventory, tmp_path / "out",
            "preflight", "SCN-AD-002",
        ),
        platform=platform,
        clock=clock,
        stdout=out,
    )
    assert code == 0, out.getvalue()
    assert "OK lab_clean" in out.getvalue()
    assert "preflight scenario=SCN-AD-002 ok=True reason=-" in out.getvalue()
    assert not (tmp_path / "db.sqlite3").exists()

    LabState(state_path).mark_dirty("forced dirty state")
    out_dirty = io.StringIO()
    code = cli.main(
        _argv(
            root, state_path, tmp_path / "db.sqlite3", inventory, tmp_path / "out",
            "preflight", "SCN-AD-002",
        ),
        platform=platform,
        clock=clock,
        stdout=out_dirty,
    )
    assert code == 1
    assert "reason=LAB_NOT_CLEAN" in out_dirty.getvalue()


def test_cli_record_external_and_report(tmp_path):
    clock = FakeClock()
    root = _temp_root(tmp_path)
    state_path = tmp_path / ".hdv" / "lab-state.json"
    LabState(state_path).initialise("tester", "clean lab state for cli test")
    db = tmp_path / "hdv.sqlite3"
    out_dir = tmp_path / "reports"
    inventory = _inventory_file(tmp_path, clock)
    platform = _platform(clock)
    stdout_file = tmp_path / "scenario.out"
    stdout_file.write_text(
        "requested=true; service_account=svc-hdv-spn; spn=HTTP/svc-hdv-spn; "
        "domain=lab.hdv.test; started_utc=2026-12-28T09:59:55Z; finished_utc=2026-12-28T09:59:58Z\n",
        encoding="utf-8",
    )
    out = io.StringIO()
    code = cli.main(
        _argv(
            root, state_path, db, inventory, out_dir,
            "record", "SCN-AD-002",
            "--started-at", "2026-12-28T09:59:55Z",
            "--finished-at", "2026-12-28T09:59:58Z",
            "--exit-code", "0",
            "--stdout-file", str(stdout_file),
            "--host", "DC01",
            "--operator", "hamza",
            "--input", "service_account=svc-hdv-spn",
        ),
        platform=platform,
        clock=clock,
        stdout=out,
    )
    assert code == 0, out.getvalue()
    text = out.getvalue()
    assert "status=EVALUATED" in text
    assert "verdict=PASS" in text
    assert "cleanup=NOT_REQUIRED" in text
    assert "lab_state=CLEAN" in text
    latest = SqliteRepository(db).latest_run()
    assert latest is not None and latest.overall_verdict.value == "PASS"
    executions = SqliteRepository(db).get_executions(latest.run_id)
    assert len(executions) == 1
    assert executions[0].metadata["external"] is True
    assert "svc-hdv-spn" in executions[0].stdout
    assert (out_dir / f"run-{latest.run_id}.md").is_file()
