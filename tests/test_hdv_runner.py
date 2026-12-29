from __future__ import annotations

from datetime import timedelta

import pytest

from hdv.evaluation import EvaluationSettings
from hdv.executors import FakeExecutor, FakeResponse
from hdv.lab_state import LabState, State
from hdv.maturity import Verdict
from hdv.reasons import ReasonCode
from hdv.runner import RunnerError, ValidationRunner
from hdv.storage import SqliteRepository

from hdv_support import (
    FakeClock,
    FakePlatform,
    build_catalog,
    init_lab,
    make_inventory,
    ready_platform,
)

INPUTS_002 = {"service_account": "svc-hdv-spn"}
INPUTS_003 = {"group_name": "HDV-Groupe-Surveille", "member_sam": "svc-hdv-spn"}


def _wire_platform(platform: FakePlatform, clock: FakeClock, *, row_secret: str | None = None):
    def query_handler(kql: str, start, end):
        if "RuleQuery" in kql:
            return [{"TargetUserName": "svc-hdv-spn", "Computer": "DC01"}]
        row = {"EventID": 4769, "Computer": "DC01", "TargetUserName": "svc-hdv-spn"}
        if row_secret:
            row["AdditionalData"] = {"Note": row_secret}
        return [row]

    platform.query_handler = query_handler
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


def _settings():
    return EvaluationSettings(
        poll_interval_seconds=10,
        max_poll_interval_seconds=10,
        backoff_factor=1.0,
        incident_poll_interval_seconds=10,
    )


def _setup(
    tmp_path,
    *,
    scenario_id: str = "SCN-AD-002",
    clock: FakeClock | None = None,
    catalog=None,
    executor=None,
    report_dir: bool = True,
    platform=None,
    inventory=None,
    state=None,
    repo=None,
):
    clock = clock or FakeClock()
    catalog = catalog or build_catalog(scenario_id, timeout="PT1M", incident_timeout="PT1M")
    inventory = inventory or make_inventory(clock.now())
    platform = platform or ready_platform(clock, catalog, inventory)
    _wire_platform(platform, clock)
    state = state or init_lab(tmp_path)
    repo = repo or SqliteRepository(tmp_path / "hdv.sqlite3")
    executor = executor or FakeExecutor(queue=[FakeResponse(exit_code=0, stdout="ok")], clock=clock)
    runner = ValidationRunner(
        catalog=catalog,
        lab_state=state,
        repo=repo,
        platform=platform,
        inventory=inventory,
        executor=executor,
        clock=clock,
        report_dir=(tmp_path / "reports") if report_dir else None,
        kill_switch=tmp_path / "STOP",
        settings=_settings(),
    )
    return runner, clock, platform, executor, state, repo, catalog, inventory


def test_run_pass_persists_all_tables_and_reports(tmp_path):
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(tmp_path)
    result = runner.run_scenario("SCN-AD-002", execute=True, inputs=INPUTS_002, operator="hamza")
    assert result.run.status == "EVALUATED"
    assert result.run.overall_verdict is Verdict.PASS
    assert result.run.primary_reason_code is None
    assert result.run.cleanup_status == "NOT_REQUIRED"
    assert result.run.lab_state_after == "CLEAN"
    assert state.read().state is State.CLEAN
    assert result.run.run_id in result.run.marker
    assert result.run.marker.startswith("HDV-")
    assert len(result.verdicts) == 1
    assert result.verdicts[0].verdict is Verdict.PASS
    assert result.verdicts[0].evidence_complete is True
    assert {e.layer for e in result.evidence} == {"L1", "L2", "L3"}
    assert result.incident_checks[0].status == "PASS"
    assert result.report_paths is not None
    assert result.report_paths.markdown.is_file()
    assert result.report_paths.html.is_file()
    assert result.report_paths.attack_layer.is_file()

    assert len(executor.calls) == 1
    request = executor.calls[0]
    assert request.phase == "scenario"
    assert request.run_marker == result.run.marker
    assert "-ServiceAccount" in request.arguments
    assert "svc-hdv-spn" in request.arguments

    assert repo.get_run(result.run.run_id) is not None
    assert len(repo.get_executions(result.run.run_id)) == 1
    assert len(repo.get_evidence(result.run.run_id)) == 3
    assert len(repo.get_verdicts(run_id=result.run.run_id)) == 1
    assert len(repo.get_incident_checks(run_id=result.run.run_id)) == 1
    assert clock.now() > inventory.isolation_checks["I1"].checked_at


def test_dry_run_changes_nothing(tmp_path):
    clock = FakeClock()
    catalog = build_catalog("SCN-AD-003")
    state = init_lab(tmp_path)
    repo = SqliteRepository(tmp_path / "hdv.sqlite3")
    executor = FakeExecutor(clock=clock)
    runner = ValidationRunner(
        catalog=catalog,
        lab_state=state,
        repo=repo,
        platform=None,
        inventory=make_inventory(clock.now()),
        executor=executor,
        clock=clock,
        report_dir=tmp_path / "reports",
    )
    result = runner.run_scenario("SCN-AD-003", execute=False, inputs=INPUTS_003)
    assert result.run.status == "DRY_RUN"
    assert result.run.dry_run is True
    assert [p["phase"] for p in result.preview] == ["scenario", "cleanup", "sweep"]
    assert executor.calls == []
    assert repo.list_runs() == []
    assert state.read().state is State.CLEAN
    assert not (tmp_path / "reports").exists()


def test_cleanup_failure_marks_lab_dirty_but_verdict_unchanged(tmp_path):
    clock = FakeClock()
    catalog = build_catalog("SCN-AD-003", timeout="PT1M", incident_timeout="PT1M")
    executor = FakeExecutor(
        queue=[
            FakeResponse(exit_code=0, stdout="scenario ok"),
            FakeResponse(exit_code=1, stderr="cleanup failed", error="remove failed"),
        ],
        clock=clock,
    )
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(
        tmp_path, scenario_id="SCN-AD-003", clock=clock, catalog=catalog, executor=executor
    )
    result = runner.run_scenario("SCN-AD-003", execute=True, inputs=INPUTS_003)
    assert result.run.status == "EVALUATED"
    assert result.run.overall_verdict is Verdict.PASS
    assert result.run.cleanup_status == "FAILED"
    assert result.run.lab_state_after == "DIRTY"
    assert state.read().state is State.DIRTY
    assert len(repo.get_executions(result.run.run_id)) == 2
    assert [e.phase for e in repo.get_executions(result.run.run_id)] == ["scenario", "cleanup"]
    assert repo.get_executions(result.run.run_id)[1].status == "failed"


def test_cleanup_success_and_sensitive_input_redaction(tmp_path):
    clock = FakeClock()
    catalog = build_catalog("SCN-AD-003", timeout="PT1M", incident_timeout="PT1M")
    scenario, _ = catalog.pairs_for("SCN-AD-003")[0]
    secret = "svc-Secret-Member-42"
    scenario.data["inputs"]["member_sam"]["sensitive"] = True
    inventory = make_inventory(clock.now())
    platform = ready_platform(clock, catalog, inventory)
    _wire_platform(platform, clock, row_secret=secret)
    executor = FakeExecutor(
        queue=[
            FakeResponse(exit_code=0, stdout=f"scenario used {secret}"),
            FakeResponse(exit_code=0, stdout="cleanup ok"),
        ],
        clock=clock,
    )
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(
        tmp_path,
        scenario_id="SCN-AD-003",
        clock=clock,
        catalog=catalog,
        executor=executor,
        platform=platform,
        inventory=inventory,
    )
    inputs = {"group_name": "HDV-Groupe-Surveille", "member_sam": secret}
    result = runner.run_scenario("SCN-AD-003", execute=True, inputs=inputs)
    assert result.run.overall_verdict is Verdict.PASS
    assert result.run.cleanup_status == "SUCCEEDED"
    assert result.run.lab_state_after == "CLEAN"
    assert state.read().state is State.CLEAN
    assert len(executor.calls) == 2
    assert secret in executor.calls[0].arguments  # real call receives the real value
    assert secret not in executor.calls[0].redacted_arguments
    stored = repo.get_executions(result.run.run_id)
    for execution in stored:
        assert secret not in " ".join(execution.arguments)
    db_bytes = (tmp_path / "hdv.sqlite3").read_bytes()
    assert secret.encode() not in db_bytes
    for path in (
        result.report_paths.markdown,
        result.report_paths.html,
        result.report_paths.attack_layer,
    ):
        text = path.read_text(encoding="utf-8")
        assert secret not in text
        assert "tenant-lab-0001" not in text


def test_next_run_refused_when_lab_dirty_and_executor_not_called(tmp_path):
    clock = FakeClock()
    executor = FakeExecutor(
        queue=[FakeResponse(status="timeout", exit_code=None, error="hung", advance_seconds=60)],
        clock=clock,
    )
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(
        tmp_path, clock=clock, executor=executor
    )
    first = runner.run_scenario("SCN-AD-002", execute=True, inputs=INPUTS_002)
    assert first.run.overall_verdict is Verdict.INCONCLUSIVE
    assert first.run.primary_reason_code == ReasonCode.EXECUTION_ERROR.value
    assert first.run.lab_state_after == "DIRTY"
    calls_after_first = len(executor.calls)
    second = runner.run_scenario("SCN-AD-002", execute=True, inputs=INPUTS_002)
    assert second.run.status == "REFUSED"
    assert second.run.overall_verdict is Verdict.INCONCLUSIVE
    assert second.run.primary_reason_code == ReasonCode.LAB_NOT_CLEAN.value
    assert second.verdicts[0].reason_code == ReasonCode.LAB_NOT_CLEAN.value
    assert len(executor.calls) == calls_after_first
    assert state.read().state is State.DIRTY


def test_preflight_refusal_no_execution_and_persisted(tmp_path):
    clock = FakeClock()
    catalog = build_catalog("SCN-AD-002")
    inventory = make_inventory(clock.now())
    platform = ready_platform(clock, catalog, inventory)
    rule_id = catalog.detection("DET-AD-002").sentinel_rule_id
    platform.rules[rule_id] = None
    executor = FakeExecutor(clock=clock)
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(
        tmp_path, clock=clock, catalog=catalog, platform=platform, executor=executor, inventory=inventory
    )
    result = runner.run_scenario("SCN-AD-002", execute=True, inputs=INPUTS_002)
    assert result.run.status == "REFUSED"
    assert result.run.overall_verdict is Verdict.INCONCLUSIVE
    assert result.run.primary_reason_code == ReasonCode.PREFLIGHT_RULE_MISSING.value
    assert result.verdicts[0].reason_code == ReasonCode.PREFLIGHT_RULE_MISSING.value
    assert executor.calls == []
    assert state.read().state is State.CLEAN
    assert len(repo.get_executions(result.run.run_id)) == 0
    assert len(repo.get_evidence(result.run.run_id)) == 0
    preflight = repo.get_run(result.run.run_id).details["preflight"]
    failed = [c for c in preflight if not c["ok"]]
    assert failed and failed[0]["name"] == "rule_exists_enabled"


def test_missing_input_refused_before_execution(tmp_path):
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(tmp_path)
    result = runner.run_scenario("SCN-AD-002", execute=True, inputs={})
    assert result.run.status == "REFUSED"
    assert result.run.primary_reason_code == ReasonCode.EXECUTION_ERROR.value
    assert "missing required input" in result.run.detail
    assert executor.calls == []
    assert state.read().state is State.CLEAN
    assert repo.get_verdicts(run_id=result.run.run_id)[0].verdict is Verdict.INCONCLUSIVE


def test_scenario_timeout_marks_dirty_and_execution_error(tmp_path):
    clock = FakeClock()
    executor = FakeExecutor(
        queue=[FakeResponse(status="timeout", exit_code=None, error="timed out", advance_seconds=60)],
        clock=clock,
    )
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(
        tmp_path, clock=clock, executor=executor
    )
    result = runner.run_scenario("SCN-AD-002", execute=True, inputs=INPUTS_002)
    assert result.run.status == "EXECUTION_FAILED"
    assert result.run.overall_verdict is Verdict.INCONCLUSIVE
    assert result.run.primary_reason_code == ReasonCode.EXECUTION_ERROR.value
    assert result.run.lab_state_after == "DIRTY"
    assert state.read().state is State.DIRTY
    assert "timed out" in result.run.detail


def test_stop_kill_switch_aborts_before_execution_and_marks_dirty(tmp_path):
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(tmp_path)
    (tmp_path / "STOP").write_text("stop", encoding="utf-8")
    result = runner.run_scenario("SCN-AD-002", execute=True, inputs=INPUTS_002)
    assert result.run.status == "ABORTED"
    assert result.run.overall_verdict is Verdict.INCONCLUSIVE
    assert result.run.primary_reason_code == ReasonCode.EXECUTION_ERROR.value
    assert executor.calls == []
    assert "STOP" in result.run.detail
    assert state.read().state is State.DIRTY


def test_kill_switch_during_run_aborts_and_marks_dirty(tmp_path):
    clock = FakeClock()

    def handler(request):
        (tmp_path / "STOP").write_text("stop", encoding="utf-8")
        return FakeResponse(exit_code=0)

    executor = FakeExecutor(handler=handler, clock=clock)
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(
        tmp_path, clock=clock, executor=executor
    )
    result = runner.run_scenario("SCN-AD-002", execute=True, inputs=INPUTS_002)
    assert result.run.status == "ABORTED"
    assert result.run.overall_verdict is Verdict.INCONCLUSIVE
    assert result.run.primary_reason_code == ReasonCode.EXECUTION_ERROR.value
    assert state.read().state is State.DIRTY
    assert len(result.verdicts) == 1
    assert "STOP kill switch" in result.run.detail


def test_evaluate_false_then_evaluate_run(tmp_path):
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(tmp_path)
    pending = runner.run_scenario(
        "SCN-AD-002", execute=True, inputs=INPUTS_002, evaluate=False
    )
    assert pending.run.status == "EXECUTED_PENDING_EVALUATION"
    assert pending.run.overall_verdict is None
    assert repo.get_verdicts(run_id=pending.run.run_id) == []
    assert repo.get_evidence(pending.run.run_id) == []
    assert repo.get_executions(pending.run.run_id)[0].status == "success"

    evaluated = runner.evaluate_run(pending.run.run_id)
    assert evaluated.run.status == "EVALUATED"
    assert evaluated.run.overall_verdict is Verdict.PASS
    assert evaluated.verdicts[0].verdict is Verdict.PASS
    assert {e.layer for e in evaluated.evidence} == {"L1", "L2", "L3"}
    assert repo.get_incident_checks(run_id=pending.run.run_id)[0].status == "PASS"


def test_evaluate_run_unknown_and_unevaluable(tmp_path):
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(tmp_path)
    with pytest.raises(RunnerError, match="unknown run"):
        runner.evaluate_run("missing")
    refused = runner.run_scenario("SCN-AD-002", execute=True, inputs={})
    with pytest.raises(RunnerError, match="no successful scenario execution"):
        runner.evaluate_run(refused.run.run_id)


def test_unexpected_executor_exception_marks_dirty_and_aborts(tmp_path):
    class ExplodingExecutor:
        clock = FakeClock()

        def execute(self, request):
            raise RuntimeError("backend crashed")

    clock = FakeClock()
    executor = ExplodingExecutor()
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(
        tmp_path, clock=clock, executor=executor
    )
    result = runner.run_scenario("SCN-AD-002", execute=True, inputs=INPUTS_002)
    assert result.run.status == "EXECUTION_FAILED"
    assert result.run.overall_verdict is Verdict.INCONCLUSIVE
    assert result.run.primary_reason_code == ReasonCode.EXECUTION_ERROR.value
    assert state.read().state is State.DIRTY
    assert "backend crashed" in result.run.detail


def test_sweep_dry_run_does_not_change_dirty_state(tmp_path):
    clock = FakeClock()
    state = init_lab(tmp_path)
    state.mark_dirty("leftover from crashed run")
    executor = FakeExecutor(handler=lambda req: FakeResponse(exit_code=0, metadata={"found": 1}), clock=clock)
    runner = ValidationRunner(
        catalog=build_catalog("SCN-AD-003"),
        lab_state=state,
        repo=SqliteRepository(tmp_path / "hdv.sqlite3"),
        platform=None,
        inventory=None,
        executor=executor,
        clock=clock,
    )
    result = runner.sweep(
        execute=False,
        scenario_ids=["SCN-AD-003"],
        inputs_by_scenario={"SCN-AD-003": INPUTS_003},
    )
    assert result.report.dry_run is True
    assert result.report.total_found == 1
    assert result.report.ok is False
    assert result.state_before == "DIRTY"
    assert result.state_after == "DIRTY"
    assert state.read().state is State.DIRTY
    assert len(executor.calls) == 1
    assert executor.calls[0].dry_run is True
    assert executor.calls[0].phase == "sweep"
    assert executor.calls[0].run_marker == "HDV-sweep"


def test_sweep_real_verified_clears_dirty_lab(tmp_path):
    clock = FakeClock()
    state = init_lab(tmp_path)
    state.mark_dirty("leftover from crashed run")
    calls = []

    def handler(request):
        calls.append(request)
        if request.dry_run:
            return FakeResponse(exit_code=0, stdout='sweep line\n{"found": 0, "removed": 0}\n')
        return FakeResponse(exit_code=0, stdout='{"found": 1, "removed": 1}')

    executor = FakeExecutor(handler=handler, clock=clock)
    runner = ValidationRunner(
        catalog=build_catalog("SCN-AD-003"),
        lab_state=state,
        repo=SqliteRepository(tmp_path / "hdv.sqlite3"),
        platform=None,
        inventory=None,
        executor=executor,
        clock=clock,
    )
    result = runner.sweep(
        execute=True,
        scenario_ids=["SCN-AD-003"],
        inputs_by_scenario={"SCN-AD-003": INPUTS_003},
        operator="hamza",
    )
    assert result.report.ok is True
    assert result.state_before == "DIRTY"
    assert result.state_after == "CLEAN"
    assert state.read().state is State.CLEAN
    assert len(calls) == 2
    assert calls[0].dry_run is False and calls[1].dry_run is True
    assert result.report.items[0].found == 1
    assert result.report.items[0].removed == 1
    assert result.report.items[0].remaining == 0


def test_sweep_failure_keeps_lab_dirty(tmp_path):
    clock = FakeClock()
    state = init_lab(tmp_path)
    state.mark_dirty("leftover from crashed run")
    executor = FakeExecutor(
        handler=lambda req: FakeResponse(
            exit_code=0 if req.dry_run else 1,
            stderr="" if req.dry_run else "access denied",
            error=None if req.dry_run else "access denied",
            metadata={"found": 0} if req.dry_run else {},
        ),
        clock=clock,
    )
    runner = ValidationRunner(
        catalog=build_catalog("SCN-AD-003"),
        lab_state=state,
        repo=SqliteRepository(tmp_path / "hdv.sqlite3"),
        platform=None,
        inventory=None,
        executor=executor,
        clock=clock,
    )
    result = runner.sweep(
        execute=True,
        scenario_ids=["SCN-AD-003"],
        inputs_by_scenario={"SCN-AD-003": INPUTS_003},
    )
    assert result.report.ok is False
    assert result.state_after == "DIRTY"
    assert state.read().state is State.DIRTY
    assert result.report.items[0].errors


def test_sweep_empty_real_run_never_clears_dirty_lab(tmp_path):
    clock = FakeClock()
    state = init_lab(tmp_path)
    state.mark_dirty("leftover from crashed run")
    executor = FakeExecutor(clock=clock)
    runner = ValidationRunner(
        catalog=build_catalog("SCN-AD-002"),
        lab_state=state,
        repo=SqliteRepository(tmp_path / "hdv.sqlite3"),
        platform=None,
        inventory=None,
        executor=executor,
        clock=clock,
    )
    result = runner.sweep(execute=True, scenario_ids=["SCN-AD-002"])
    assert result.skipped_empty is True
    assert result.state_before == "DIRTY"
    assert result.state_after == "DIRTY"
    assert state.read().state is State.DIRTY
    assert result.errors
    assert executor.calls == []


def test_record_external_evaluates_without_spawning_process(tmp_path):
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(tmp_path)
    started = clock.now()
    finished = started + timedelta(seconds=3)
    result = runner.record_external(
        "SCN-AD-002",
        started_at=started,
        finished_at=finished,
        exit_code=0,
        stdout="requested=true; service_account=svc-hdv-spn; spn=HTTP/svc-hdv-spn; domain=lab.hdv.test",
        inputs=INPUTS_002,
        operator="hamza",
        host="DC01",
    )
    assert result.run.status == "EVALUATED"
    assert result.run.overall_verdict is Verdict.PASS
    assert result.run.cleanup_status == "NOT_REQUIRED"
    assert result.run.lab_state_after == "CLEAN"
    assert result.report_paths is not None and result.report_paths.markdown.is_file()
    assert executor.calls == []
    executions = repo.get_executions(result.run.run_id)
    assert len(executions) == 1
    assert executions[0].metadata["external"] is True
    assert executions[0].metadata["host"] == "DC01"
    assert executions[0].exit_code == 0
    assert executions[0].started_at == started
    assert executions[0].finished_at == finished


def test_record_external_redacts_workspace_and_subscription_ids(tmp_path):
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(tmp_path)
    workspace_id = "workspace-secret-0001"
    subscription_id = "subscription-secret-0001"
    platform.redaction_values = lambda: [workspace_id, subscription_id]
    _wire_platform(platform, clock, row_secret=workspace_id)
    started = clock.now()
    finished = started + timedelta(seconds=3)
    result = runner.record_external(
        "SCN-AD-002",
        started_at=started,
        finished_at=finished,
        exit_code=0,
        stdout=f"requested=true; workspace={workspace_id}; subscription={subscription_id}",
        inputs=INPUTS_002,
        operator="hamza",
        host="DC01",
    )
    assert result.run.overall_verdict is Verdict.PASS
    evidence = repo.get_evidence(result.run.run_id)
    assert evidence
    assert workspace_id not in str(evidence)
    assert "[REDACTED]" in str(evidence)
    execution = repo.get_executions(result.run.run_id)[0]
    assert workspace_id not in str(execution.stdout)
    assert subscription_id not in str(execution.stdout)
    assert result.report_paths is not None
    for path in (result.report_paths.markdown, result.report_paths.html, result.report_paths.attack_layer):
        text = path.read_text(encoding="utf-8")
        assert workspace_id not in text
        assert subscription_id not in text
    assert "[REDACTED]" in result.report_paths.markdown.read_text(encoding="utf-8")


def test_record_external_cleanup_failure_dirties_then_refuses_next_run(tmp_path):
    runner, clock, platform, executor, state, repo, catalog, inventory = _setup(
        tmp_path, scenario_id="SCN-AD-003"
    )
    now = clock.now()
    result = runner.record_external(
        "SCN-AD-003",
        started_at=now,
        finished_at=now,
        exit_code=0,
        stdout="added=true; group=HDV-Groupe-Surveille; member=svc-hdv-spn",
        cleanup_started_at=now,
        cleanup_finished_at=now,
        cleanup_exit_code=1,
        cleanup_stderr="forced cleanup failure",
        inputs=INPUTS_003,
        host="DC01",
    )
    assert result.run.status == "EVALUATED"
    assert result.run.overall_verdict is Verdict.PASS
    assert result.run.cleanup_status == "FAILED"
    assert result.run.lab_state_after == "DIRTY"
    assert state.read().state is State.DIRTY
    assert len(repo.get_executions(result.run.run_id)) == 2

    refused = runner.record_external(
        "SCN-AD-003",
        started_at=now,
        finished_at=now,
        exit_code=0,
        stdout="added=true",
        cleanup_started_at=now,
        cleanup_finished_at=now,
        cleanup_exit_code=0,
        inputs=INPUTS_003,
    )
    assert refused.run.status == "REFUSED"
    assert refused.run.primary_reason_code == ReasonCode.LAB_NOT_CLEAN.value
    assert refused.run.lab_state_after == "DIRTY"
    assert executor.calls == []
