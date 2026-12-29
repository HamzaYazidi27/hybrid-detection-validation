"""End-to-end validation run orchestration (architecture §5.1).

lock -> require CLEAN -> pre-flight -> execute -> cleanup -> evaluate -> persist -> report -> unlock
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .content import (
    ContentCatalog,
    DetectionDoc,
    PlanError,
    ScenarioDoc,
    cleanup_executor,
    render_marker,
    scenario_executor,
)
from .evaluation import EvaluationContext, EvaluationOutcome, EvaluationSettings, Evaluator  # noqa: E402
from .executors import (  # noqa: E402
    Clock,
    DryRunExecutor,
    ExecutionError,
    ExecutionRequest,
    ExecutionResult,
    Executor,
    SystemClock,
    build_execution_request,
)
from .interfaces import AdapterError  # noqa: E402
from .inventory import LabInventory  # noqa: E402
from .lab_state import (  # noqa: E402
    LabLockedError,
    LabState,
    LabStateCorruptError,
    State,
)
from .maturity import Verdict  # noqa: E402
from .models import (  # noqa: E402
    ExecutionRow,
    IncidentCheckRow,
    LayerEvidenceRecord,
    RunRow,
    StoredVerdict,
)
from .preflight import PreflightResult, run_preflight  # noqa: E402
from .reasons import ReasonCode  # noqa: E402
from .reports import ReportGenerator, ReportPaths  # noqa: E402
from .storage import SqliteRepository  # noqa: E402
from . import sweeper as sweeper_module  # noqa: E402
from .sweeper import SweepItem, SweepOutcome, SweepReport  # noqa: E402


class RunnerError(RuntimeError):
    pass


@dataclass
class RunResult:
    run: RunRow
    verdicts: list[StoredVerdict] = field(default_factory=list)
    evidence: list[LayerEvidenceRecord] = field(default_factory=list)
    incident_checks: list[IncidentCheckRow] = field(default_factory=list)
    executions: list[ExecutionRow] = field(default_factory=list)
    preview: list[dict[str, Any]] = field(default_factory=list)
    report_paths: ReportPaths | None = None


@dataclass
class SweepRunResult:
    report: SweepReport
    state_before: str
    state_after: str
    skipped_empty: bool = False
    errors: list[str] = field(default_factory=list)


def _now_utc(clock: Clock) -> datetime:
    value = clock.now()
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _run_id(clock: Clock) -> str:
    return _now_utc(clock).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)


def _safe_state(lab_state: LabState) -> str:
    try:
        return lab_state.read().state.value
    except LabStateCorruptError:
        return "UNKNOWN"
    except OSError:
        return "UNKNOWN"


def _combine_verdicts(verdicts: list[StoredVerdict]) -> Verdict | None:
    if not verdicts:
        return None
    values = [v.verdict for v in verdicts]
    if Verdict.FAIL in values:
        return Verdict.FAIL
    if Verdict.INCONCLUSIVE in values:
        return Verdict.INCONCLUSIVE
    return Verdict.PASS


def _primary_reason(verdicts: list[StoredVerdict], overall: Verdict | None) -> str | None:
    if overall is None:
        return None
    for v in verdicts:
        if v.verdict is overall and v.reason_code:
            return v.reason_code
    for v in verdicts:
        if v.reason_code:
            return v.reason_code
    return None


def _redact_value(value: Any, sensitive: list[str]) -> Any:
    if isinstance(value, str):
        text = value
        for secret in sorted(sensitive, key=len, reverse=True):
            if secret:
                text = text.replace(secret, "[REDACTED]")
        return text
    if isinstance(value, dict):
        return {k: _redact_value(v, sensitive) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_value(v, sensitive) for v in value]
    return value


def _evidence_redacted(record: LayerEvidenceRecord, sensitive: list[str]) -> LayerEvidenceRecord:
    if not sensitive:
        return record
    return replace(
        record,
        query_text=_redact_value(record.query_text, sensitive),
        rows=_redact_value(record.rows, sensitive),
        detail=_redact_value(record.detail, sensitive),
    )


def _incident_redacted(record: IncidentCheckRow, sensitive: list[str]) -> IncidentCheckRow:
    if not sensitive:
        return record
    return replace(
        record,
        evidence=_redact_value(record.evidence, sensitive),
        detail=_redact_value(record.detail, sensitive),
    )


class ValidationRunner:
    def __init__(
        self,
        *,
        catalog: ContentCatalog,
        lab_state: LabState,
        repo: SqliteRepository,
        platform: Any,
        inventory: LabInventory,
        executor: Executor | None = None,
        clock: Clock | None = None,
        report_dir: Path | None = None,
        kill_switch: Path | None = None,
        settings: EvaluationSettings | None = None,
    ) -> None:
        self.catalog = catalog
        self.lab_state = lab_state
        self.repo = repo
        self.platform = platform
        self.inventory = inventory
        self.executor = executor or DryRunExecutor(clock)
        self.clock = clock or SystemClock()
        self.report_dir = Path(report_dir) if report_dir is not None else None
        self.kill_switch = Path(kill_switch) if kill_switch is not None else lab_state.path.parent / "STOP"
        self.settings = settings or EvaluationSettings()

    # -- inputs ----------------------------------------------------------------
    def _sensitive_input_values(self, scenario: ScenarioDoc, values: dict[str, Any]) -> list[str]:
        inputs_def = scenario.data.get("inputs") or {}
        out: list[str] = []
        for name, spec in inputs_def.items():
            if not isinstance(spec, dict) or spec.get("sensitive") is not True:
                continue
            if name in values:
                out.append(str(values[name]))
            elif "default" in spec:
                out.append(str(spec["default"]))
        return [v for v in out if v]

    def _platform_redaction_values(self) -> list[str]:
        getter = getattr(self.platform, "redaction_values", None)
        if not callable(getter):
            return []
        return [str(v) for v in getter() if isinstance(v, str) and v]

    def _environment_redaction_values(self) -> list[str]:
        values = [self.inventory.tenant_id, *self._platform_redaction_values()]
        return list(dict.fromkeys(v for v in values if isinstance(v, str) and v))

    def _redaction_values(self, scenario: ScenarioDoc, values: dict[str, Any]) -> list[str]:
        combined = [*self._sensitive_input_values(scenario, values), *self._environment_redaction_values()]
        return list(dict.fromkeys(v for v in combined if isinstance(v, str) and v))

    def _entity_tokens(self, scenario: ScenarioDoc, values: dict[str, Any]) -> set[str]:
        tokens = set(self.inventory.entity_tokens())
        inputs_def = scenario.data.get("inputs") or {}
        for name, value in values.items():
            spec = inputs_def.get(name) if isinstance(inputs_def, dict) else None
            if isinstance(spec, dict) and spec.get("sensitive") is True:
                continue
            if isinstance(value, (str, int)) and str(value).strip():
                tokens.add(str(value).strip().lower())
        return tokens

    def _kill(self) -> bool:
        return self.kill_switch.exists()

    def _make_generator(self, sensitive: list[str]) -> ReportGenerator:
        redact = list(sensitive) + self._environment_redaction_values()
        return ReportGenerator(self.repo, self.catalog, redact=redact)

    def _write_report(self, run_id: str, sensitive: list[str]) -> ReportPaths | None:
        if self.report_dir is None:
            return None
        return self._make_generator(sensitive).write_report(self.report_dir, run_id=run_id)

    # -- dry run / plan --------------------------------------------------------
    def dry_run(self, scenario_id: str, *, inputs: dict[str, Any] | None = None) -> RunResult:
        scenario, pairs = self._pair(scenario_id)
        marker = render_marker(scenario, "dryrun")
        values = dict(inputs or {})
        preview = self._preview(scenario, values, marker)
        now = _now_utc(self.clock)
        run = RunRow(
            run_id="",
            scenario_id=scenario.id,
            scenario_version=scenario.version,
            started_at=now,
            finished_at=now,
            operator="",
            dry_run=True,
            approved=False,
            marker=marker,
            status="DRY_RUN",
            details={"preview": preview},
        )
        return RunResult(run=run, preview=preview)

    def _preview(self, scenario: ScenarioDoc, values: dict[str, Any], marker: str) -> list[dict[str, Any]]:
        specs: list[tuple[str, dict[str, Any]]] = [("scenario", scenario_executor(scenario))]
        cleanup = cleanup_executor(scenario)
        if cleanup is not None:
            specs.append(("cleanup", cleanup))
        sweep = (scenario.data.get("cleanup") or {}).get("sweep")
        if scenario.cleanup_required and isinstance(sweep, dict) and isinstance(sweep.get("executor"), dict):
            specs.append(("sweep", sweep["executor"]))
        preview: list[dict[str, Any]] = []
        for phase, spec in specs:
            request = build_execution_request(
                scenario, spec, values, phase=phase, run_id="dryrun", run_marker=marker, dry_run=True
            )
            preview.append(
                {
                    "phase": phase,
                    "executor_type": request.executor_type,
                    "script": request.script,
                    "arguments": list(request.redacted_arguments),
                    "timeout_seconds": request.timeout.total_seconds(),
                    "elevation_required": request.elevation_required,
                }
            )
        return preview

    def _pair(self, scenario_id: str) -> tuple[ScenarioDoc, list[tuple[DetectionDoc, dict[str, Any]]]]:
        pairs = self.catalog.pairs_for(scenario_id)
        if not pairs:
            raise RunnerError(f"no scenario/detection pair for {scenario_id}")
        scenario, resolved = pairs[0]
        return scenario, resolved

    # -- run -------------------------------------------------------------------
    def run_scenario(
        self,
        scenario_id: str,
        *,
        execute: bool = False,
        approved: bool = False,
        inputs: dict[str, Any] | None = None,
        operator: str = "operator",
        evaluate: bool = True,
    ) -> RunResult:
        scenario, pairs = self._pair(scenario_id)
        if not execute:
            return self.dry_run(scenario.id, inputs=inputs)
        if self._kill():
            # Fail closed even before lock: STOP present means abort and mark dirty.
            self.lab_state.mark_dirty("STOP kill switch present", scenario_id=scenario.id)
            return self._refuse(
                scenario, pairs, approved=approved, operator=operator,
                reason_code=ReasonCode.EXECUTION_ERROR.value,
                status="ABORTED",
                detail="STOP kill switch present",
            )
        try:
            with self.lab_state.run_lock():
                return self._run_locked(
                    scenario, pairs, approved=approved, inputs=inputs, operator=operator, evaluate=evaluate
                )
        except LabLockedError as exc:
            return self._refuse(
                scenario, pairs, approved=approved, operator=operator,
                reason_code=ReasonCode.LAB_NOT_CLEAN.value,
                status="REFUSED",
                detail=f"run lock held: {exc}",
            )

    def _refuse(
        self,
        scenario: ScenarioDoc,
        pairs: list[tuple[DetectionDoc, dict[str, Any]]],
        *,
        approved: bool,
        operator: str,
        reason_code: str,
        status: str,
        detail: str,
        preflight: PreflightResult | None = None,
        marker: str = "",
    ) -> RunResult:
        now = _now_utc(self.clock)
        run_id = _run_id(self.clock)
        run = RunRow(
            run_id=run_id,
            scenario_id=scenario.id,
            scenario_version=scenario.version,
            started_at=now,
            finished_at=now,
            operator=operator,
            dry_run=False,
            approved=approved,
            marker=marker,
            status=status,
            overall_verdict=Verdict.INCONCLUSIVE,
            primary_reason_code=reason_code,
            cleanup_status="NOT_STARTED",
            lab_state_after=_safe_state(self.lab_state),
            detail=detail,
            details={"preflight": preflight.as_dicts() if preflight else []},
        )
        self.repo.save_run(run)
        verdicts: list[StoredVerdict] = []
        for detection, expected in pairs:
            verdict = StoredVerdict(
                run_id=run_id,
                detection_id=detection.id,
                detection_version=detection.version,
                scenario_id=scenario.id,
                expected_outcome=str(expected.get("expected_outcome", "alert")),
                verdict=Verdict.INCONCLUSIVE,
                reason_code=reason_code,
                evidence_complete=False,
                finished_at=now,
                detail=detail,
            )
            self.repo.save_verdict(verdict)
            verdicts.append(verdict)
        report_paths = None
        try:
            report_paths = self._write_report(run_id, [])
        except Exception:  # noqa: BLE001 - report failure must not hide a refusal
            report_paths = None
        return RunResult(run=run, verdicts=verdicts, report_paths=report_paths)

    def _run_locked(
        self,
        scenario: ScenarioDoc,
        pairs: list[tuple[DetectionDoc, dict[str, Any]]],
        *,
        approved: bool,
        inputs: dict[str, Any] | None,
        operator: str,
        evaluate: bool,
    ) -> RunResult:
        started = _now_utc(self.clock)
        run_id = _run_id(self.clock)
        marker = render_marker(scenario, run_id)
        values = dict(inputs or {})
        sensitive = self._redaction_values(scenario, values)
        details: dict[str, Any] = {}
        run = RunRow(
            run_id=run_id,
            scenario_id=scenario.id,
            scenario_version=scenario.version,
            started_at=started,
            finished_at=None,
            operator=operator,
            dry_run=False,
            approved=approved,
            marker=marker,
            status="RUNNING",
            cleanup_status="NOT_STARTED",
            lab_state_after=_safe_state(self.lab_state),
            details=details,
        )
        self.repo.save_run(run)

        preflight = run_preflight(
            scenario=scenario,
            detections=pairs,
            inventory=self.inventory,
            lab_state=self.lab_state,
            telemetry=self.platform,
            rule_source=self.platform,
            environment=self.platform,
            approved=approved,
            now=started,
        )
        details["preflight"] = preflight.as_dicts()
        if not preflight.ok:
            code = preflight.primary_reason_code or ReasonCode.EXECUTION_ERROR.value
            failed_names = ", ".join(c.name for c in preflight.failures)
            run = replace(
                run,
                status="REFUSED",
                finished_at=_now_utc(self.clock),
                overall_verdict=Verdict.INCONCLUSIVE,
                primary_reason_code=code,
                cleanup_status="NOT_STARTED",
                lab_state_after=_safe_state(self.lab_state),
                detail=f"pre-flight refused ({failed_names})",
                details=details,
            )
            self.repo.save_run(run)
            verdicts: list[StoredVerdict] = []
            for detection, expected in pairs:
                verdict = StoredVerdict(
                    run_id=run_id,
                    detection_id=detection.id,
                    detection_version=detection.version,
                    scenario_id=scenario.id,
                    expected_outcome=str(expected.get("expected_outcome", "alert")),
                    verdict=Verdict.INCONCLUSIVE,
                    reason_code=code,
                    evidence_complete=False,
                    finished_at=_now_utc(self.clock),
                    detail=f"pre-flight refused: {failed_names}",
                )
                self.repo.save_verdict(verdict)
                verdicts.append(verdict)
            report_paths = None
            try:
                report_paths = self._write_report(run_id, sensitive)
            except Exception:  # noqa: BLE001
                report_paths = None
            return RunResult(run=run, verdicts=verdicts, report_paths=report_paths)

        # Build requests (missing inputs / unsafe script fail closed before execution).
        try:
            scenario_request = build_execution_request(
                scenario,
                scenario_executor(scenario),
                values,
                phase="scenario",
                run_id=run_id,
                run_marker=marker,
            )
            cleanup_spec = cleanup_executor(scenario)
            cleanup_request = (
                build_execution_request(
                    scenario,
                    cleanup_spec,
                    values,
                    phase="cleanup",
                    run_id=run_id,
                    run_marker=marker,
                )
                if cleanup_spec is not None
                else None
            )
        except ExecutionError as exc:
            return self._finish_refused_execution(run, pairs, details, sensitive, str(exc))

        executions: list[ExecutionRow] = []
        verdicts: list[StoredVerdict] = []
        evidence_all: list[LayerEvidenceRecord] = []
        incident_all: list[IncidentCheckRow] = []
        scenario_started = False
        scenario_result: ExecutionResult | None = None
        cleanup_status = "NOT_REQUIRED"
        try:
            scenario_started = True
            scenario_result = self._execute_safe(scenario_request)
            executions.append(self._execution_row(run_id, 1, scenario_result, sensitive))
            self.repo.add_execution(executions[-1])

            if cleanup_request is not None:
                cleanup_result = self._execute_safe(cleanup_request)
                executions.append(self._execution_row(run_id, 2, cleanup_result, sensitive))
                self.repo.add_execution(executions[-1])
                if cleanup_result.status == "success" and cleanup_result.exit_code == 0:
                    cleanup_status = "SUCCEEDED"
                else:
                    cleanup_status = "FAILED"
                    reason = cleanup_result.error or f"status={cleanup_result.status} exit={cleanup_result.exit_code}"
                    self.lab_state.mark_dirty(
                        f"cleanup failed: {reason}", run_id=run_id, scenario_id=scenario.id
                    )
            else:
                cleanup_status = "NOT_REQUIRED"

            # Timeout / executor error leaves the lab in an uncertain state -> DIRTY.
            if scenario_result.status in ("timeout", "error", "dry_run") and cleanup_status != "FAILED":
                self.lab_state.mark_dirty(
                    f"scenario execution {scenario_result.status}: {scenario_result.error or ''}".strip(),
                    run_id=run_id,
                    scenario_id=scenario.id,
                )

            if self._kill():
                self.lab_state.mark_dirty(
                    "STOP kill switch present during run", run_id=run_id, scenario_id=scenario.id
                )
                now = _now_utc(self.clock)
                for detection, expected in pairs:
                    verdict = StoredVerdict(
                        run_id=run_id,
                        detection_id=detection.id,
                        detection_version=detection.version,
                        scenario_id=scenario.id,
                        expected_outcome=str(expected.get("expected_outcome", "alert")),
                        verdict=Verdict.INCONCLUSIVE,
                        reason_code=ReasonCode.EXECUTION_ERROR.value,
                        evidence_complete=False,
                        finished_at=now,
                        detail="aborted by STOP kill switch",
                    )
                    self.repo.save_verdict(verdict)
                    verdicts.append(verdict)
                run = self._finalize_run(
                    run, details, status="ABORTED", verdicts=verdicts, cleanup_status=cleanup_status,
                    detail="aborted by STOP kill switch",
                )
                report_paths = self._safe_report(run_id, sensitive)
                return RunResult(
                    run=run, verdicts=verdicts, evidence=evidence_all, incident_checks=incident_all,
                    executions=executions, report_paths=report_paths,
                )

            if scenario_result.status != "success" or scenario_result.exit_code != 0:
                now = _now_utc(self.clock)
                detail = (
                    "scenario execution failed: "
                    + (scenario_result.error or f"status={scenario_result.status} exit={scenario_result.exit_code}")
                )
                for detection, expected in pairs:
                    verdict = StoredVerdict(
                        run_id=run_id,
                        detection_id=detection.id,
                        detection_version=detection.version,
                        scenario_id=scenario.id,
                        expected_outcome=str(expected.get("expected_outcome", "alert")),
                        verdict=Verdict.INCONCLUSIVE,
                        reason_code=ReasonCode.EXECUTION_ERROR.value,
                        evidence_complete=False,
                        finished_at=now,
                        detail=detail,
                    )
                    self.repo.save_verdict(verdict)
                    verdicts.append(verdict)
                run = self._finalize_run(
                    run, details, status="EXECUTION_FAILED", verdicts=verdicts,
                    cleanup_status=cleanup_status, detail=detail,
                )
                report_paths = self._safe_report(run_id, sensitive)
                return RunResult(
                    run=run, verdicts=verdicts, evidence=evidence_all, incident_checks=incident_all,
                    executions=executions, report_paths=report_paths,
                )

            if not evaluate:
                run = self._finalize_run(
                    run, details, status="EXECUTED_PENDING_EVALUATION", verdicts=[], cleanup_status=cleanup_status,
                    detail="scenario executed; evaluation deferred",
                )
                report_paths = self._safe_report(run_id, sensitive)
                return RunResult(
                    run=run, verdicts=[], evidence=[], incident_checks=[], executions=executions,
                    report_paths=report_paths,
                )

            evaluator = Evaluator(
                telemetry=self.platform,
                alert_source=self.platform,
                incident_source=self.platform,
                clock=self.clock,
                settings=self.settings,
            )
            tokens = self._entity_tokens(scenario, values)
            eval_started = scenario_result.started_at or started
            for detection, expected in pairs:
                context = EvaluationContext(
                    scenario=scenario,
                    detection=detection,
                    expected=expected,
                    run_id=run_id,
                    marker=marker,
                    execution_started_at=eval_started,
                    entity_tokens=set(tokens),
                )
                outcome = evaluator.evaluate(context)
                self._persist_outcome(run_id, outcome, sensitive)
                verdicts.append(
                    StoredVerdict(
                        run_id=run_id,
                        detection_id=outcome.detection_id,
                        detection_version=outcome.detection_version,
                        scenario_id=scenario.id,
                        expected_outcome=outcome.expected_outcome,
                        verdict=outcome.verdict,
                        reason_code=outcome.reason_code,
                        evidence_complete=outcome.evidence_complete,
                        finished_at=outcome.finished_at,
                        detail=outcome.detail,
                    )
                )
                evidence_all.extend(_evidence_redacted(e, sensitive) for e in outcome.evidence)
                incident_all.extend(_incident_redacted(i, sensitive) for i in outcome.incident_checks)

            run = self._finalize_run(
                run, details, status="EVALUATED", verdicts=verdicts, cleanup_status=cleanup_status,
            )
            report_paths = self._safe_report(run_id, sensitive)
            return RunResult(
                run=run, verdicts=verdicts, evidence=evidence_all, incident_checks=incident_all,
                executions=executions, report_paths=report_paths,
            )
        except KeyboardInterrupt:
            if scenario_started:
                self.lab_state.mark_dirty("runner interrupted by operator", run_id=run_id, scenario_id=scenario.id)
            raise
        except Exception as exc:  # noqa: BLE001 - runner crash must fail closed -> DIRTY
            if scenario_started:
                self.lab_state.mark_dirty(
                    f"runner error: {type(exc).__name__}: {exc}", run_id=run_id, scenario_id=scenario.id
                )
            now = _now_utc(self.clock)
            for detection, expected in pairs:
                if any(v.detection_id == detection.id for v in verdicts):
                    continue
                verdict = StoredVerdict(
                    run_id=run_id,
                    detection_id=detection.id,
                    detection_version=detection.version,
                    scenario_id=scenario.id,
                    expected_outcome=str(expected.get("expected_outcome", "alert")),
                    verdict=Verdict.INCONCLUSIVE,
                    reason_code=ReasonCode.EXECUTION_ERROR.value,
                    evidence_complete=False,
                    finished_at=now,
                    detail=f"runner error: {type(exc).__name__}: {exc}",
                )
                self.repo.save_verdict(verdict)
                verdicts.append(verdict)
            run = self._finalize_run(
                run, details, status="ABORTED", verdicts=verdicts, cleanup_status=cleanup_status,
                detail=f"runner error: {type(exc).__name__}: {exc}",
            )
            report_paths = self._safe_report(run_id, sensitive)
            return RunResult(
                run=run, verdicts=verdicts, evidence=evidence_all, incident_checks=incident_all,
                executions=executions, report_paths=report_paths,
            )

    def _execute_safe(self, request: ExecutionRequest) -> ExecutionResult:
        try:
            result = self.executor.execute(request)
        except Exception as exc:  # noqa: BLE001
            now = _now_utc(self.clock)
            return ExecutionResult(
                phase=request.phase,
                executor_type=request.executor_type,
                script=request.script,
                arguments=request.redacted_arguments,
                redacted_arguments=request.redacted_arguments,
                started_at=now,
                finished_at=now,
                exit_code=None,
                status="error",
                error=f"{type(exc).__name__}: {exc}",
            )
        if not isinstance(result, ExecutionResult):
            now = _now_utc(self.clock)
            return ExecutionResult(
                phase=request.phase,
                executor_type=request.executor_type,
                script=request.script,
                arguments=request.redacted_arguments,
                redacted_arguments=request.redacted_arguments,
                started_at=now,
                finished_at=now,
                exit_code=None,
                status="error",
                error="executor returned an invalid result",
            )
        return result

    def _execution_row(
        self, run_id: str, sequence: int, result: ExecutionResult, sensitive: list[str] | None = None
    ) -> ExecutionRow:
        secrets = sensitive or []
        return ExecutionRow(
            run_id=run_id,
            sequence=sequence,
            phase=result.phase,
            executor_type=result.executor_type,
            script=result.script,
            arguments=list(result.redacted_arguments),
            started_at=result.started_at,
            finished_at=result.finished_at,
            exit_code=result.exit_code,
            status=result.status,
            error=_redact_value(result.error, secrets) if result.error else result.error,
            stdout=_redact_value(result.stdout, secrets) if result.stdout else result.stdout,
            stderr=_redact_value(result.stderr, secrets) if result.stderr else result.stderr,
            metadata=_redact_value(dict(result.metadata), secrets),
        )

    def _persist_outcome(self, run_id: str, outcome: EvaluationOutcome, sensitive: list[str]) -> None:
        for evidence in outcome.evidence:
            self.repo.add_evidence(_evidence_redacted(evidence, sensitive))
        for check in outcome.incident_checks:
            self.repo.add_incident_check(_incident_redacted(check, sensitive))
        verdict = StoredVerdict(
            run_id=run_id,
            detection_id=outcome.detection_id,
            detection_version=outcome.detection_version,
            scenario_id=outcome.scenario_id,
            expected_outcome=outcome.expected_outcome,
            verdict=outcome.verdict,
            reason_code=outcome.reason_code,
            evidence_complete=outcome.evidence_complete,
            finished_at=outcome.finished_at,
            detail=outcome.detail,
        )
        self.repo.save_verdict(verdict)

    def _finish_refused_execution(
        self,
        run: RunRow,
        pairs: list[tuple[DetectionDoc, dict[str, Any]]],
        details: dict[str, Any],
        sensitive: list[str],
        detail: str,
    ) -> RunResult:
        now = _now_utc(self.clock)
        verdicts: list[StoredVerdict] = []
        for detection, expected in pairs:
            verdict = StoredVerdict(
                run_id=run.run_id,
                detection_id=detection.id,
                detection_version=detection.version,
                scenario_id=run.scenario_id,
                expected_outcome=str(expected.get("expected_outcome", "alert")),
                verdict=Verdict.INCONCLUSIVE,
                reason_code=ReasonCode.EXECUTION_ERROR.value,
                evidence_complete=False,
                finished_at=now,
                detail=detail,
            )
            self.repo.save_verdict(verdict)
            verdicts.append(verdict)
        run = replace(
            run,
            status="REFUSED",
            finished_at=now,
            overall_verdict=Verdict.INCONCLUSIVE,
            primary_reason_code=ReasonCode.EXECUTION_ERROR.value,
            cleanup_status="NOT_STARTED",
            lab_state_after=_safe_state(self.lab_state),
            detail=detail,
            details=details,
        )
        self.repo.save_run(run)
        report_paths = self._safe_report(run.run_id, sensitive)
        return RunResult(run=run, verdicts=verdicts, report_paths=report_paths)

    def _finalize_run(
        self,
        run: RunRow,
        details: dict[str, Any],
        *,
        status: str,
        verdicts: list[StoredVerdict],
        cleanup_status: str,
        detail: str | None = None,
    ) -> RunRow:
        overall = _combine_verdicts(verdicts)
        finished = _now_utc(self.clock)
        final = replace(
            run,
            status=status,
            finished_at=finished,
            overall_verdict=overall,
            primary_reason_code=_primary_reason(verdicts, overall),
            cleanup_status=cleanup_status,
            lab_state_after=_safe_state(self.lab_state),
            detail=detail if detail is not None else run.detail,
            details=details,
        )
        self.repo.save_run(final)
        return final

    def _safe_report(self, run_id: str, sensitive: list[str]) -> ReportPaths | None:
        try:
            return self._write_report(run_id, sensitive)
        except Exception:  # noqa: BLE001
            return None

    # -- read-only preflight and externally executed scenarios ----------------
    def _preflight_for(
        self,
        scenario: ScenarioDoc,
        pairs: list[tuple[DetectionDoc, dict[str, Any]]],
        *,
        approved: bool,
    ) -> PreflightResult:
        return run_preflight(
            scenario=scenario,
            detections=pairs,
            inventory=self.inventory,
            lab_state=self.lab_state,
            telemetry=self.platform,
            rule_source=self.platform,
            environment=self.platform,
            approved=approved,
            now=_now_utc(self.clock),
        )

    def check_preflight(self, scenario_id: str, *, approved: bool = False) -> PreflightResult:
        scenario, pairs = self._pair(scenario_id)
        return self._preflight_for(scenario, pairs, approved=approved)

    def record_external(
        self,
        scenario_id: str,
        *,
        started_at: datetime,
        finished_at: datetime,
        exit_code: int,
        stdout: str = "",
        stderr: str = "",
        cleanup_started_at: datetime | None = None,
        cleanup_finished_at: datetime | None = None,
        cleanup_exit_code: int | None = None,
        cleanup_stdout: str = "",
        cleanup_stderr: str = "",
        approved: bool = False,
        inputs: dict[str, Any] | None = None,
        operator: str = "operator",
        host: str | None = None,
        evaluate: bool = True,
    ) -> RunResult:
        """Persist an operator-executed scenario (e.g. via vmrun) and evaluate it live.

        The engine never spawns a process here: times, exit codes and stdout/stderr come from
        the execution host. Lab state, approval, input validation and cleanup failure handling
        follow the same fail-closed rules as ``run --execute``.
        """
        scenario, pairs = self._pair(scenario_id)
        started_at = self._require_utc(started_at, "started_at")
        finished_at = self._require_utc(finished_at, "finished_at")
        if finished_at < started_at:
            raise RunnerError("finished_at must not precede started_at")
        if self._kill():
            self.lab_state.mark_dirty("STOP kill switch present", scenario_id=scenario.id)
            return self._refuse(
                scenario, pairs, approved=approved, operator=operator,
                reason_code=ReasonCode.EXECUTION_ERROR.value,
                status="ABORTED", detail="STOP kill switch present",
            )
        try:
            with self.lab_state.run_lock():
                return self._record_external_locked(
                    scenario,
                    pairs,
                    started_at=started_at,
                    finished_at=finished_at,
                    exit_code=int(exit_code),
                    stdout=stdout or "",
                    stderr=stderr or "",
                    cleanup_started_at=cleanup_started_at,
                    cleanup_finished_at=cleanup_finished_at,
                    cleanup_exit_code=cleanup_exit_code,
                    cleanup_stdout=cleanup_stdout or "",
                    cleanup_stderr=cleanup_stderr or "",
                    approved=approved,
                    inputs=inputs,
                    operator=operator,
                    host=host,
                    evaluate=evaluate,
                )
        except LabLockedError as exc:
            return self._refuse(
                scenario, pairs, approved=approved, operator=operator,
                reason_code=ReasonCode.LAB_NOT_CLEAN.value,
                status="REFUSED", detail=f"run lock held: {exc}",
            )

    @staticmethod
    def _require_utc(value: datetime, name: str) -> datetime:
        if not isinstance(value, datetime):
            raise RunnerError(f"{name} must be a datetime")
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def _record_external_locked(
        self,
        scenario: ScenarioDoc,
        pairs: list[tuple[DetectionDoc, dict[str, Any]]],
        *,
        started_at: datetime,
        finished_at: datetime,
        exit_code: int,
        stdout: str,
        stderr: str,
        cleanup_started_at: datetime | None,
        cleanup_finished_at: datetime | None,
        cleanup_exit_code: int | None,
        cleanup_stdout: str,
        cleanup_stderr: str,
        approved: bool,
        inputs: dict[str, Any] | None,
        operator: str,
        host: str | None,
        evaluate: bool,
    ) -> RunResult:
        preflight = self._preflight_for(scenario, pairs, approved=approved)
        if not preflight.ok:
            failed_detail = "; ".join(
                f"{c.name}:{c.reason_code or 'FAILED'}({c.detail})" for c in preflight.failures
            )
            return self._refuse(
                scenario, pairs, approved=approved, operator=operator,
                reason_code=preflight.primary_reason_code or ReasonCode.EXECUTION_ERROR.value,
                status="REFUSED",
                detail=f"pre-flight failed: {failed_detail}",
                preflight=preflight,
            )
        values = dict(inputs or {})
        run_id = _run_id(self.clock)
        marker = render_marker(scenario, run_id)
        sensitive = self._redaction_values(scenario, values)
        try:
            scenario_request = build_execution_request(
                scenario, scenario_executor(scenario), values,
                phase="scenario", run_id=run_id, run_marker=marker,
            )
            cleanup_spec = cleanup_executor(scenario)
            cleanup_request = (
                build_execution_request(
                    scenario, cleanup_spec, values,
                    phase="cleanup", run_id=run_id, run_marker=marker,
                )
                if cleanup_spec is not None else None
            )
        except ExecutionError as exc:
            return self._refuse(
                scenario, pairs, approved=approved, operator=operator,
                reason_code=ReasonCode.EXECUTION_ERROR.value,
                status="REFUSED", detail=str(exc), marker=marker,
            )
        if cleanup_request is not None:
            if cleanup_started_at is None or cleanup_finished_at is None or cleanup_exit_code is None:
                return self._refuse(
                    scenario, pairs, approved=approved, operator=operator,
                    reason_code=ReasonCode.EXECUTION_ERROR.value,
                    status="REFUSED",
                    detail="cleanup execution evidence (start, finish, exit code) is required for this scenario",
                    marker=marker,
                )
            cleanup_started_at = self._require_utc(cleanup_started_at, "cleanup_started_at")
            cleanup_finished_at = self._require_utc(cleanup_finished_at, "cleanup_finished_at")
            if cleanup_finished_at < cleanup_started_at:
                raise RunnerError("cleanup_finished_at must not precede cleanup_started_at")

        details: dict[str, Any] = {"source": "manual_external"}
        if host:
            details["host"] = host
        run = RunRow(
            run_id=run_id,
            scenario_id=scenario.id,
            scenario_version=scenario.version,
            started_at=started_at,
            finished_at=None,
            operator=operator,
            dry_run=False,
            approved=approved,
            marker=marker,
            status="RUNNING",
            cleanup_status="NOT_STARTED",
            lab_state_after=_safe_state(self.lab_state),
            details=details,
        )
        self.repo.save_run(run)
        scenario_metadata: dict[str, Any] = {"external": True}
        if host:
            scenario_metadata["host"] = host
        scenario_result = ExecutionResult(
            phase="scenario",
            executor_type=scenario_request.executor_type,
            script=scenario_request.script,
            arguments=scenario_request.redacted_arguments,
            redacted_arguments=scenario_request.redacted_arguments,
            started_at=started_at,
            finished_at=finished_at,
            exit_code=exit_code,
            status="success" if exit_code == 0 else "failed",
            error=None if exit_code == 0 else f"external scenario exited with code {exit_code}",
            stdout=stdout,
            stderr=stderr,
            metadata=scenario_metadata,
        )
        executions: list[ExecutionRow] = [self._execution_row(run_id, 1, scenario_result, sensitive)]
        self.repo.add_execution(executions[-1])
        cleanup_status = "NOT_REQUIRED"
        if cleanup_request is not None:
            cleanup_metadata: dict[str, Any] = {"external": True}
            if host:
                cleanup_metadata["host"] = host
            cleanup_result = ExecutionResult(
                phase="cleanup",
                executor_type=cleanup_request.executor_type,
                script=cleanup_request.script,
                arguments=cleanup_request.redacted_arguments,
                redacted_arguments=cleanup_request.redacted_arguments,
                started_at=cleanup_started_at,
                finished_at=cleanup_finished_at,
                exit_code=cleanup_exit_code,
                status="success" if cleanup_exit_code == 0 else "failed",
                error=None if cleanup_exit_code == 0 else f"external cleanup exited with code {cleanup_exit_code}",
                stdout=cleanup_stdout,
                stderr=cleanup_stderr,
                metadata=cleanup_metadata,
            )
            executions.append(self._execution_row(run_id, 2, cleanup_result, sensitive))
            self.repo.add_execution(executions[-1])
            if cleanup_exit_code == 0:
                cleanup_status = "SUCCEEDED"
            else:
                cleanup_status = "FAILED"
                self.lab_state.mark_dirty(
                    f"cleanup failed: external exit={cleanup_exit_code}",
                    run_id=run_id,
                    scenario_id=scenario.id,
                )
        if scenario_result.status != "success" or scenario_result.exit_code != 0:
            now = _now_utc(self.clock)
            detail = "scenario execution failed: " + str(scenario_result.error or scenario_result.exit_code)
            verdicts: list[StoredVerdict] = []
            for detection, expected in pairs:
                verdict = StoredVerdict(
                    run_id=run_id,
                    detection_id=detection.id,
                    detection_version=detection.version,
                    scenario_id=scenario.id,
                    expected_outcome=str(expected.get("expected_outcome", "alert")),
                    verdict=Verdict.INCONCLUSIVE,
                    reason_code=ReasonCode.EXECUTION_ERROR.value,
                    evidence_complete=False,
                    finished_at=now,
                    detail=detail,
                )
                self.repo.save_verdict(verdict)
                verdicts.append(verdict)
            run = self._finalize_run(
                run, details, status="EXECUTION_FAILED", verdicts=verdicts,
                cleanup_status=cleanup_status, detail=detail,
            )
            return RunResult(
                run=run, verdicts=verdicts, executions=executions,
                report_paths=self._safe_report(run_id, sensitive),
            )
        if not evaluate:
            run = self._finalize_run(
                run, details, status="EXECUTED_PENDING_EVALUATION", verdicts=[],
                cleanup_status=cleanup_status, detail="external scenario executed; evaluation deferred",
            )
            return RunResult(
                run=run, verdicts=[], executions=executions,
                report_paths=self._safe_report(run_id, sensitive),
            )
        try:
            evaluator = Evaluator(
                telemetry=self.platform,
                alert_source=self.platform,
                incident_source=self.platform,
                clock=self.clock,
                settings=self.settings,
            )
            tokens = self._entity_tokens(scenario, values)
            verdicts = []
            evidence_all: list[LayerEvidenceRecord] = []
            incident_all: list[IncidentCheckRow] = []
            for detection, expected in pairs:
                context = EvaluationContext(
                    scenario=scenario,
                    detection=detection,
                    expected=expected,
                    run_id=run_id,
                    marker=marker,
                    execution_started_at=started_at,
                    entity_tokens=set(tokens),
                )
                outcome = evaluator.evaluate(context)
                self._persist_outcome(run_id, outcome, sensitive)
                verdicts.append(
                    StoredVerdict(
                        run_id=run_id,
                        detection_id=outcome.detection_id,
                        detection_version=outcome.detection_version,
                        scenario_id=scenario.id,
                        expected_outcome=outcome.expected_outcome,
                        verdict=outcome.verdict,
                        reason_code=outcome.reason_code,
                        evidence_complete=outcome.evidence_complete,
                        finished_at=outcome.finished_at,
                        detail=outcome.detail,
                    )
                )
                evidence_all.extend(_evidence_redacted(e, sensitive) for e in outcome.evidence)
                incident_all.extend(_incident_redacted(i, sensitive) for i in outcome.incident_checks)
            run = self._finalize_run(
                run, details, status="EVALUATED", verdicts=verdicts,
                cleanup_status=cleanup_status,
            )
            return RunResult(
                run=run, verdicts=verdicts, evidence=evidence_all,
                incident_checks=incident_all, executions=executions,
                report_paths=self._safe_report(run_id, sensitive),
            )
        except Exception as exc:  # noqa: BLE001 - runner error must fail closed -> DIRTY
            self.lab_state.mark_dirty(
                f"runner error: {type(exc).__name__}: {exc}",
                run_id=run_id,
                scenario_id=scenario.id,
            )
            now = _now_utc(self.clock)
            detail = f"runner error: {type(exc).__name__}: {exc}"
            verdicts = []
            for detection, expected in pairs:
                verdict = StoredVerdict(
                    run_id=run_id,
                    detection_id=detection.id,
                    detection_version=detection.version,
                    scenario_id=scenario.id,
                    expected_outcome=str(expected.get("expected_outcome", "alert")),
                    verdict=Verdict.INCONCLUSIVE,
                    reason_code=ReasonCode.EXECUTION_ERROR.value,
                    evidence_complete=False,
                    finished_at=now,
                    detail=detail,
                )
                self.repo.save_verdict(verdict)
                verdicts.append(verdict)
            run = self._finalize_run(
                run, details, status="ABORTED", verdicts=verdicts,
                cleanup_status=cleanup_status, detail=detail,
            )
            return RunResult(
                run=run, verdicts=verdicts, executions=executions,
                report_paths=self._safe_report(run_id, sensitive),
            )

    # -- evaluation of an existing run ----------------------------------------
    def evaluate_run(self, run_id: str) -> RunResult:
        run = self.repo.get_run(run_id)
        if run is None:
            raise RunnerError(f"unknown run '{run_id}'")
        executions = self.repo.get_executions(run_id)
        scenario_exec = next((e for e in executions if e.phase == "scenario"), None)
        if scenario_exec is None or scenario_exec.status != "success" or scenario_exec.exit_code != 0:
            raise RunnerError(f"run '{run_id}' has no successful scenario execution to evaluate")
        scenario, pairs = self._pair(run.scenario_id)
        started = scenario_exec.started_at or run.started_at
        self.repo.delete_evaluation(run_id)
        evaluator = Evaluator(
            telemetry=self.platform,
            alert_source=self.platform,
            incident_source=self.platform,
            clock=self.clock,
            settings=self.settings,
        )
        tokens = self.inventory.entity_tokens()
        verdicts: list[StoredVerdict] = []
        evidence_all: list[LayerEvidenceRecord] = []
        incident_all: list[IncidentCheckRow] = []
        for detection, expected in pairs:
            context = EvaluationContext(
                scenario=scenario,
                detection=detection,
                expected=expected,
                run_id=run_id,
                marker=run.marker,
                execution_started_at=started,
                entity_tokens=set(tokens),
            )
            outcome = evaluator.evaluate(context)
            self._persist_outcome(run_id, outcome, self._environment_redaction_values())
            verdicts.append(
                StoredVerdict(
                    run_id=run_id,
                    detection_id=outcome.detection_id,
                    detection_version=outcome.detection_version,
                    scenario_id=scenario.id,
                    expected_outcome=outcome.expected_outcome,
                    verdict=outcome.verdict,
                    reason_code=outcome.reason_code,
                    evidence_complete=outcome.evidence_complete,
                    finished_at=outcome.finished_at,
                    detail=outcome.detail,
                )
            )
            evidence_all.extend(outcome.evidence)
            incident_all.extend(outcome.incident_checks)
        details = dict(run.details)
        run = self._finalize_run(
            run, details, status="EVALUATED", verdicts=verdicts,
            cleanup_status=run.cleanup_status or "NOT_REQUIRED",
        )
        report_paths = self._safe_report(run_id, self._environment_redaction_values())
        return RunResult(
            run=run, verdicts=verdicts, evidence=evidence_all, incident_checks=incident_all,
            executions=executions, report_paths=report_paths,
        )

    # -- sweeper ---------------------------------------------------------------
    def sweep(
        self,
        *,
        execute: bool = False,
        scenario_ids: list[str] | None = None,
        inputs_by_scenario: dict[str, dict[str, Any]] | None = None,
        operator: str = "operator",
    ) -> SweepRunResult:
        selected: list[ScenarioDoc]
        if scenario_ids:
            selected = [self.catalog.scenario(sid) for sid in scenario_ids]
        else:
            selected = [self.catalog.scenarios[k] for k in sorted(self.catalog.scenarios)]
        items = sweeper_module.plan([s.data for s in selected])
        for scenario in selected:
            environments = (scenario.data.get("safety") or {}).get("allowed_environments") or []
            if environments != ["lab"]:
                raise PlanError(f"{scenario.id}: only allowed_environments: [lab] can be swept")
        state_before = _safe_state(self.lab_state)
        if execute and not items:
            # Never let an empty sweep claim a DIRTY lab is clean.
            report = SweepReport(dry_run=False, items=[])
            return SweepRunResult(
                report=report,
                state_before=state_before,
                state_after=_safe_state(self.lab_state),
                skipped_empty=True,
                errors=["no sweep items selected; lab state unchanged"],
            )

        scenario_by_item = {s.id: s for s in selected}
        by_type: dict[str, Any] = {}

        def make_executor(executor_type: str):
            def _exec(item: SweepItem, *, dry_run: bool) -> SweepOutcome:
                scenario = scenario_by_item[item.scenario_id]
                values = dict((inputs_by_scenario or {}).get(item.scenario_id, {}))
                request = build_execution_request(
                    scenario,
                    dict(item.executor),
                    values,
                    phase="sweep",
                    run_id="sweep",
                    run_marker="HDV-sweep",
                    dry_run=dry_run,
                )
                result = self._execute_safe(request)
                if result.status == "dry_run":
                    found = int(result.metadata.get("found", 0) or 0)
                    return SweepOutcome(found=found, removed=0)
                if result.status != "success" or result.exit_code != 0:
                    return SweepOutcome(
                        found=0,
                        errors=(result.error or f"sweep executor status={result.status} exit={result.exit_code}",),
                    )
                data: dict[str, Any] = dict(result.metadata)
                if "found" not in data or ("removed" not in data and not dry_run):
                    parsed = self._parse_sweep_stdout(result.stdout)
                    if parsed is not None:
                        data.setdefault("found", parsed.get("found", 0))
                        data.setdefault("removed", parsed.get("removed", 0))
                if "found" not in data:
                    return SweepOutcome(found=0, errors=("sweep executor returned no found count",))
                try:
                    found = int(data.get("found", 0))
                    removed = 0 if dry_run else int(data.get("removed", 0))
                except (TypeError, ValueError):
                    return SweepOutcome(found=0, errors=("sweep executor returned invalid counts",))
                if found < 0 or removed < 0:
                    return SweepOutcome(found=0, errors=("sweep executor returned negative counts",))
                return SweepOutcome(found=found, removed=removed)
            return _exec

        for item in items:
            executor_type = str(item.executor.get("type"))
            if executor_type not in by_type:
                by_type[executor_type] = make_executor(executor_type)
        sweeper = sweeper_module.Sweeper(by_type, self.lab_state)
        report = sweeper.run(items, dry_run=not execute, operator=operator)
        return SweepRunResult(
            report=report,
            state_before=state_before,
            state_after=_safe_state(self.lab_state),
        )

    def _parse_sweep_stdout(self, stdout: str) -> dict[str, Any] | None:
        for line in reversed((stdout or "").splitlines()):
            text = line.strip()
            if not text:
                continue
            if text.startswith("{") and text.endswith("}"):
                try:
                    parsed = json.loads(text)
                except json.JSONDecodeError:
                    return None
                if isinstance(parsed, dict):
                    return parsed
            break
        return None

    # -- report ----------------------------------------------------------------
    def generate_report(self, run_id: str | None = None, out_dir: Path | None = None) -> ReportPaths:
        target = Path(out_dir) if out_dir is not None else self.report_dir
        if target is None:
            raise RunnerError("no report output directory configured")
        generator = self._make_generator([])
        return generator.write_report(target, run_id=run_id)
