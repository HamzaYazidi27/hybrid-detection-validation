"""Command line entry point: plan, run, sweep, evaluate, report."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from .adapters import (
    LogAnalyticsClient,
    LogAnalyticsSentinelPlatform,
    UrllibJsonTransport,
)
from .content import (
    REPO_ROOT,
    ContentCatalog,
    ContentLoadError,
    PlanError,
    load_catalog,
    parse_duration,
)
from .executors import SubprocessExecutor, SystemClock
from .inventory import InventoryError, LabInventory, load_inventory
from .lab_state import LabState
from .preflight import PreflightCheck
from .reasons import DESCRIPTIONS, INCONCLUSIVE_CODES
from .reports import ReportGenerator, ReportError
from .runner import RunnerError, ValidationRunner
from .storage import SqliteRepository


class CliError(RuntimeError):
    pass


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--root", default=str(REPO_ROOT), help="repository root (content + scripts)")
    parser.add_argument("--state", default=None, help="lab state JSON path (default: <root>/.hdv/lab-state.json)")
    parser.add_argument("--db", default=None, help="SQLite database path (default: <root>/results/hdv.sqlite3)")
    parser.add_argument("--inventory", default=None, help="local inventory path (default: <root>/lab.local.yml)")
    parser.add_argument("--out", default=None, help="report output directory (default: <root>/reports/output)")


def _paths(args: argparse.Namespace) -> tuple[Path, Path, Path, Path, Path]:
    root = Path(args.root).resolve()
    state = Path(args.state) if args.state else root / ".hdv" / "lab-state.json"
    db = Path(args.db) if args.db else root / "results" / "hdv.sqlite3"
    inventory = Path(args.inventory) if args.inventory else root / "lab.local.yml"
    out = Path(args.out) if args.out else root / "reports" / "output"
    return root, state, db, inventory, out


def _parse_inputs(pairs: list[str] | None) -> dict[str, Any]:
    values: dict[str, Any] = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise CliError(f"--input expects NAME=VALUE, got {pair!r}")
        name, value = pair.split("=", 1)
        if not name.strip():
            raise CliError("--input NAME cannot be empty")
        values[name.strip()] = value
    return values


def _parse_utc_arg(value: str | None, flag: str) -> datetime | None:
    if value is None:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise CliError(f"{flag} expects an ISO-8601 timestamp with UTC offset or Z, got {value!r}") from exc
    if parsed.tzinfo is None:
        raise CliError(f"{flag} must include a UTC offset or Z, got {value!r}")
    return parsed.astimezone(timezone.utc)


def _read_optional_text(path: str | None, flag: str) -> str:
    if not path:
        return ""
    try:
        return Path(path).read_text(encoding="utf-8")[:262144]
    except OSError as exc:
        raise CliError(f"{flag} could not be read: {exc}") from exc


def _live_platform(inventory: LabInventory) -> Any:
    required = [
        "HDV_WORKSPACE_ID",
        "HDV_SUBSCRIPTION_ID",
        "HDV_RESOURCE_GROUP",
        "HDV_WORKSPACE_NAME",
        "HDV_OBSERVED_TENANT_ID",
        "HDV_OBSERVED_AD_DOMAIN",
        "HDV_LOG_ANALYTICS_TOKEN",
        "HDV_ARM_TOKEN",
    ]
    missing = [name for name in required if not os.environ.get(name, "").strip()]
    if missing:
        raise CliError(
            "live platform adapter is not configured; missing environment variable(s): "
            + ", ".join(missing)
            + " (offline lot 1: inject a platform adapter or configure tokens outside the repo)"
        )
    la_transport = UrllibJsonTransport(lambda: os.environ["HDV_LOG_ANALYTICS_TOKEN"])
    arm_transport = UrllibJsonTransport(lambda: os.environ["HDV_ARM_TOKEN"])
    return LogAnalyticsSentinelPlatform(
        log_analytics=LogAnalyticsClient(os.environ["HDV_WORKSPACE_ID"], la_transport),
        arm_transport=arm_transport,
        subscription_id=os.environ["HDV_SUBSCRIPTION_ID"],
        resource_group=os.environ["HDV_RESOURCE_GROUP"],
        workspace_name=os.environ["HDV_WORKSPACE_NAME"],
        observed_tenant_id=os.environ["HDV_OBSERVED_TENANT_ID"],
        observed_ad_domain=os.environ["HDV_OBSERVED_AD_DOMAIN"],
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hdv", description="HDV validation engine CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    plan = sub.add_parser("plan", help="resolve scenario <-> detection pairs (lab-only)")
    _common(plan)
    plan.add_argument("--scenario", default=None)
    plan.add_argument("--json", action="store_true", dest="as_json")

    run = sub.add_parser("run", help="dry-run plan by default; --execute runs a scenario")
    _common(run)
    run.add_argument("scenario")
    run.add_argument("--execute", action="store_true")
    run.add_argument("--approve", action="store_true", help="explicit manual approval when required")
    run.add_argument("--operator", default="operator")
    run.add_argument("--input", action="append", default=[], metavar="NAME=VALUE")
    run.add_argument("--no-report", action="store_true")
    run.add_argument("--no-evaluate", action="store_true")

    sweep = sub.add_parser("sweep", help="sweeper dry-run by default; --execute removes leftovers")
    _common(sweep)
    sweep.add_argument("--execute", action="store_true")
    sweep.add_argument("--scenario", action="append", default=[])
    sweep.add_argument("--operator", default="operator")
    sweep.add_argument("--input", action="append", default=[], metavar="NAME=VALUE")

    preflight = sub.add_parser("preflight", help="run read-only pre-flight checks for a scenario")
    _common(preflight)
    preflight.add_argument("scenario")
    preflight.add_argument("--approve", action="store_true", help="explicit manual approval when required")

    record = sub.add_parser(
        "record", help="record an externally executed scenario (e.g. vmrun) and evaluate it live"
    )
    _common(record)
    record.add_argument("scenario")
    record.add_argument("--started-at", required=True, help="scenario start in UTC (ISO-8601, Z or offset)")
    record.add_argument("--finished-at", required=True, help="scenario finish in UTC (ISO-8601, Z or offset)")
    record.add_argument("--exit-code", type=int, required=True)
    record.add_argument("--stdout-file", default=None, help="file containing scenario stdout")
    record.add_argument("--stderr-file", default=None, help="file containing scenario stderr")
    record.add_argument("--cleanup-started-at", default=None)
    record.add_argument("--cleanup-finished-at", default=None)
    record.add_argument("--cleanup-exit-code", type=int, default=None)
    record.add_argument("--cleanup-stdout-file", default=None)
    record.add_argument("--cleanup-stderr-file", default=None)
    record.add_argument("--host", default=None, help="execution host label (e.g. DC01, WEC22)")
    record.add_argument("--operator", default="operator")
    record.add_argument("--approve", action="store_true", help="explicit manual approval when required")
    record.add_argument("--input", action="append", default=[], metavar="NAME=VALUE")
    record.add_argument("--no-report", action="store_true")
    record.add_argument("--no-evaluate", action="store_true")

    evaluate = sub.add_parser("evaluate", help="evaluate an already executed run from SQLite")
    _common(evaluate)
    evaluate.add_argument("--run-id", required=True)

    report = sub.add_parser("report", help="generate Markdown/HTML report, ATT&CK layer and maturity")
    _common(report)
    report.add_argument("--run-id", default=None)
    report.add_argument("--redact", action="append", default=[], help="extra literal value to redact")
    return parser


def main(
    argv: list[str] | None = None,
    *,
    platform: Any = None,
    executor: Any = None,
    clock: Any = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out_stream = stdout or sys.stdout
    err_stream = stderr or sys.stderr
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    root, state_path, db_path, inventory_path, out_dir = _paths(args)
    clock = clock or SystemClock()

    def fail(message: str, code: int = 2) -> int:
        print(f"error: {message}", file=err_stream)
        return code

    try:
        if args.command == "plan":
            catalog = load_catalog(root)
            pairs = catalog.pairs_for(args.scenario)
            rows = []
            for scenario, resolved in pairs:
                for detection, expected in resolved:
                    rows.append(
                        {
                            "scenario_id": scenario.id,
                            "scenario_version": scenario.version,
                            "scenario_status": scenario.status,
                            "detection_id": detection.id,
                            "detection_version": detection.version,
                            "detection_status": detection.status,
                            "expected_outcome": expected.get("expected_outcome", "alert"),
                            "rule_id": detection.sentinel_rule_id,
                            "correlation": ((detection.data.get("validation") or {}).get("correlation") or {}).get("strategy"),
                            "timeout": str(expected.get("timeout") or (detection.data.get("validation") or {}).get("timeout", "")),
                            "requires_manual_approval": scenario.requires_manual_approval,
                            "cleanup_required": scenario.cleanup_required,
                        }
                    )
            if args.as_json:
                import json

                print(json.dumps(rows, indent=2, sort_keys=True), file=out_stream)
            else:
                for row in rows:
                    print(
                        f"{row['scenario_id']} ({row['scenario_status']}) -> {row['detection_id']} "
                        f"({row['expected_outcome']}, rule={row['rule_id']}, "
                        f"correlation={row['correlation']}, timeout={row['timeout']}, "
                        f"approval={row['requires_manual_approval']}, cleanup={row['cleanup_required']})",
                        file=out_stream,
                    )
            return 0

        if args.command == "run":
            catalog = load_catalog(root)
            inputs = _parse_inputs(args.input)
            lab_state = LabState(state_path)
            if not args.execute:
                dummy_inventory = LabInventory(tenant_id="", ad_domain="")
                runner = ValidationRunner(
                    catalog=catalog,
                    lab_state=lab_state,
                    repo=None,  # type: ignore[arg-type]
                    platform=None,
                    inventory=dummy_inventory,
                    executor=executor,
                    clock=clock,
                    report_dir=None,
                )
                result = runner.run_scenario(
                    args.scenario, execute=False, approved=args.approve, inputs=inputs, operator=args.operator
                )
                print(f"DRY-RUN {result.run.scenario_id} marker={result.run.marker}", file=out_stream)
                for item in result.preview:
                    print(
                        f"  {item['phase']}: {item['executor_type']} {item['script']} "
                        f"{' '.join(item['arguments'])}",
                        file=out_stream,
                    )
                print("Nothing was executed; no lab state or database changes were made.", file=out_stream)
                return 0
            repo = SqliteRepository(db_path)
            inventory = load_inventory(inventory_path)
            platform = platform or _live_platform(inventory)
            executor = executor or SubprocessExecutor(root, clock)
            report_dir = None if args.no_report else out_dir
            runner = ValidationRunner(
                catalog=catalog,
                lab_state=lab_state,
                repo=repo,
                platform=platform,
                inventory=inventory,
                executor=executor,
                clock=clock,
                report_dir=report_dir,
            )
            result = runner.run_scenario(
                args.scenario,
                execute=True,
                approved=args.approve,
                inputs=inputs,
                operator=args.operator,
                evaluate=not args.no_evaluate,
            )
            print(
                f"run={result.run.run_id} status={result.run.status} "
                f"verdict={result.run.overall_verdict.value if result.run.overall_verdict else 'n/a'} "
                f"reason={result.run.primary_reason_code or '-'} cleanup={result.run.cleanup_status or '-'} "
                f"lab_state={result.run.lab_state_after or '-'}",
                file=out_stream,
            )
            for verdict in result.verdicts:
                print(
                    f"  {verdict.detection_id}: {verdict.verdict.value} "
                    f"reason={verdict.reason_code or '-'} {verdict.detail}",
                    file=out_stream,
                )
            if result.report_paths:
                print(f"  report={result.report_paths.markdown} {result.report_paths.html}", file=out_stream)
            return 0 if result.run.overall_verdict and result.run.overall_verdict.value == "PASS" else 1

        if args.command == "sweep":
            catalog = load_catalog(root)
            lab_state = LabState(state_path)
            runner = ValidationRunner(
                catalog=catalog,
                lab_state=lab_state,
                repo=None,  # type: ignore[arg-type]
                platform=None,
                inventory=None,  # type: ignore[arg-type]
                executor=executor or SubprocessExecutor(root, clock),
                clock=clock,
            )
            sweep_inputs = _parse_inputs(args.input)
            selected_ids = args.scenario or sorted(catalog.scenarios)
            inputs_by_scenario = {sid: dict(sweep_inputs) for sid in selected_ids}
            result = runner.sweep(
                execute=args.execute,
                scenario_ids=args.scenario or None,
                inputs_by_scenario=inputs_by_scenario,
                operator=args.operator,
            )
            print(
                f"sweep dry_run={result.report.dry_run} state_before={result.state_before} "
                f"state_after={result.state_after} found={result.report.total_found} "
                f"ok={result.report.ok}",
                file=out_stream,
            )
            for item in result.report.items:
                print(
                    f"  {item.scenario_id}: found={item.found} removed={item.removed} "
                    f"remaining={item.remaining} errors={'; '.join(item.errors) or '-'}",
                    file=out_stream,
                )
            for error in result.errors:
                print(f"  {error}", file=out_stream)
            if not args.execute:
                return 0
            return 0 if result.report.ok and not result.skipped_empty and not result.errors else 1

        if args.command == "preflight":
            catalog = load_catalog(root)
            inventory = load_inventory(inventory_path)
            platform = platform or _live_platform(inventory)
            lab_state = LabState(state_path)
            runner = ValidationRunner(
                catalog=catalog,
                lab_state=lab_state,
                repo=None,  # type: ignore[arg-type]
                platform=platform,
                inventory=inventory,
                executor=executor,
                clock=clock,
                report_dir=None,
            )
            result = runner.check_preflight(args.scenario, approved=args.approve)
            for check in result.checks:
                status = "OK" if check.ok else "FAIL"
                reason = f" reason={check.reason_code}" if check.reason_code and not check.ok else ""
                print(f"{status} {check.name}{reason}: {check.detail}", file=out_stream)
            print(
                f"preflight scenario={args.scenario} ok={result.ok} "
                f"reason={result.primary_reason_code or '-'}",
                file=out_stream,
            )
            return 0 if result.ok else 1

        if args.command == "record":
            catalog = load_catalog(root)
            inputs = _parse_inputs(args.input)
            inventory = load_inventory(inventory_path)
            platform = platform or _live_platform(inventory)
            repo = SqliteRepository(db_path)
            lab_state = LabState(state_path)
            report_dir = None if args.no_report else out_dir
            started_at = _parse_utc_arg(args.started_at, "--started-at")
            finished_at = _parse_utc_arg(args.finished_at, "--finished-at")
            if started_at is None or finished_at is None:
                raise CliError("--started-at and --finished-at are required")
            runner = ValidationRunner(
                catalog=catalog,
                lab_state=lab_state,
                repo=repo,
                platform=platform,
                inventory=inventory,
                executor=executor or SubprocessExecutor(root, clock),
                clock=clock,
                report_dir=report_dir,
            )
            result = runner.record_external(
                args.scenario,
                started_at=started_at,
                finished_at=finished_at,
                exit_code=args.exit_code,
                stdout=_read_optional_text(args.stdout_file, "--stdout-file"),
                stderr=_read_optional_text(args.stderr_file, "--stderr-file"),
                cleanup_started_at=_parse_utc_arg(args.cleanup_started_at, "--cleanup-started-at"),
                cleanup_finished_at=_parse_utc_arg(args.cleanup_finished_at, "--cleanup-finished-at"),
                cleanup_exit_code=args.cleanup_exit_code,
                cleanup_stdout=_read_optional_text(args.cleanup_stdout_file, "--cleanup-stdout-file"),
                cleanup_stderr=_read_optional_text(args.cleanup_stderr_file, "--cleanup-stderr-file"),
                approved=args.approve,
                inputs=inputs,
                operator=args.operator,
                host=args.host,
                evaluate=not args.no_evaluate,
            )
            print(
                f"run={result.run.run_id} status={result.run.status} "
                f"verdict={result.run.overall_verdict.value if result.run.overall_verdict else 'n/a'} "
                f"reason={result.run.primary_reason_code or '-'} cleanup={result.run.cleanup_status or '-'} "
                f"lab_state={result.run.lab_state_after or '-'}",
                file=out_stream,
            )
            for verdict in result.verdicts:
                print(
                    f"  {verdict.detection_id}: {verdict.verdict.value} "
                    f"reason={verdict.reason_code or '-'} {verdict.detail}",
                    file=out_stream,
                )
            if result.report_paths:
                print(f"  report={result.report_paths.markdown} {result.report_paths.html}", file=out_stream)
            return 0 if result.run.overall_verdict and result.run.overall_verdict.value == "PASS" else 1

        if args.command == "evaluate":
            catalog = load_catalog(root)
            if not db_path.is_file():
                return fail(f"database not found: {db_path}")
            inventory = load_inventory(inventory_path)
            platform = platform or _live_platform(inventory)
            repo = SqliteRepository(db_path)
            lab_state = LabState(state_path)
            runner = ValidationRunner(
                catalog=catalog,
                lab_state=lab_state,
                repo=repo,
                platform=platform,
                inventory=inventory,
                executor=executor,
                clock=clock,
                report_dir=out_dir,
            )
            result = runner.evaluate_run(args.run_id)
            print(
                f"run={result.run.run_id} verdict={result.run.overall_verdict.value if result.run.overall_verdict else 'n/a'} "
                f"reason={result.run.primary_reason_code or '-'}",
                file=out_stream,
            )
            for verdict in result.verdicts:
                print(
                    f"  {verdict.detection_id}: {verdict.verdict.value} "
                    f"reason={verdict.reason_code or '-'} {verdict.detail}",
                    file=out_stream,
                )
            if result.report_paths:
                print(f"  report={result.report_paths.markdown} {result.report_paths.html}", file=out_stream)
            return 0 if result.run.overall_verdict and result.run.overall_verdict.value == "PASS" else 1

        if args.command == "report":
            catalog = load_catalog(root)
            if not db_path.is_file():
                return fail(f"database not found: {db_path}")
            repo = SqliteRepository(db_path)
            redact = list(args.redact)
            if inventory_path.is_file():
                try:
                    redact.append(load_inventory(inventory_path).tenant_id)
                except InventoryError:
                    pass
            for env_name in ("HDV_WORKSPACE_ID", "HDV_SUBSCRIPTION_ID", "HDV_OBSERVED_TENANT_ID"):
                value = os.environ.get(env_name)
                if value:
                    redact.append(value)
            generator = ReportGenerator(repo, catalog, redact=redact)
            paths = generator.write_report(out_dir, run_id=args.run_id)
            print(f"markdown={paths.markdown}", file=out_stream)
            print(f"html={paths.html}", file=out_stream)
            print(f"attack_layer={paths.attack_layer}", file=out_stream)
            return 0

        return fail(f"unknown command {args.command!r}")
    except (PlanError, ContentLoadError, InventoryError, RunnerError, ReportError, CliError) as exc:
        return fail(str(exc))
    except Exception as exc:  # noqa: BLE001
        return fail(f"{type(exc).__name__}: {exc}")
