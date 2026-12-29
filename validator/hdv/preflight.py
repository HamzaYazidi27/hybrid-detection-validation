"""Fail-closed pre-flight checks (docs/architecture.md §5, docs/safety.md).

Every refusal maps to one of the architecture §5.2 reason codes. All checks run (so the report
shows every blocker), but the first failure in contract order is the primary reason code.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from .content import DetectionDoc, ScenarioDoc
from .interfaces import EnvironmentSource, RuleSource, TelemetrySource
from .inventory import REQUIRED_ISOLATION_CHECKS, LabInventory
from .lab_state import (
    LabLockedError,
    LabNotCleanError,
    LabState,
    LabStateCorruptError,
    State,
)
from .reasons import ReasonCode

CLOCK_SKEW = timedelta(minutes=5)


@dataclass(frozen=True)
class PreflightCheck:
    name: str
    ok: bool
    reason_code: str | None
    detail: str


@dataclass
class PreflightResult:
    ok: bool
    checks: list[PreflightCheck] = field(default_factory=list)

    @property
    def primary_reason_code(self) -> str | None:
        for check in self.checks:
            if not check.ok and check.reason_code:
                return check.reason_code
        return None

    @property
    def failures(self) -> list[PreflightCheck]:
        return [c for c in self.checks if not c.ok]

    def as_dicts(self) -> list[dict[str, Any]]:
        return [
            {"name": c.name, "ok": c.ok, "reason_code": c.reason_code, "detail": c.detail}
            for c in self.checks
        ]


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _safe_call(fn: Callable[[], Any]) -> tuple[Any, str | None]:
    try:
        return fn(), None
    except Exception as exc:  # noqa: BLE001 - adapters must fail closed, never crash preflight
        return None, f"{type(exc).__name__}: {exc}"


def run_preflight(
    *,
    scenario: ScenarioDoc,
    detections: list[tuple[DetectionDoc, dict[str, Any]]],
    inventory: LabInventory,
    lab_state: LabState,
    telemetry: TelemetrySource,
    rule_source: RuleSource,
    environment: EnvironmentSource,
    approved: bool,
    now: datetime,
) -> PreflightResult:
    now = _as_utc(now)
    checks: list[PreflightCheck] = []

    def add(name: str, ok: bool, code: ReasonCode | None, detail: str) -> None:
        checks.append(PreflightCheck(name, ok, code.value if code else None, detail))

    # 1. Lab CLEAN (including corrupt/locked treated as not clean)
    try:
        snapshot = lab_state.read()
        state = snapshot.state
        clean = state is State.CLEAN
        detail = f"lab state={state.value}" + (f" reason={snapshot.reason}" if snapshot.reason else "")
    except LabStateCorruptError as exc:
        clean = False
        detail = f"lab state unreadable: {exc}"
    add("lab_clean", clean, ReasonCode.LAB_NOT_CLEAN, detail)

    # 2. Tenant / AD domain coherence with local inventory
    observed_tenant, err_t = _safe_call(environment.observed_tenant_id)
    observed_domain, err_d = _safe_call(environment.observed_ad_domain)
    if err_t or err_d:
        add(
            "tenant_domain",
            False,
            ReasonCode.PREFLIGHT_TENANT_MISMATCH,
            "; ".join(e for e in (err_t, err_d) if e),
        )
    else:
        tenant_ok = str(observed_tenant or "").strip().lower() == inventory.tenant_id
        domain_ok = str(observed_domain or "").strip().lower() == inventory.ad_domain
        add(
            "tenant_domain",
            tenant_ok and domain_ok,
            ReasonCode.PREFLIGHT_TENANT_MISMATCH,
            f"tenant_match={tenant_ok} domain_match={domain_ok}",
        )

    # 3. Recent isolation checks I1..I5
    iso_problems: list[str] = []
    for check_id in REQUIRED_ISOLATION_CHECKS:
        record = inventory.isolation_checks.get(check_id)
        if record is None:
            iso_problems.append(f"{check_id}:missing")
            continue
        if record.result != "PASS":
            iso_problems.append(f"{check_id}:{record.result or 'NO_RESULT'}")
            continue
        if record.checked_at is None:
            iso_problems.append(f"{check_id}:bad_timestamp")
            continue
        checked = _as_utc(record.checked_at)
        if checked > now + CLOCK_SKEW:
            iso_problems.append(f"{check_id}:future")
            continue
        if now - checked > inventory.isolation_max_age:
            iso_problems.append(f"{check_id}:stale")
    add(
        "isolation",
        not iso_problems,
        ReasonCode.PREFLIGHT_ISOLATION,
        "all I1-I5 PASS and fresh" if not iso_problems else ", ".join(iso_problems),
    )

    # 4. Freshness of every telemetry table required by the scenario
    tables = sorted({t for t in scenario.expected_tables if isinstance(t, str) and t})
    if not tables:
        add("telemetry_freshness", False, ReasonCode.PREFLIGHT_TELEMETRY_STALE, "scenario declares no expected_telemetry table")
    else:
        stale: list[str] = []
        adapter_errors: list[str] = []
        for table in tables:
            latest, err = _safe_call(lambda t=table: telemetry.latest_record(t))
            if err:
                adapter_errors.append(f"{table}:{err}")
                continue
            if latest is None:
                stale.append(f"{table}:none")
                continue
            latest = _as_utc(latest)
            if latest > now + CLOCK_SKEW:
                stale.append(f"{table}:future")
            elif now - latest > inventory.telemetry_max_age:
                age_min = int((now - latest).total_seconds() // 60)
                stale.append(f"{table}:stale({age_min}m)")
        if adapter_errors:
            add("telemetry_freshness", False, ReasonCode.ADAPTER_ERROR, "; ".join(adapter_errors))
        else:
            add(
                "telemetry_freshness",
                not stale,
                ReasonCode.PREFLIGHT_TELEMETRY_STALE,
                "fresh: " + ", ".join(tables) if not stale else ", ".join(stale),
            )

    # 5. Existing Sentinel rule deployed and enabled
    rule_problems: list[str] = []
    rule_adapter_errors: list[str] = []
    for detection, _expected in detections:
        rule_id = detection.sentinel_rule_id
        if not rule_id:
            rule_problems.append(f"{detection.id}:no sentinel_rule_id")
            continue
        state, err = _safe_call(lambda rid=rule_id: rule_source.get_rule(rid))
        if err:
            rule_adapter_errors.append(f"{detection.id}:{err}")
            continue
        if state is None:
            rule_problems.append(f"{detection.id}:missing")
        elif not state.enabled:
            rule_problems.append(f"{detection.id}:disabled")
    if rule_adapter_errors:
        add("rule_exists_enabled", False, ReasonCode.ADAPTER_ERROR, "; ".join(rule_adapter_errors))
    else:
        add(
            "rule_exists_enabled",
            not rule_problems,
            ReasonCode.PREFLIGHT_RULE_MISSING,
            "rules present and enabled" if not rule_problems else ", ".join(rule_problems),
        )

    # 6. Licensing gates closed for every expected detection
    required_gates = sorted({g for d, _ in detections for g in d.licensing_gates})
    open_gates = [f"{gate}:{inventory.licensing_gates.get(gate, 'UNKNOWN')}" for gate in required_gates if inventory.licensing_gates.get(gate) != "PASS"]
    add(
        "licensing_gates",
        not open_gates,
        ReasonCode.LICENSING_GATE_OPEN,
        "no licensing gate required" if not required_gates else (
            "all gates PASS: " + ", ".join(required_gates) if not open_gates else ", ".join(open_gates)
        ),
    )

    # 7. Scenario reviewed and manual approval present when required
    if scenario.status != "reviewed":
        add(
            "scenario_status",
            False,
            ReasonCode.EXECUTION_ERROR,
            f"scenario status is '{scenario.status}', expected 'reviewed'",
        )
    else:
        add("scenario_status", True, None, "reviewed")

    if scenario.requires_manual_approval and not approved:
        add("manual_approval", False, ReasonCode.EXECUTION_ERROR, "scenario requires explicit manual approval (--approve)")
    else:
        add("manual_approval", True, None, "not required" if not scenario.requires_manual_approval else "approved")

    return PreflightResult(ok=all(c.ok for c in checks), checks=checks)
