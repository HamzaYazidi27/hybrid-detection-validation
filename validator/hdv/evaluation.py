"""Three-layer evaluation L1 -> L2 -> L3 and the separate incident check (ADR-0008).

- L1: raw telemetry rows in the expected table/event IDs (plus marker if correlation requires it).
- L2: ad hoc execution of the detection rule KQL over the run window.
- L3: SecurityAlert rows for the deployed rule, correlated with the run.
- Incident check: separate verdict-neutral status, only when validation.incident.expected is true.

Any adapter/API error or ingestion cap is INCONCLUSIVE with the §5.2 reason code. Cleanup state
is handled by the runner and never changes the verdict.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from .content import DetectionDoc, ScenarioDoc, detection_timeout, parse_duration
from .executors import Clock, SystemClock
from .interfaces import AdapterError, AlertSource, IncidentSource, TelemetrySource
from .kql import l1_query
from .maturity import Verdict
from .models import IncidentCheckRow, LayerEvidenceRecord
from .reasons import ReasonCode


@dataclass(frozen=True)
class EvaluationSettings:
    poll_interval_seconds: float = 5.0
    max_poll_interval_seconds: float = 60.0
    backoff_factor: float = 1.5
    incident_poll_interval_seconds: float | None = None


@dataclass
class EvaluationContext:
    scenario: ScenarioDoc
    detection: DetectionDoc
    expected: dict[str, Any]
    run_id: str
    marker: str
    execution_started_at: datetime
    entity_tokens: set[str] = field(default_factory=set)


@dataclass
class EvaluationOutcome:
    detection_id: str
    detection_version: str
    scenario_id: str
    expected_outcome: str
    verdict: Verdict
    reason_code: str | None
    detail: str
    evidence_complete: bool
    evidence: list[LayerEvidenceRecord]
    incident_checks: list[IncidentCheckRow]
    finished_at: datetime


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _parse_dt(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _json(value: Any) -> str:
    try:
        return json.dumps(value, default=str, sort_keys=True)
    except (TypeError, ValueError):
        return str(value)


def _ci_get(mapping: dict[str, Any], key: str) -> tuple[bool, Any]:
    if key in mapping:
        return True, mapping[key]
    lowered = key.lower()
    for candidate, value in mapping.items():
        if isinstance(candidate, str) and candidate.lower() == lowered:
            return True, value
    return False, None


def _lookup(container: Any, dotted: str) -> tuple[bool, Any]:
    """Look up a possibly dotted column, unpacking JSON-string or dict extended properties."""
    if isinstance(container, str):
        try:
            decoded = json.loads(container)
        except (TypeError, ValueError):
            return False, None
        return _lookup(decoded, dotted) if isinstance(decoded, (dict, list)) else (False, None)
    if isinstance(container, list):
        for item in container:
            found, value = _lookup(item, dotted)
            if found:
                return True, value
        return False, None
    if not isinstance(container, dict):
        return False, None
    head, _, rest = dotted.partition(".")
    found, value = _ci_get(container, head)
    if found:
        if rest:
            return _lookup(value, rest)
        return True, value
    # SecurityAlert rows frequently nest rule details under ExtendedProperties.
    for nested_key in ("ExtendedProperties", "AdditionalData", "Entities", "properties"):
        nested_found, nested = _ci_get(container, nested_key)
        if nested_found and isinstance(nested, (dict, list, str)):
            inner_found, inner_value = _lookup(nested, dotted)
            if inner_found:
                return True, inner_value
    return False, None


def marker_in_alert(row: dict[str, Any], marker: str, columns: list[str] | None) -> bool:
    if not marker:
        return False
    if columns:
        for column in columns:
            found, value = _lookup(row, str(column))
            if found and marker in (value if isinstance(value, str) else _json(value)):
                return True
        return False
    return marker in _json(row)


def _row_contains_token(row: dict[str, Any], tokens: set[str]) -> bool:
    if not tokens:
        return False
    text = _json(row).lower()
    return any(token in text for token in tokens)


def _alert_time(row: dict[str, Any]) -> datetime | None:
    for key in ("TimeGenerated", "StartTime", "CreatedTime", "LastModifiedTime", "AlertTime"):
        found, value = _ci_get(row, key)
        if found:
            parsed = _parse_dt(value)
            if parsed:
                return parsed
    return None


def _trigger_matched(rule: dict[str, Any], rows: list[dict[str, Any]]) -> bool:
    trigger = rule.get("trigger") if isinstance(rule.get("trigger"), dict) else {}
    operator = str(trigger.get("operator", "GreaterThan"))
    try:
        threshold = int(trigger.get("threshold", 0))
    except (TypeError, ValueError):
        threshold = 0
    count = len(rows)
    if operator == "GreaterThan":
        return count > threshold
    if operator == "GreaterThanOrEqual":
        return count >= threshold
    if operator == "Equal":
        return count == threshold
    if operator == "LessThan":
        return count < threshold
    return count > threshold


def alert_id_of(row: dict[str, Any]) -> str | None:
    for key in ("SystemAlertId", "AlertId", "Id", "id"):
        found, value = _ci_get(row, key)
        if found and value:
            return str(value)
    return None


def incident_contains_alert(incident: dict[str, Any], alert_id: str) -> bool:
    if not alert_id:
        return False
    found, ids = _ci_get(incident, "AlertIds")
    if found and isinstance(ids, list) and any(str(i) == alert_id for i in ids):
        return True
    found, alerts = _ci_get(incident, "alerts")
    if found and isinstance(alerts, list):
        for alert in alerts:
            if isinstance(alert, dict):
                for key in ("alertId", "systemAlertId", "id"):
                    ok, value = _ci_get(alert, key)
                    if ok and value and str(value) == alert_id:
                        return True
            elif str(alert) == alert_id:
                return True
    return alert_id in _json(incident)


class Evaluator:
    def __init__(
        self,
        *,
        telemetry: TelemetrySource,
        alert_source: AlertSource,
        incident_source: IncidentSource | None = None,
        clock: Clock | None = None,
        settings: EvaluationSettings | None = None,
    ) -> None:
        self.telemetry = telemetry
        self.alert_source = alert_source
        self.incident_source = incident_source
        self.clock = clock or SystemClock()
        self.settings = settings or EvaluationSettings()

    # -- public API ------------------------------------------------------------
    def evaluate(self, context: EvaluationContext) -> EvaluationOutcome:
        started = _as_utc(context.execution_started_at)
        timeout = detection_timeout(context.scenario, context.detection, context.expected)
        deadline = started + timeout
        expected_outcome = str(context.expected.get("expected_outcome", "alert"))
        if expected_outcome not in ("alert", "no_alert"):
            raise ValueError(f"unsupported expected_outcome {expected_outcome!r}")

        interval = max(0.01, self.settings.poll_interval_seconds)
        max_interval = max(interval, self.settings.max_poll_interval_seconds)
        last_evidence: list[LayerEvidenceRecord] = []
        last_error: tuple[str, str, str, str] | None = None  # code, detail, query, adapter

        while True:
            now = _as_utc(self.clock.now())
            window_end = max(now, started)
            try:
                capped = bool(self.telemetry.ingestion_capped())
            except Exception as exc:  # noqa: BLE001
                capped = False
                last_error = (
                    ReasonCode.ADAPTER_ERROR.value,
                    f"ingestion cap query failed: {type(exc).__name__}: {exc}",
                    "",
                    getattr(self.telemetry, "adapter_name", "telemetry"),
                )
            if last_error:
                return self._finish_inconclusive(context, last_evidence, last_error, [], now)
            if capped:
                return self._finish_inconclusive(
                    context,
                    last_evidence,
                    (ReasonCode.INGESTION_CAPPED.value, "workspace daily ingestion cap reached", "", self._adapter(self.telemetry)),
                    [],
                    now,
                )

            try:
                evidence, l1_rows, l2_rows, correlated_alerts = self._collect(
                    context, started, window_end
                )
            except _LayerAdapterError as exc:
                evidence = exc.evidence
                last_evidence = evidence or last_evidence
                return self._finish_inconclusive(
                    context,
                    last_evidence,
                    (ReasonCode.ADAPTER_ERROR.value, exc.detail, exc.query, exc.adapter),
                    [],
                    now,
                )
            last_evidence = evidence
            l1_ok = bool(l1_rows)
            l2_ok = _trigger_matched(
                context.detection.data.get("rule") if isinstance(context.detection.data.get("rule"), dict) else {},
                l2_rows,
            )
            l3_ok = bool(correlated_alerts)

            if expected_outcome == "no_alert":
                if l3_ok:
                    return self._finish_verdict(
                        context,
                        Verdict.FAIL,
                        ReasonCode.NEGATIVE_ALERT_FIRED.value,
                        "correlated alert fired for a no_alert scenario",
                        False,
                        evidence,
                        correlated_alerts,
                        started,
                        now,
                    )
                if now >= deadline:
                    if not l1_ok:
                        return self._finish_verdict(
                            context,
                            Verdict.INCONCLUSIVE,
                            ReasonCode.L1_TIMEOUT.value,
                            f"no expected raw events after {timeout}",
                            False,
                            evidence,
                            correlated_alerts,
                            started,
                            now,
                        )
                    return self._finish_verdict(
                        context,
                        Verdict.PASS,
                        None,
                        "raw events observed and no correlated alert for a no_alert scenario",
                        self._complete(evidence),
                        evidence,
                        correlated_alerts,
                        started,
                        now,
                    )
            else:
                if l1_ok and l2_ok and l3_ok:
                    return self._finish_verdict(
                        context,
                        Verdict.PASS,
                        None,
                        "L1 raw telemetry, L2 rule query and L3 correlated alert all matched",
                        self._complete(evidence),
                        evidence,
                        correlated_alerts,
                        started,
                        now,
                    )
                if now >= deadline:
                    if not l1_ok:
                        verdict, code, detail = (
                            Verdict.INCONCLUSIVE,
                            ReasonCode.L1_TIMEOUT.value,
                            f"no expected raw events after {timeout}",
                        )
                    elif not l2_ok:
                        verdict, code, detail = (
                            Verdict.FAIL,
                            ReasonCode.L2_NO_MATCH.value,
                            "L1 matched but the detection rule query returned no matching rows",
                        )
                    else:
                        verdict, code, detail = (
                            Verdict.FAIL,
                            ReasonCode.L3_ALERT_MISSING.value,
                            f"L1 and L2 matched but no correlated alert appeared after {timeout}",
                        )
                    return self._finish_verdict(
                        context,
                        verdict,
                        code,
                        detail,
                        self._complete(evidence) if verdict is Verdict.FAIL else False,
                        evidence,
                        correlated_alerts,
                        started,
                        now,
                    )

            remaining = (deadline - now).total_seconds()
            if remaining <= 0:
                continue
            self.clock.sleep(min(interval, remaining))
            interval = min(max_interval, interval * max(1.0, self.settings.backoff_factor))

    # -- layer collection ------------------------------------------------------
    def _adapter(self, source: Any) -> str:
        return str(getattr(source, "adapter_name", type(source).__name__))

    def _collect(
        self, context: EvaluationContext, start: datetime, end: datetime
    ) -> tuple[list[LayerEvidenceRecord], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        scenario = context.scenario
        detection = context.detection
        correlation = (detection.data.get("validation") or {}).get("correlation") or {}
        strategy = str(correlation.get("strategy", "time_window_only"))
        marker_columns = correlation.get("marker_columns") if isinstance(correlation.get("marker_columns"), list) else None
        run_id = context.run_id
        detection_id = detection.id
        recorded_at = _as_utc(self.clock.now())
        evidence: list[LayerEvidenceRecord] = []

        # L1 - raw telemetry
        l1_queries: list[str] = []
        l1_rows: list[dict[str, Any]] = []
        for telemetry_spec in scenario.data.get("expected_telemetry") or []:
            if not isinstance(telemetry_spec, dict):
                continue
            table = str(telemetry_spec.get("table", ""))
            event_ids = telemetry_spec.get("event_ids") or []
            query = l1_query(table, [int(i) for i in event_ids] if event_ids else None, start, end)
            l1_queries.append(query)
            try:
                result = self.telemetry.query(query, start, end)
            except Exception as exc:  # noqa: BLE001
                evidence.append(
                    LayerEvidenceRecord(
                        run_id, detection_id, "L1", query, start, end, 0, [], self._adapter(self.telemetry),
                        False, ReasonCode.ADAPTER_ERROR.value, f"{type(exc).__name__}: {exc}", recorded_at,
                    )
                )
                raise _LayerAdapterError(f"{type(exc).__name__}: {exc}", query, self._adapter(self.telemetry), evidence) from None
            for row in result.rows:
                if not isinstance(row, dict):
                    continue
                if strategy == "run_marker" and not marker_in_alert(row, context.marker, marker_columns):
                    continue
                enriched = dict(row)
                enriched.setdefault("_table", table)
                l1_rows.append(enriched)
        l1_query_text = "\n\n--\n\n".join(l1_queries)
        evidence.append(
            LayerEvidenceRecord(
                run_id, detection_id, "L1", l1_query_text, start, end, len(l1_rows), l1_rows,
                self._adapter(self.telemetry), bool(l1_rows), None,
                "raw telemetry rows matched" if l1_rows else "no raw telemetry rows in window",
                recorded_at,
            )
        )

        # L2 - detection rule query executed ad hoc
        rule = detection.data.get("rule") if isinstance(detection.data.get("rule"), dict) else {}
        rule_query = str(rule.get("query", ""))
        try:
            l2_result = self.telemetry.query(rule_query, start, end)
        except Exception as exc:  # noqa: BLE001
            evidence.append(
                LayerEvidenceRecord(
                    run_id, detection_id, "L2", rule_query, start, end, 0, [], self._adapter(self.telemetry),
                    False, ReasonCode.ADAPTER_ERROR.value, f"{type(exc).__name__}: {exc}", recorded_at,
                )
            )
            raise _LayerAdapterError(f"{type(exc).__name__}: {exc}", rule_query, self._adapter(self.telemetry), evidence) from None
        l2_rows = [row for row in l2_result.rows if isinstance(row, dict)]
        l2_matched = _trigger_matched(rule, l2_rows)
        evidence.append(
            LayerEvidenceRecord(
                run_id, detection_id, "L2", rule_query, start, end, len(l2_rows), l2_rows,
                self._adapter(self.telemetry), l2_matched, None,
                "rule query matched" if l2_matched else "rule query returned no trigger rows",
                recorded_at,
            )
        )

        # L3 - SecurityAlert correlated with the run
        rule_id = detection.sentinel_rule_id
        alert_query_text = (
            f"SecurityAlert | where (AlertType =~ \"{rule_id}\" or AlertType endswith \"_{rule_id}\") "
            "and TimeGenerated in run window"
        )
        try:
            raw_alerts = self.alert_source.alerts(rule_id, start, end)
        except Exception as exc:  # noqa: BLE001
            evidence.append(
                LayerEvidenceRecord(
                    run_id, detection_id, "L3", alert_query_text, start, end, 0, [], self._adapter(self.alert_source),
                    False, ReasonCode.ADAPTER_ERROR.value, f"{type(exc).__name__}: {exc}", recorded_at,
                )
            )
            raise _LayerAdapterError(f"{type(exc).__name__}: {exc}", alert_query_text, self._adapter(self.alert_source), evidence) from None
        alerts = [row for row in raw_alerts if isinstance(row, dict)]
        tokens = self._entity_tokens(context)
        correlated: list[dict[str, Any]] = []
        for alert in alerts:
            alert_time = _alert_time(alert)
            if alert_time is not None and (alert_time < start or alert_time > end + timedelta(minutes=1)):
                continue
            if strategy == "run_marker":
                if not marker_in_alert(alert, context.marker, marker_columns):
                    continue
            elif strategy == "entity_and_time_window":
                if not _row_contains_token(alert, tokens):
                    continue
            elif strategy == "time_window_only":
                pass
            else:
                continue
            correlated.append(alert)
        evidence.append(
            LayerEvidenceRecord(
                run_id, detection_id, "L3", alert_query_text, start, end, len(correlated), correlated,
                self._adapter(self.alert_source), bool(correlated), None,
                f"{len(correlated)} correlated alert(s) out of {len(alerts)} in window",
                recorded_at,
            )
        )
        return evidence, l1_rows, l2_rows, correlated

    def _entity_tokens(self, context: EvaluationContext) -> set[str]:
        tokens = {t.strip().lower() for t in context.entity_tokens if isinstance(t, str) and t.strip()}
        target = (context.scenario.data.get("target") or {}) if isinstance(context.scenario.data.get("target"), dict) else {}
        for key in ("component", "execution_host"):
            value = target.get(key)
            if isinstance(value, str) and value.strip():
                tokens.add(value.strip().lower())
        return tokens

    def _complete(self, evidence: list[LayerEvidenceRecord]) -> bool:
        layers = {e.layer for e in evidence}
        if not {"L1", "L2", "L3"} <= layers:
            return False
        return all(e.reason_code != ReasonCode.ADAPTER_ERROR.value for e in evidence)

    # -- verdict builders ------------------------------------------------------
    def _finish_inconclusive(
        self,
        context: EvaluationContext,
        evidence: list[LayerEvidenceRecord],
        error: tuple[str, str, str, str],
        alerts: list[dict[str, Any]],
        now: datetime,
    ) -> EvaluationOutcome:
        code, detail, query, adapter = error
        return self._finish_verdict(
            context,
            Verdict.INCONCLUSIVE,
            code,
            detail,
            False,
            evidence,
            alerts,
            _as_utc(context.execution_started_at),
            now,
        )

    def _finish_verdict(
        self,
        context: EvaluationContext,
        verdict: Verdict,
        reason_code: str | None,
        detail: str,
        evidence_complete: bool,
        evidence: list[LayerEvidenceRecord],
        correlated_alerts: list[dict[str, Any]],
        start: datetime,
        now: datetime,
    ) -> EvaluationOutcome:
        incident_checks = [self._check_incident(context, correlated_alerts, start, now)]
        return EvaluationOutcome(
            detection_id=context.detection.id,
            detection_version=context.detection.version,
            scenario_id=context.scenario.id,
            expected_outcome=str(context.expected.get("expected_outcome", "alert")),
            verdict=verdict,
            reason_code=reason_code,
            detail=detail,
            evidence_complete=evidence_complete,
            evidence=evidence,
            incident_checks=incident_checks,
            finished_at=_as_utc(self.clock.now()),
        )

    # -- separate incident check ----------------------------------------------
    def _check_incident(
        self,
        context: EvaluationContext,
        correlated_alerts: list[dict[str, Any]],
        run_start: datetime,
        now: datetime,
    ) -> IncidentCheckRow:
        validation = context.detection.data.get("validation") or {}
        incident_cfg = validation.get("incident") if isinstance(validation.get("incident"), dict) else {}
        expected = incident_cfg.get("expected") is True
        base = dict(
            run_id=context.run_id,
            detection_id=context.detection.id,
            expected=expected,
        )
        if not expected:
            return IncidentCheckRow(
                **base,
                status="NOT_EXPECTED",
                reason_code=None,
                alert_id=None,
                incident_id=None,
                evidence=[],
                checked_at=now,
                detail="incident not expected by the detection",
            )
        if not correlated_alerts:
            return IncidentCheckRow(
                **base,
                status="INCONCLUSIVE",
                reason_code=ReasonCode.L3_ALERT_MISSING.value,
                alert_id=None,
                incident_id=None,
                evidence=[],
                checked_at=now,
                detail="no correlated alert available to check incident containment",
            )
        alert_id = alert_id_of(correlated_alerts[0])
        if not alert_id:
            return IncidentCheckRow(
                **base,
                status="INCONCLUSIVE",
                reason_code=ReasonCode.ADAPTER_ERROR.value,
                alert_id=None,
                incident_id=None,
                evidence=[],
                checked_at=now,
                detail="correlated alert row has no alert identifier",
            )
        if self.incident_source is None:
            return IncidentCheckRow(
                **base,
                status="INCONCLUSIVE",
                reason_code=ReasonCode.ADAPTER_ERROR.value,
                alert_id=alert_id,
                incident_id=None,
                evidence=[],
                checked_at=now,
                detail="no incident source configured",
            )
        incident_timeout = parse_duration(str(incident_cfg.get("timeout") or validation.get("timeout") or "PT15M"))
        deadline = now + incident_timeout
        interval = self.settings.incident_poll_interval_seconds or self.settings.poll_interval_seconds
        interval = max(0.01, interval)
        max_interval = max(interval, self.settings.max_poll_interval_seconds)
        rule_id = context.detection.sentinel_rule_id

        while True:
            current = _as_utc(self.clock.now())
            try:
                incidents = self.incident_source.incidents(rule_id, alert_id, run_start, current + timedelta(minutes=1))
            except Exception as exc:  # noqa: BLE001
                return IncidentCheckRow(
                    **base,
                    status="INCONCLUSIVE",
                    reason_code=ReasonCode.ADAPTER_ERROR.value,
                    alert_id=alert_id,
                    incident_id=None,
                    evidence=[],
                    checked_at=current,
                    detail=f"{type(exc).__name__}: {exc}",
                )
            matches = [i for i in incidents if isinstance(i, dict) and incident_contains_alert(i, alert_id)]
            if matches:
                match = matches[0]
                incident_id = None
                for key in ("IncidentId", "IncidentNumber", "Name", "Id"):
                    found, value = _ci_get(match, key)
                    if found and value:
                        incident_id = str(value)
                        break
                return IncidentCheckRow(
                    **base,
                    status="PASS",
                    reason_code=None,
                    alert_id=alert_id,
                    incident_id=incident_id,
                    evidence=matches,
                    checked_at=current,
                    detail="incident contains the correlated alert",
                )
            if current >= deadline:
                return IncidentCheckRow(
                    **base,
                    status="FAIL",
                    reason_code=ReasonCode.INCIDENT_NOT_FOUND.value,
                    alert_id=alert_id,
                    incident_id=None,
                    evidence=[],
                    checked_at=current,
                    detail=f"no incident containing alert {alert_id} after {incident_timeout}",
                )
            remaining = (deadline - current).total_seconds()
            if remaining <= 0:
                continue
            self.clock.sleep(min(interval, remaining))
            interval = min(max_interval, interval * max(1.0, self.settings.backoff_factor))


class _LayerAdapterError(Exception):
    def __init__(self, detail: str, query: str, adapter: str, evidence: list[LayerEvidenceRecord]) -> None:
        super().__init__(detail)
        self.detail = detail
        self.query = query
        self.adapter = adapter
        self.evidence = evidence
