from __future__ import annotations

from datetime import timedelta

from hdv.evaluation import EvaluationContext, EvaluationSettings, Evaluator
from hdv.interfaces import AdapterError
from hdv.maturity import Verdict
from hdv.reasons import ReasonCode

from hdv_support import (
    FakeClock,
    FakePlatform,
    build_catalog,
    make_inventory,
    ready_platform,
)


def _setup(
    *,
    expected_outcome: str = "alert",
    timeout: str = "PT1M",
    incident_expected: bool = True,
    incident_timeout: str = "PT1M",
    correlation: str | None = "entity_and_time_window",
    marker_columns: list[str] | None = None,
    marker_placement: str | None = None,
):
    clock = FakeClock()
    catalog = build_catalog(
        "SCN-AD-002",
        expected_outcome=expected_outcome,
        timeout=timeout,
        incident_timeout=incident_timeout,
        incident_expected=incident_expected,
        correlation=correlation,
        marker_columns=marker_columns,
        marker_placement=marker_placement,
    )
    scenario, pairs = catalog.pairs_for("SCN-AD-002")[0]
    detection, expected = pairs[0]
    inventory = make_inventory(clock.now())
    platform = ready_platform(clock, catalog, inventory)
    context = EvaluationContext(
        scenario=scenario,
        detection=detection,
        expected=expected,
        run_id="run-1",
        marker="HDV-run-1",
        execution_started_at=clock.now(),
        entity_tokens=inventory.entity_tokens(),
    )

    def default_queries(kql: str, start, end):
        if "RuleQuery" in kql:
            return [{"TargetUserName": "svc-hdv-spn", "Computer": "DC01"}]
        return [{"EventID": 4769, "Computer": "DC01", "TargetUserName": "svc-hdv-spn"}]

    platform.query_handler = default_queries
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
    evaluator = Evaluator(
        telemetry=platform,
        alert_source=platform,
        incident_source=platform,
        clock=clock,
        settings=EvaluationSettings(
            poll_interval_seconds=10,
            max_poll_interval_seconds=10,
            backoff_factor=1.0,
            incident_poll_interval_seconds=10,
        ),
    )
    return clock, platform, context, evaluator


def test_three_layers_pass_and_incident_separate():
    clock, platform, context, evaluator = _setup()
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.PASS
    assert outcome.reason_code is None
    assert outcome.evidence_complete is True
    assert {e.layer for e in outcome.evidence} == {"L1", "L2", "L3"}
    assert all(e.matched for e in outcome.evidence)
    assert len(outcome.incident_checks) == 1
    incident = outcome.incident_checks[0]
    assert incident.status == "PASS"
    assert incident.alert_id == "alert-123"
    assert incident.incident_id == "incident-1"
    assert len(platform.queries) == 2  # L1 + L2


def test_l1_timeout_is_inconclusive_not_fail():
    clock, platform, context, evaluator = _setup()
    platform.query_handler = lambda kql, start, end: []
    platform.alert_handler = lambda *a: []
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.INCONCLUSIVE
    assert outcome.reason_code == ReasonCode.L1_TIMEOUT.value
    assert outcome.evidence_complete is False
    assert outcome.incident_checks[0].status == "INCONCLUSIVE"
    assert clock.now() >= context.execution_started_at + timedelta(minutes=1)


def test_l2_no_match_is_fail():
    clock, platform, context, evaluator = _setup()
    platform.query_handler = lambda kql, start, end: [] if "RuleQuery" in kql else [
        {"EventID": 4769, "Computer": "DC01"}
    ]
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.FAIL
    assert outcome.reason_code == ReasonCode.L2_NO_MATCH.value
    # incident check is separate and may still pass without changing the verdict
    assert outcome.incident_checks[0].status == "PASS"
    assert outcome.verdict is Verdict.FAIL


def test_l3_alert_missing_is_fail():
    clock, platform, context, evaluator = _setup()
    platform.alert_handler = lambda *a: []
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.FAIL
    assert outcome.reason_code == ReasonCode.L3_ALERT_MISSING.value
    assert outcome.incident_checks[0].status == "INCONCLUSIVE"
    assert outcome.incident_checks[0].reason_code == ReasonCode.L3_ALERT_MISSING.value


def test_negative_no_alert_passes_after_full_timeout():
    clock, platform, context, evaluator = _setup(expected_outcome="no_alert", incident_expected=False)
    platform.alert_handler = lambda *a: []
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.PASS
    assert outcome.expected_outcome == "no_alert"
    assert outcome.evidence_complete is True
    assert clock.now() >= context.execution_started_at + timedelta(minutes=1)
    assert outcome.incident_checks[0].status == "NOT_EXPECTED"


def test_negative_no_alert_fails_when_correlated_alert_fires():
    clock, platform, context, evaluator = _setup(expected_outcome="no_alert", incident_expected=False)
    started = clock.now()
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.FAIL
    assert outcome.reason_code == ReasonCode.NEGATIVE_ALERT_FIRED.value
    assert clock.now() < started + timedelta(minutes=1)


def test_negative_no_alert_ignores_uncorrelated_alert():
    clock, platform, context, evaluator = _setup(expected_outcome="no_alert", incident_expected=False)
    platform.alert_handler = lambda rule_id, start, end: [
        {"SystemAlertId": "alert-other", "AlertRuleId": rule_id, "TimeGenerated": clock.now(),
         "ExtendedProperties": {"TargetDescription": "OTHERHOST unrelated"}}
    ]
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.PASS


def test_negative_no_alert_l1_timeout_is_inconclusive():
    clock, platform, context, evaluator = _setup(expected_outcome="no_alert", incident_expected=False)
    platform.query_handler = lambda kql, start, end: []
    platform.alert_handler = lambda *a: []
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.INCONCLUSIVE
    assert outcome.reason_code == ReasonCode.L1_TIMEOUT.value


def test_ingestion_capped_is_inconclusive():
    clock, platform, context, evaluator = _setup()
    platform.ingestion_handler = lambda: True
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.INCONCLUSIVE
    assert outcome.reason_code == ReasonCode.INGESTION_CAPPED.value
    assert outcome.evidence_complete is False
    assert platform.queries == []


def test_adapter_error_on_alerts_is_inconclusive():
    clock, platform, context, evaluator = _setup()
    platform.fail_alert = AdapterError("throttled")
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.INCONCLUSIVE
    assert outcome.reason_code == ReasonCode.ADAPTER_ERROR.value
    assert any(e.layer == "L3" and e.reason_code == "ADAPTER_ERROR" for e in outcome.evidence)


def test_adapter_error_on_ingestion_query_is_inconclusive():
    clock, platform, context, evaluator = _setup()
    platform.ingestion_handler = lambda: (_ for _ in ()).throw(AdapterError("cap query failed"))
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.INCONCLUSIVE
    assert outcome.reason_code == ReasonCode.ADAPTER_ERROR.value


def test_polling_waits_for_delayed_telemetry_and_alert():
    clock, platform, context, evaluator = _setup(timeout="PT2M")
    started = clock.now()
    alerted = {"value": False}

    def query_handler(kql, start, end):
        if "RuleQuery" in kql:
            if clock.now() >= started + timedelta(seconds=20):
                return [{"TargetUserName": "svc-hdv-spn"}]
            return []
        if clock.now() >= started + timedelta(seconds=20):
            return [{"EventID": 4769, "Computer": "DC01"}]
        return []

    def alert_handler(rule_id, start, end):
        if clock.now() >= started + timedelta(seconds=40):
            alerted["value"] = True
            return [
                {"SystemAlertId": "alert-late", "AlertRuleId": rule_id, "TimeGenerated": clock.now(),
                 "ExtendedProperties": {"TargetDescription": "DC01"}}
            ]
        return []

    platform.query_handler = query_handler
    platform.alert_handler = alert_handler
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.PASS
    assert alerted["value"]
    assert clock.now() >= started + timedelta(seconds=40)
    assert len(platform.queries) > 2


def test_correlation_run_marker_requires_marker_in_column():
    clock, platform, context, evaluator = _setup(
        correlation="run_marker",
        marker_columns=["ExtendedProperties.TargetDescription"],
        marker_placement="object_description",
    )
    platform.query_handler = lambda kql, start, end: (
        [{"TargetUserName": "svc-hdv-spn", "RunMarker": "HDV-run-1"}]
        if "RuleQuery" in kql
        else [{"EventID": 4769, "Computer": "DC01", "ExtendedProperties": {"TargetDescription": "HDV-run-1"}}]
    )
    platform.alert_handler = lambda rule_id, start, end: [
        {"SystemAlertId": "alert-marker", "AlertRuleId": rule_id, "TimeGenerated": clock.now(),
         "ExtendedProperties": {"TargetDescription": "prefix HDV-run-1 suffix"}}
    ]
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.PASS


def test_correlation_run_marker_rejects_alert_with_other_marker():
    clock, platform, context, evaluator = _setup(
        correlation="run_marker",
        marker_columns=["ExtendedProperties.TargetDescription"],
        marker_placement="object_description",
    )
    platform.query_handler = lambda kql, start, end: (
        [{"TargetUserName": "svc-hdv-spn"}]
        if "RuleQuery" in kql
        else [{"EventID": 4769, "Computer": "DC01", "ExtendedProperties": {"TargetDescription": "HDV-run-1"}}]
    )
    platform.alert_handler = lambda rule_id, start, end: [
        {"SystemAlertId": "alert-wrong", "AlertRuleId": rule_id, "TimeGenerated": clock.now(),
         "ExtendedProperties": {"TargetDescription": "HDV-other-run"}}
    ]
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.FAIL
    assert outcome.reason_code == ReasonCode.L3_ALERT_MISSING.value


def test_correlation_time_window_only_accepts_unlabelled_alert():
    clock, platform, context, evaluator = _setup(correlation="time_window_only")
    platform.alert_handler = lambda rule_id, start, end: [
        {"SystemAlertId": "alert-no-entity", "AlertRuleId": rule_id, "TimeGenerated": clock.now()}
    ]
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.PASS


def test_alert_outside_time_window_is_not_correlated():
    clock, platform, context, evaluator = _setup(timeout="PT1M")
    platform.alert_handler = lambda rule_id, start, end: [
        {"SystemAlertId": "alert-old", "AlertRuleId": rule_id, "TimeGenerated": "2026-12-27T00:00:00Z",
         "ExtendedProperties": {"TargetDescription": "DC01"}}
    ]
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.FAIL
    assert outcome.reason_code == ReasonCode.L3_ALERT_MISSING.value


def test_incident_not_found_fails_but_does_not_change_pass_verdict():
    clock, platform, context, evaluator = _setup()
    platform.incident_handler = lambda *a: []
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.PASS
    assert outcome.reason_code is None
    incident = outcome.incident_checks[0]
    assert incident.status == "FAIL"
    assert incident.reason_code == ReasonCode.INCIDENT_NOT_FOUND.value


def test_incident_adapter_error_is_inconclusive_but_verdict_stays_pass():
    clock, platform, context, evaluator = _setup()
    platform.fail_incident = AdapterError("arm error")
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.PASS
    incident = outcome.incident_checks[0]
    assert incident.status == "INCONCLUSIVE"
    assert incident.reason_code == ReasonCode.ADAPTER_ERROR.value


def test_incident_not_expected_does_not_call_source():
    clock, platform, context, evaluator = _setup(incident_expected=False)
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.PASS
    incident = outcome.incident_checks[0]
    assert incident.status == "NOT_EXPECTED"
    assert incident.expected is False
    assert platform.incident_queries == []


def test_incident_polling_waits_for_late_incident():
    clock, platform, context, evaluator = _setup(timeout="PT30S", incident_timeout="PT1M")
    started = clock.now()
    platform.incident_handler = lambda rule_id, alert_id, start, end: (
        [{"IncidentId": "incident-late", "AlertIds": [alert_id]}]
        if clock.now() >= started + timedelta(seconds=20)
        else []
    )
    outcome = evaluator.evaluate(context)
    assert outcome.verdict is Verdict.PASS
    assert outcome.incident_checks[0].status == "PASS"
    assert len(platform.incident_queries) > 1
