"""Offline test support for the Phase 4 engine (fakes + synthetic recorded-format API data)."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from hdv.content import (
    REPO_ROOT,
    ContentCatalog,
    DetectionDoc,
    ScenarioDoc,
    load_catalog,
)
from hdv.executors import FakeResponse
from hdv.interfaces import AdapterError, QueryResult, RuleState
from hdv.inventory import IsolationCheck, LabInventory
from hdv.lab_state import LabState

DEFAULT_NOW = datetime(2026, 12, 28, 10, 0, 0, tzinfo=timezone.utc)
FIXTURES_API = REPO_ROOT / "tests" / "fixtures" / "recorded_api"


class FakeClock:
    def __init__(self, start: datetime = DEFAULT_NOW) -> None:
        self._now = start

    def now(self) -> datetime:
        return self._now

    def sleep(self, seconds: float) -> None:
        self._now += timedelta(seconds=max(0.0, seconds))

    def advance(self, **kwargs: float) -> None:
        self._now += timedelta(**kwargs)


class FakePlatform:
    adapter_name = "fake_platform"

    def __init__(
        self,
        *,
        tenant_id: str = "tenant-lab-0001",
        ad_domain: str = "lab.hdv.test",
    ) -> None:
        self.tenant_id = tenant_id
        self.ad_domain = ad_domain
        self.latest: dict[str, datetime | None] = {}
        self.rules: dict[str, RuleState | None] = {}
        self.query_handler: Callable[[str, datetime, datetime], list[dict[str, Any]]] | None = None
        self.alert_handler: Callable[[str, datetime, datetime], list[dict[str, Any]]] | None = None
        self.incident_handler: Callable[[str, str | None, datetime, datetime], list[dict[str, Any]]] | None = None
        self.ingestion_handler: Callable[[], bool] = lambda: False
        self.fail_query: Exception | None = None
        self.fail_alert: Exception | None = None
        self.fail_incident: Exception | None = None
        self.fail_rule: Exception | None = None
        self.fail_environment: Exception | None = None
        self.queries: list[tuple[str, datetime, datetime]] = []
        self.alert_queries: list[tuple[str, datetime, datetime]] = []
        self.incident_queries: list[tuple[str, str | None, datetime, datetime]] = []

    def observed_tenant_id(self) -> str:
        if self.fail_environment:
            raise self.fail_environment
        return self.tenant_id

    def observed_ad_domain(self) -> str:
        if self.fail_environment:
            raise self.fail_environment
        return self.ad_domain

    def latest_record(self, table: str) -> datetime | None:
        value = self.latest.get(table)
        return value() if callable(value) else value

    def query(self, kql: str, start: datetime, end: datetime) -> QueryResult:
        if self.fail_query:
            raise self.fail_query
        self.queries.append((kql, start, end))
        rows = self.query_handler(kql, start, end) if self.query_handler else []
        return QueryResult(list(rows), kql, self.adapter_name)

    def ingestion_capped(self) -> bool:
        return bool(self.ingestion_handler())

    def get_rule(self, rule_id: str) -> RuleState | None:
        if self.fail_rule:
            raise self.fail_rule
        return self.rules.get(rule_id)

    def alerts(self, rule_id: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        if self.fail_alert:
            raise self.fail_alert
        self.alert_queries.append((rule_id, start, end))
        return list(self.alert_handler(rule_id, start, end)) if self.alert_handler else []

    def incidents(self, rule_id: str, alert_id: str | None, start: datetime, end: datetime) -> list[dict[str, Any]]:
        if self.fail_incident:
            raise self.fail_incident
        self.incident_queries.append((rule_id, alert_id, start, end))
        return list(self.incident_handler(rule_id, alert_id, start, end)) if self.incident_handler else []


def make_inventory(
    now: datetime = DEFAULT_NOW,
    *,
    tenant_id: str = "tenant-lab-0001",
    ad_domain: str = "lab.hdv.test",
    gates: dict[str, str] | None = None,
    isolation: dict[str, tuple[str, datetime | None]] | None = None,
) -> LabInventory:
    checks: dict[str, IsolationCheck] = {}
    if isolation is None:
        for check_id in ("I1", "I2", "I3", "I4", "I5"):
            checks[check_id] = IsolationCheck(check_id, "PASS", now - timedelta(minutes=5))
    else:
        for check_id, (result, checked_at) in isolation.items():
            checks[check_id] = IsolationCheck(check_id, result, checked_at)
    return LabInventory(
        tenant_id=tenant_id,
        ad_domain=ad_domain,
        licensing_gates=dict(gates if gates is not None else {"LIC-001": "PASS", "LIC-002": "PASS"}),
        isolation_checks=checks,
        vms={
            "DC01": {"ip": "172.27.60.10"},
            "SYNC01": {"ip": "172.27.60.11"},
            "WEC01": {"ip": "172.27.60.12"},
            "WS01": {"ip": "172.27.60.13"},
        },
        telemetry_max_age=timedelta(minutes=60),
        isolation_max_age=timedelta(hours=24),
    )


def ready_platform(
    clock: FakeClock, catalog: ContentCatalog, inventory: LabInventory, *, now: datetime | None = None
) -> FakePlatform:
    platform = FakePlatform(tenant_id=inventory.tenant_id, ad_domain=inventory.ad_domain)
    base = now or clock.now()
    for scenario in catalog.scenarios.values():
        for table in scenario.expected_tables:
            platform.latest[table] = base - timedelta(minutes=5)
    for detection in catalog.detections.values():
        if detection.sentinel_rule_id:
            platform.rules[detection.sentinel_rule_id] = RuleState(
                rule_id=detection.sentinel_rule_id,
                enabled=True,
                display_name=detection.id,
            )
    return platform


def build_catalog(
    scenario_id: str = "SCN-AD-002",
    *,
    scenario_status: str = "reviewed",
    detection_status: str = "ready",
    timeout: str = "PT1M",
    incident_timeout: str = "PT1M",
    incident_expected: bool | None = None,
    correlation: str | None = None,
    marker_columns: list[str] | None = None,
    marker_placement: str | None = None,
    cleanup_required: bool | None = None,
    requires_approval: bool | None = None,
    expected_outcome: str | None = None,
    query: str = "RuleQuery",
) -> ContentCatalog:
    base = load_catalog(REPO_ROOT)
    scenario = base.scenario(scenario_id)
    scen_data = deepcopy(scenario.data)
    scen_data["status"] = scenario_status
    if requires_approval is not None:
        scen_data.setdefault("safety", {})["requires_manual_approval"] = requires_approval
    if marker_placement is not None:
        scen_data.setdefault("run_marker", {})["placement"] = marker_placement
    if cleanup_required is not None:
        scen_data.setdefault("cleanup", {})["required"] = cleanup_required
    expected = scen_data["expected_detections"][0]
    if expected_outcome is not None:
        expected["expected_outcome"] = expected_outcome
    detection_id = expected["detection_id"]
    detection = base.detection(detection_id)
    det_data = deepcopy(detection.data)
    det_data["status"] = detection_status
    validation = det_data.setdefault("validation", {})
    validation["timeout"] = timeout
    if incident_expected is not None:
        validation.setdefault("incident", {})["expected"] = incident_expected
    if incident_timeout:
        validation.setdefault("incident", {})["timeout"] = incident_timeout
    if correlation is not None:
        corr: dict[str, Any] = {"strategy": correlation}
        if marker_columns:
            corr["marker_columns"] = marker_columns
        validation["correlation"] = corr
    det_data.setdefault("rule", {})["query"] = query
    scenario_doc = ScenarioDoc(
        id=scenario.id,
        version=scenario.version,
        status=scenario_status,
        path=scenario.path,
        data=scen_data,
    )
    detection_doc = DetectionDoc(
        id=detection.id,
        version=detection.version,
        status=detection_status,
        path=detection.path,
        data=det_data,
    )
    detections = dict(base.detections)
    detections[detection_id] = detection_doc
    scenarios = dict(base.scenarios)
    scenarios[scenario_id] = scenario_doc
    return ContentCatalog(detections=detections, scenarios=scenarios, root=base.root)


def init_lab(tmp_path: Path) -> LabState:
    state = LabState(tmp_path / ".hdv" / "lab-state.json")
    state.initialise("tester", "lab is clean for automated tests")
    return state


def load_recorded(name: str) -> dict[str, Any]:
    import json

    return json.loads((FIXTURES_API / name).read_text(encoding="utf-8"))
