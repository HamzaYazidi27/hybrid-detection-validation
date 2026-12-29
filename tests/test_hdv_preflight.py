from __future__ import annotations

from datetime import timedelta

import pytest

from hdv.interfaces import AdapterError, RuleState
from hdv.inventory import InventoryError, parse_inventory
from hdv.lab_state import LabState
from hdv.preflight import run_preflight
from hdv.reasons import INCONCLUSIVE_CODES, ReasonCode

from hdv_support import (
    DEFAULT_NOW,
    FakeClock,
    build_catalog,
    init_lab,
    make_inventory,
    ready_platform,
)


def _setup(tmp_path, **kwargs):
    clock = FakeClock()
    catalog = build_catalog("SCN-AD-002", **kwargs)
    scenario, pairs = catalog.pairs_for("SCN-AD-002")[0]
    inventory = make_inventory(clock.now())
    lab = init_lab(tmp_path)
    platform = ready_platform(clock, catalog, inventory)
    return clock, catalog, scenario, pairs, inventory, lab, platform


def _run(clock, scenario, pairs, inventory, lab, platform, *, approved=False):
    return run_preflight(
        scenario=scenario,
        detections=pairs,
        inventory=inventory,
        lab_state=lab,
        telemetry=platform,
        rule_source=platform,
        environment=platform,
        approved=approved,
        now=clock.now(),
    )


def test_preflight_happy_path(tmp_path):
    clock, catalog, scenario, pairs, inventory, lab, platform = _setup(tmp_path)
    result = _run(clock, scenario, pairs, inventory, lab, platform)
    assert result.ok, result.failures
    assert result.primary_reason_code is None
    names = [c.name for c in result.checks]
    assert names == [
        "lab_clean",
        "tenant_domain",
        "isolation",
        "telemetry_freshness",
        "rule_exists_enabled",
        "licensing_gates",
        "scenario_status",
        "manual_approval",
    ]


@pytest.mark.parametrize("state_name", ["dirty", "uninitialised", "corrupt"])
def test_preflight_lab_not_clean(tmp_path, state_name):
    clock, catalog, scenario, pairs, inventory, lab, platform = _setup(tmp_path)
    if state_name == "dirty":
        lab.mark_dirty("leftover from previous run")
    elif state_name == "uninitialised":
        lab = LabState(tmp_path / "missing-state.json")
    else:
        lab.path.parent.mkdir(parents=True, exist_ok=True)
        lab.path.write_text("{not-json", encoding="utf-8")
    result = _run(clock, scenario, pairs, inventory, lab, platform)
    assert not result.ok
    assert result.primary_reason_code == ReasonCode.LAB_NOT_CLEAN.value


@pytest.mark.parametrize("case", ["tenant", "domain", "error"])
def test_preflight_tenant_or_domain_mismatch(tmp_path, case):
    clock, catalog, scenario, pairs, inventory, lab, platform = _setup(tmp_path)
    if case == "tenant":
        platform.tenant_id = "other-tenant"
    elif case == "domain":
        platform.ad_domain = "other.example"
    else:
        platform.fail_environment = AdapterError("token unavailable")
    result = _run(clock, scenario, pairs, inventory, lab, platform)
    assert result.primary_reason_code == ReasonCode.PREFLIGHT_TENANT_MISMATCH.value


@pytest.mark.parametrize("case", ["missing", "failed", "stale", "future", "bad_timestamp"])
def test_preflight_isolation(tmp_path, case):
    clock, catalog, scenario, pairs, inventory, lab, platform = _setup(tmp_path)
    now = clock.now()
    checks = {
        "I1": ("PASS", now - timedelta(minutes=5)),
        "I2": ("PASS", now - timedelta(minutes=5)),
        "I3": ("PASS", now - timedelta(minutes=5)),
        "I4": ("PASS", now - timedelta(minutes=5)),
        "I5": ("PASS", now - timedelta(minutes=5)),
    }
    if case == "missing":
        checks.pop("I5")
    elif case == "failed":
        checks["I4"] = ("FAIL", now - timedelta(minutes=5))
    elif case == "stale":
        checks["I1"] = ("PASS", now - timedelta(hours=25))
    elif case == "future":
        checks["I2"] = ("PASS", now + timedelta(hours=1))
    else:
        checks["I3"] = ("PASS", None)
    inventory = make_inventory(now, isolation=checks)
    result = _run(clock, scenario, pairs, inventory, lab, platform)
    assert result.primary_reason_code == ReasonCode.PREFLIGHT_ISOLATION.value


@pytest.mark.parametrize("case", ["stale", "none", "future", "error"])
def test_preflight_telemetry_freshness(tmp_path, case):
    clock, catalog, scenario, pairs, inventory, lab, platform = _setup(tmp_path)
    now = clock.now()
    if case == "stale":
        platform.latest["Event"] = now - timedelta(hours=2)
    elif case == "none":
        platform.latest["Event"] = None
    elif case == "future":
        platform.latest["Event"] = now + timedelta(hours=1)
    else:
        platform.latest["Event"] = lambda: (_ for _ in ()).throw(AdapterError("boom"))
    result = _run(clock, scenario, pairs, inventory, lab, platform)
    expected = ReasonCode.ADAPTER_ERROR.value if case == "error" else ReasonCode.PREFLIGHT_TELEMETRY_STALE.value
    assert result.primary_reason_code == expected


def test_preflight_requires_scenario_expected_table(tmp_path):
    clock, catalog, scenario, pairs, inventory, lab, platform = _setup(tmp_path)
    scenario.data["expected_telemetry"] = []
    result = _run(clock, scenario, pairs, inventory, lab, platform)
    assert result.primary_reason_code == ReasonCode.PREFLIGHT_TELEMETRY_STALE.value


@pytest.mark.parametrize("case", ["missing", "disabled", "error"])
def test_preflight_rule_exists_enabled(tmp_path, case):
    clock, catalog, scenario, pairs, inventory, lab, platform = _setup(tmp_path)
    rule_id = pairs[0][0].sentinel_rule_id
    if case == "missing":
        platform.rules[rule_id] = None
    elif case == "disabled":
        platform.rules[rule_id] = RuleState(rule_id=rule_id, enabled=False)
    else:
        platform.fail_rule = AdapterError("arm throttled")
    result = _run(clock, scenario, pairs, inventory, lab, platform)
    expected = ReasonCode.ADAPTER_ERROR.value if case == "error" else ReasonCode.PREFLIGHT_RULE_MISSING.value
    assert result.primary_reason_code == expected


def test_preflight_licensing_gate_open(tmp_path):
    clock, catalog, scenario, pairs, inventory, lab, platform = _setup(tmp_path)
    detection = pairs[0][0]
    detection.data.setdefault("prerequisites", {})["licensing_gates"] = ["LIC-001"]
    inventory = make_inventory(clock.now(), gates={"LIC-001": "FAIL"})
    result = _run(clock, scenario, pairs, inventory, lab, platform)
    assert result.primary_reason_code == ReasonCode.LICENSING_GATE_OPEN.value
    inventory_pass = make_inventory(clock.now(), gates={"LIC-001": "PASS"})
    result_pass = _run(clock, scenario, pairs, inventory_pass, lab, platform)
    assert result_pass.ok, result_pass.failures


def test_preflight_missing_gate_is_open(tmp_path):
    clock, catalog, scenario, pairs, inventory, lab, platform = _setup(tmp_path)
    pairs[0][0].data.setdefault("prerequisites", {})["licensing_gates"] = ["LIC-999"]
    result = _run(clock, scenario, pairs, inventory, lab, platform)
    assert result.primary_reason_code == ReasonCode.LICENSING_GATE_OPEN.value


def test_preflight_requires_manual_approval(tmp_path):
    clock, catalog, scenario, pairs, inventory, lab, platform = _setup(tmp_path)
    scenario.data["safety"]["requires_manual_approval"] = True
    result = _run(clock, scenario, pairs, inventory, lab, platform, approved=False)
    assert result.primary_reason_code == ReasonCode.EXECUTION_ERROR.value
    assert ("manual_approval", False) in [(c.name, c.ok) for c in result.checks]
    approved = _run(clock, scenario, pairs, inventory, lab, platform, approved=True)
    assert approved.ok, approved.failures


def test_preflight_requires_reviewed_scenario(tmp_path):
    clock, catalog, scenario, pairs, inventory, lab, platform = _setup(tmp_path, scenario_status="draft")
    result = _run(clock, scenario, pairs, inventory, lab, platform)
    assert result.primary_reason_code == ReasonCode.EXECUTION_ERROR.value
    assert "scenario status" in result.failures[0].detail


def test_reason_code_contract_has_exact_ten_inconclusive_codes():
    assert INCONCLUSIVE_CODES == {
        "LAB_NOT_CLEAN",
        "PREFLIGHT_TENANT_MISMATCH",
        "PREFLIGHT_ISOLATION",
        "PREFLIGHT_TELEMETRY_STALE",
        "PREFLIGHT_RULE_MISSING",
        "LICENSING_GATE_OPEN",
        "EXECUTION_ERROR",
        "L1_TIMEOUT",
        "INGESTION_CAPPED",
        "ADAPTER_ERROR",
    }


def test_inventory_parsing_and_normalisation():
    inventory = parse_inventory(
        {
            "tenant": {"tenant_id": "TENANT-LAB"},
            "ad": {"dns_root": "LAB.HDV.TEST"},
            "vms": {"DC01": {"ip": "172.27.60.10"}},
            "validation": {
                "licensing_gates": {"lic-002": "pass"},
                "isolation_checks": [
                    {"id": "i1", "result": "pass", "checked_at": "2026-12-28T09:00:00Z"},
                    {"id": "I2", "result": "PASS", "checked_at": "2026-12-28T09:00:00+00:00"},
                ],
                "telemetry_max_age_minutes": 30,
                "isolation_max_age_minutes": 120,
            },
        }
    )
    assert inventory.tenant_id == "tenant-lab"
    assert inventory.ad_domain == "lab.hdv.test"
    assert inventory.licensing_gates == {"LIC-002": "PASS"}
    assert inventory.isolation_checks["I1"].result == "PASS"
    assert inventory.isolation_checks["I1"].checked_at == DEFAULT_NOW.replace(hour=9)
    assert inventory.telemetry_max_age == timedelta(minutes=30)
    assert inventory.isolation_max_age == timedelta(minutes=120)
    with pytest.raises(InventoryError):
        parse_inventory({"ad": {"dns_root": "lab.hdv.test"}})
    with pytest.raises(InventoryError):
        parse_inventory({"tenant": {"tenant_id": "x"}, "ad": {"dns_root": "y"}, "validation": {"telemetry_max_age_minutes": 0}})
