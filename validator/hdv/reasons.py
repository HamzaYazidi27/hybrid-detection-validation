"""Reason codes for verdicts and refusals.

The INCONCLUSIVE codes are the contract of docs/architecture.md §5.2. The FAIL codes are
evidence codes attached to a conclusive FAIL verdict (they are not §5.2 refusals).
"""

from __future__ import annotations

from enum import Enum


class ReasonCode(str, Enum):
    # Architecture §5.2 - INCONCLUSIVE / refusal codes
    LAB_NOT_CLEAN = "LAB_NOT_CLEAN"
    PREFLIGHT_TENANT_MISMATCH = "PREFLIGHT_TENANT_MISMATCH"
    PREFLIGHT_ISOLATION = "PREFLIGHT_ISOLATION"
    PREFLIGHT_TELEMETRY_STALE = "PREFLIGHT_TELEMETRY_STALE"
    PREFLIGHT_RULE_MISSING = "PREFLIGHT_RULE_MISSING"
    LICENSING_GATE_OPEN = "LICENSING_GATE_OPEN"
    EXECUTION_ERROR = "EXECUTION_ERROR"
    L1_TIMEOUT = "L1_TIMEOUT"
    INGESTION_CAPPED = "INGESTION_CAPPED"
    ADAPTER_ERROR = "ADAPTER_ERROR"
    # Conclusive FAIL reasons (evidence detail; verdict is FAIL)
    L2_NO_MATCH = "L2_NO_MATCH"
    L3_ALERT_MISSING = "L3_ALERT_MISSING"
    NEGATIVE_ALERT_FIRED = "NEGATIVE_ALERT_FIRED"
    INCIDENT_NOT_FOUND = "INCIDENT_NOT_FOUND"


INCONCLUSIVE_CODES: frozenset[str] = frozenset(
    {
        ReasonCode.LAB_NOT_CLEAN.value,
        ReasonCode.PREFLIGHT_TENANT_MISMATCH.value,
        ReasonCode.PREFLIGHT_ISOLATION.value,
        ReasonCode.PREFLIGHT_TELEMETRY_STALE.value,
        ReasonCode.PREFLIGHT_RULE_MISSING.value,
        ReasonCode.LICENSING_GATE_OPEN.value,
        ReasonCode.EXECUTION_ERROR.value,
        ReasonCode.L1_TIMEOUT.value,
        ReasonCode.INGESTION_CAPPED.value,
        ReasonCode.ADAPTER_ERROR.value,
    }
)

FAIL_CODES: frozenset[str] = frozenset(
    {
        ReasonCode.L2_NO_MATCH.value,
        ReasonCode.L3_ALERT_MISSING.value,
        ReasonCode.NEGATIVE_ALERT_FIRED.value,
        ReasonCode.INCIDENT_NOT_FOUND.value,
    }
)

DESCRIPTIONS: dict[str, str] = {
    ReasonCode.LAB_NOT_CLEAN.value: "Lab state is DIRTY, UNINITIALISED, locked or unreadable",
    ReasonCode.PREFLIGHT_TENANT_MISMATCH.value: "Observed tenant or AD domain does not match the local inventory",
    ReasonCode.PREFLIGHT_ISOLATION.value: "Isolation readiness checks are missing, stale or failing",
    ReasonCode.PREFLIGHT_TELEMETRY_STALE.value: "A required telemetry table has no recent data",
    ReasonCode.PREFLIGHT_RULE_MISSING.value: "Sentinel rule is not deployed or is disabled",
    ReasonCode.LICENSING_GATE_OPEN.value: "A licensing gate required by the detection is not PASS",
    ReasonCode.EXECUTION_ERROR.value: "Scenario was not executed or failed to run (approval, status, kill switch, executor error)",
    ReasonCode.L1_TIMEOUT.value: "Expected raw events never arrived before the timeout",
    ReasonCode.INGESTION_CAPPED.value: "Workspace daily ingestion cap is reached",
    ReasonCode.ADAPTER_ERROR.value: "Telemetry, alert, incident or rule-source API error or throttling",
    ReasonCode.L2_NO_MATCH.value: "Detection rule query returned no matching rows over the run window",
    ReasonCode.L3_ALERT_MISSING.value: "No correlated SecurityAlert appeared before the timeout",
    ReasonCode.NEGATIVE_ALERT_FIRED.value: "A correlated alert fired for a no_alert scenario",
    ReasonCode.INCIDENT_NOT_FOUND.value: "Expected incident containing the alert did not appear before the timeout",
}


def reason_description(code: str | ReasonCode | None) -> str:
    if code is None:
        return ""
    value = code.value if isinstance(code, ReasonCode) else str(code)
    return DESCRIPTIONS.get(value, "Unknown reason code")
