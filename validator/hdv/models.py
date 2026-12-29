"""Persisted record models shared by storage, runner and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .maturity import Verdict


@dataclass(frozen=True)
class RunRow:
    run_id: str
    scenario_id: str
    scenario_version: str
    started_at: datetime
    finished_at: datetime | None
    operator: str
    dry_run: bool
    approved: bool
    marker: str
    status: str
    overall_verdict: Verdict | None = None
    primary_reason_code: str | None = None
    cleanup_status: str | None = None
    lab_state_after: str | None = None
    detail: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ExecutionRow:
    run_id: str
    sequence: int
    phase: str
    executor_type: str
    script: str
    arguments: list[str]
    started_at: datetime | None
    finished_at: datetime | None
    exit_code: int | None
    status: str
    error: str | None = None
    stdout: str = ""
    stderr: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LayerEvidenceRecord:
    run_id: str
    detection_id: str
    layer: str
    query_text: str
    window_start: datetime | None
    window_end: datetime | None
    row_count: int
    rows: list[dict[str, Any]]
    adapter: str
    matched: bool | None
    reason_code: str | None
    detail: str
    recorded_at: datetime


@dataclass(frozen=True)
class StoredVerdict:
    run_id: str
    detection_id: str
    detection_version: str
    scenario_id: str
    expected_outcome: str
    verdict: Verdict
    reason_code: str | None
    evidence_complete: bool
    finished_at: datetime
    detail: str = ""


@dataclass(frozen=True)
class IncidentCheckRow:
    run_id: str
    detection_id: str
    expected: bool
    status: str  # PASS | FAIL | INCONCLUSIVE | NOT_EXPECTED
    reason_code: str | None
    alert_id: str | None
    incident_id: str | None
    evidence: list[dict[str, Any]]
    checked_at: datetime
    detail: str = ""
