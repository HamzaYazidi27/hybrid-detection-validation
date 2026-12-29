"""SQLite persistence for validation runs (gitignored local database)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .maturity import Verdict, VerdictRecord
from .models import (
    ExecutionRow,
    IncidentCheckRow,
    LayerEvidenceRecord,
    RunRow,
    StoredVerdict,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    scenario_id TEXT NOT NULL,
    scenario_version TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT,
    operator TEXT NOT NULL DEFAULT '',
    dry_run INTEGER NOT NULL DEFAULT 0,
    approved INTEGER NOT NULL DEFAULT 0,
    marker TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    overall_verdict TEXT,
    primary_reason_code TEXT,
    cleanup_status TEXT,
    lab_state_after TEXT,
    detail TEXT,
    details_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    phase TEXT NOT NULL,
    executor_type TEXT NOT NULL DEFAULT '',
    script TEXT NOT NULL DEFAULT '',
    arguments_json TEXT NOT NULL DEFAULT '[]',
    started_at TEXT,
    finished_at TEXT,
    exit_code INTEGER,
    status TEXT NOT NULL,
    error TEXT,
    stdout TEXT NOT NULL DEFAULT '',
    stderr TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS layer_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    detection_id TEXT NOT NULL,
    layer TEXT NOT NULL,
    query_text TEXT NOT NULL DEFAULT '',
    window_start TEXT,
    window_end TEXT,
    row_count INTEGER NOT NULL DEFAULT 0,
    rows_json TEXT NOT NULL DEFAULT '[]',
    adapter TEXT NOT NULL DEFAULT '',
    matched INTEGER,
    reason_code TEXT,
    detail TEXT NOT NULL DEFAULT '',
    recorded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verdicts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    detection_id TEXT NOT NULL,
    detection_version TEXT NOT NULL,
    scenario_id TEXT NOT NULL,
    expected_outcome TEXT NOT NULL,
    verdict TEXT NOT NULL,
    reason_code TEXT,
    evidence_complete INTEGER NOT NULL DEFAULT 0,
    finished_at TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    UNIQUE(run_id, detection_id)
);
CREATE TABLE IF NOT EXISTS incident_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    detection_id TEXT NOT NULL,
    expected INTEGER NOT NULL,
    status TEXT NOT NULL,
    reason_code TEXT,
    alert_id TEXT,
    incident_id TEXT,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    checked_at TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
"""


def _dt(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _parse_dt(value: str | None) -> datetime | None:
    if value is None:
        return None
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _json(value: Any) -> str:
    return json.dumps(value, default=str, sort_keys=True)


class SqliteRepository:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    def initialize(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA)

    def table_names(self) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        return sorted(row["name"] for row in rows if not str(row["name"]).startswith("sqlite_"))

    # -- runs ------------------------------------------------------------------
    def save_run(self, run: RunRow) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO runs (
                    run_id, scenario_id, scenario_version, started_at, finished_at, operator,
                    dry_run, approved, marker, status, overall_verdict, primary_reason_code,
                    cleanup_status, lab_state_after, detail, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    scenario_id=excluded.scenario_id,
                    scenario_version=excluded.scenario_version,
                    started_at=excluded.started_at,
                    finished_at=excluded.finished_at,
                    operator=excluded.operator,
                    dry_run=excluded.dry_run,
                    approved=excluded.approved,
                    marker=excluded.marker,
                    status=excluded.status,
                    overall_verdict=excluded.overall_verdict,
                    primary_reason_code=excluded.primary_reason_code,
                    cleanup_status=excluded.cleanup_status,
                    lab_state_after=excluded.lab_state_after,
                    detail=excluded.detail,
                    details_json=excluded.details_json
                """,
                (
                    run.run_id,
                    run.scenario_id,
                    run.scenario_version,
                    _dt(run.started_at),
                    _dt(run.finished_at),
                    run.operator,
                    int(run.dry_run),
                    int(run.approved),
                    run.marker,
                    run.status,
                    run.overall_verdict.value if run.overall_verdict else None,
                    run.primary_reason_code,
                    run.cleanup_status,
                    run.lab_state_after,
                    run.detail,
                    _json(run.details),
                ),
            )

    def _run_from_row(self, row: sqlite3.Row) -> RunRow:
        return RunRow(
            run_id=row["run_id"],
            scenario_id=row["scenario_id"],
            scenario_version=row["scenario_version"],
            started_at=_parse_dt(row["started_at"]),
            finished_at=_parse_dt(row["finished_at"]),
            operator=row["operator"],
            dry_run=bool(row["dry_run"]),
            approved=bool(row["approved"]),
            marker=row["marker"],
            status=row["status"],
            overall_verdict=Verdict(row["overall_verdict"]) if row["overall_verdict"] else None,
            primary_reason_code=row["primary_reason_code"],
            cleanup_status=row["cleanup_status"],
            lab_state_after=row["lab_state_after"],
            detail=row["detail"],
            details=json.loads(row["details_json"] or "{}"),
        )

    def get_run(self, run_id: str) -> RunRow | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        return self._run_from_row(row) if row else None

    def list_runs(self) -> list[RunRow]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM runs ORDER BY started_at, run_id").fetchall()
        return [self._run_from_row(row) for row in rows]

    def latest_run(self) -> RunRow | None:
        runs = self.list_runs()
        return runs[-1] if runs else None

    # -- executions ------------------------------------------------------------
    def add_execution(self, execution: ExecutionRow) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO executions (
                    run_id, sequence, phase, executor_type, script, arguments_json,
                    started_at, finished_at, exit_code, status, error, stdout, stderr, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    execution.run_id,
                    execution.sequence,
                    execution.phase,
                    execution.executor_type,
                    execution.script,
                    _json(execution.arguments),
                    _dt(execution.started_at),
                    _dt(execution.finished_at),
                    execution.exit_code,
                    execution.status,
                    execution.error,
                    execution.stdout,
                    execution.stderr,
                    _json(execution.metadata),
                ),
            )

    def get_executions(self, run_id: str) -> list[ExecutionRow]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM executions WHERE run_id = ? ORDER BY sequence, id", (run_id,)
            ).fetchall()
        return [
            ExecutionRow(
                run_id=row["run_id"],
                sequence=row["sequence"],
                phase=row["phase"],
                executor_type=row["executor_type"],
                script=row["script"],
                arguments=json.loads(row["arguments_json"] or "[]"),
                started_at=_parse_dt(row["started_at"]),
                finished_at=_parse_dt(row["finished_at"]),
                exit_code=row["exit_code"],
                status=row["status"],
                error=row["error"],
                stdout=row["stdout"],
                stderr=row["stderr"],
                metadata=json.loads(row["metadata_json"] or "{}"),
            )
            for row in rows
        ]

    # -- evidence / verdicts / incidents --------------------------------------
    def delete_evaluation(self, run_id: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM layer_evidence WHERE run_id = ?", (run_id,))
            conn.execute("DELETE FROM verdicts WHERE run_id = ?", (run_id,))
            conn.execute("DELETE FROM incident_checks WHERE run_id = ?", (run_id,))

    def add_evidence(self, evidence: LayerEvidenceRecord) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO layer_evidence (
                    run_id, detection_id, layer, query_text, window_start, window_end,
                    row_count, rows_json, adapter, matched, reason_code, detail, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence.run_id,
                    evidence.detection_id,
                    evidence.layer,
                    evidence.query_text,
                    _dt(evidence.window_start),
                    _dt(evidence.window_end),
                    evidence.row_count,
                    _json(evidence.rows),
                    evidence.adapter,
                    None if evidence.matched is None else int(evidence.matched),
                    evidence.reason_code,
                    evidence.detail,
                    _dt(evidence.recorded_at),
                ),
            )

    def get_evidence(self, run_id: str, detection_id: str | None = None) -> list[LayerEvidenceRecord]:
        sql = "SELECT * FROM layer_evidence WHERE run_id = ?"
        params: list[Any] = [run_id]
        if detection_id is not None:
            sql += " AND detection_id = ?"
            params.append(detection_id)
        sql += " ORDER BY id"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [
            LayerEvidenceRecord(
                run_id=row["run_id"],
                detection_id=row["detection_id"],
                layer=row["layer"],
                query_text=row["query_text"],
                window_start=_parse_dt(row["window_start"]),
                window_end=_parse_dt(row["window_end"]),
                row_count=row["row_count"],
                rows=json.loads(row["rows_json"] or "[]"),
                adapter=row["adapter"],
                matched=None if row["matched"] is None else bool(row["matched"]),
                reason_code=row["reason_code"],
                detail=row["detail"],
                recorded_at=_parse_dt(row["recorded_at"]),
            )
            for row in rows
        ]

    def save_verdict(self, verdict: StoredVerdict) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO verdicts (
                    run_id, detection_id, detection_version, scenario_id, expected_outcome,
                    verdict, reason_code, evidence_complete, finished_at, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, detection_id) DO UPDATE SET
                    detection_version=excluded.detection_version,
                    scenario_id=excluded.scenario_id,
                    expected_outcome=excluded.expected_outcome,
                    verdict=excluded.verdict,
                    reason_code=excluded.reason_code,
                    evidence_complete=excluded.evidence_complete,
                    finished_at=excluded.finished_at,
                    detail=excluded.detail
                """,
                (
                    verdict.run_id,
                    verdict.detection_id,
                    verdict.detection_version,
                    verdict.scenario_id,
                    verdict.expected_outcome,
                    verdict.verdict.value,
                    verdict.reason_code,
                    int(verdict.evidence_complete),
                    _dt(verdict.finished_at),
                    verdict.detail,
                ),
            )

    def get_verdicts(
        self, *, run_id: str | None = None, detection_id: str | None = None
    ) -> list[StoredVerdict]:
        sql = "SELECT * FROM verdicts WHERE 1=1"
        params: list[Any] = []
        if run_id is not None:
            sql += " AND run_id = ?"
            params.append(run_id)
        if detection_id is not None:
            sql += " AND detection_id = ?"
            params.append(detection_id)
        sql += " ORDER BY finished_at, id"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [
            StoredVerdict(
                run_id=row["run_id"],
                detection_id=row["detection_id"],
                detection_version=row["detection_version"],
                scenario_id=row["scenario_id"],
                expected_outcome=row["expected_outcome"],
                verdict=Verdict(row["verdict"]),
                reason_code=row["reason_code"],
                evidence_complete=bool(row["evidence_complete"]),
                finished_at=_parse_dt(row["finished_at"]),
                detail=row["detail"],
            )
            for row in rows
        ]

    def add_incident_check(self, check: IncidentCheckRow) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incident_checks (
                    run_id, detection_id, expected, status, reason_code, alert_id,
                    incident_id, evidence_json, checked_at, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    check.run_id,
                    check.detection_id,
                    int(check.expected),
                    check.status,
                    check.reason_code,
                    check.alert_id,
                    check.incident_id,
                    _json(check.evidence),
                    _dt(check.checked_at),
                    check.detail,
                ),
            )

    def get_incident_checks(
        self, *, run_id: str | None = None, detection_id: str | None = None
    ) -> list[IncidentCheckRow]:
        sql = "SELECT * FROM incident_checks WHERE 1=1"
        params: list[Any] = []
        if run_id is not None:
            sql += " AND run_id = ?"
            params.append(run_id)
        if detection_id is not None:
            sql += " AND detection_id = ?"
            params.append(detection_id)
        sql += " ORDER BY id"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [
            IncidentCheckRow(
                run_id=row["run_id"],
                detection_id=row["detection_id"],
                expected=bool(row["expected"]),
                status=row["status"],
                reason_code=row["reason_code"],
                alert_id=row["alert_id"],
                incident_id=row["incident_id"],
                evidence=json.loads(row["evidence_json"] or "[]"),
                checked_at=_parse_dt(row["checked_at"]),
                detail=row["detail"],
            )
            for row in rows
        ]

    def verdict_records(self, detection_id: str, detection_version: str) -> list[VerdictRecord]:
        """Records ready for maturity.derive_maturity (only current version)."""
        return [
            VerdictRecord(
                detection_id=v.detection_id,
                detection_version=v.detection_version,
                scenario_id=v.scenario_id,
                run_id=v.run_id,
                verdict=v.verdict,
                evidence_complete=v.evidence_complete,
                finished_at=v.finished_at,
            )
            for v in self.get_verdicts(detection_id=detection_id)
            if v.detection_version == detection_version
        ]


def iter_tables() -> Iterable[str]:
    return ("runs", "executions", "layer_evidence", "verdicts", "incident_checks")
