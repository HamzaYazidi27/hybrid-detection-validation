"""Markdown/HTML reports, ATT&CK Navigator layer and evidence-derived maturity."""

from __future__ import annotations

import html
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .content import ContentCatalog, DetectionDoc
from .maturity import Maturity, Verdict, derive_maturity
from .models import (
    ExecutionRow,
    IncidentCheckRow,
    LayerEvidenceRecord,
    RunRow,
    StoredVerdict,
)
from .reasons import reason_description
from .storage import SqliteRepository

MATURITY_SCORE = {
    Maturity.STABLE: 3,
    Maturity.VALIDATED: 2,
    Maturity.FAILING: 1,
    Maturity.REGRESSED: 1,
    Maturity.UNVALIDATED: 0,
    Maturity.DEPRECATED: 0,
}
MATURITY_COLOR = {
    Maturity.STABLE: "#2e7d32",
    Maturity.VALIDATED: "#66bb6a",
    Maturity.FAILING: "#c62828",
    Maturity.REGRESSED: "#c62828",
    Maturity.UNVALIDATED: "#9e9e9e",
    Maturity.DEPRECATED: "#616161",
}


class ReportError(RuntimeError):
    pass


@dataclass(frozen=True)
class ReportPaths:
    markdown: Path
    html: Path
    attack_layer: Path


def _esc(value: Any) -> str:
    text = "" if value is None else str(value)
    return html.escape(text, quote=True)


def _md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _fmt(dt: Any) -> str:
    if dt is None:
        return ""
    if hasattr(dt, "isoformat"):
        return dt.isoformat()
    return str(dt)


def _verdict_text(verdict: Verdict | None) -> str:
    return verdict.value if verdict else ""


class ReportGenerator:
    def __init__(
        self,
        repo: SqliteRepository,
        catalog: ContentCatalog,
        *,
        redact: Iterable[str] = (),
    ) -> None:
        self.repo = repo
        self.catalog = catalog
        self._redact = sorted({str(v) for v in redact if isinstance(v, str) and len(str(v)) >= 3}, key=len, reverse=True)

    # -- sanitisation ----------------------------------------------------------
    def sanitize(self, value: Any) -> str:
        text = "" if value is None else str(value)
        for secret in self._redact:
            text = text.replace(secret, "[REDACTED]")
        return text

    def sanitize_obj(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {self.sanitize(k): self.sanitize_obj(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.sanitize_obj(v) for v in value]
        if isinstance(value, str):
            return self.sanitize(value)
        return value

    # -- derived data ----------------------------------------------------------
    def maturity_by_detection(self) -> dict[str, Maturity]:
        out: dict[str, Maturity] = {}
        for detection_id, detection in sorted(self.catalog.detections.items()):
            records = self.repo.verdict_records(detection.id, detection.version)
            out[detection_id] = derive_maturity(
                detection_id=detection.id,
                detection_version=detection.version,
                status=detection.status,
                linked_scenarios=detection.linked_scenarios,
                records=records,
            )
        return out

    def attack_layer(self) -> dict[str, Any]:
        maturity = self.maturity_by_detection()
        merged: dict[tuple[str, str], dict[str, Any]] = {}
        for detection_id in sorted(self.catalog.detections):
            detection = self.catalog.detections[detection_id]
            mitre = detection.data.get("mitre") if isinstance(detection.data.get("mitre"), dict) else {}
            tactics = [str(t) for t in mitre.get("tactics") or []]
            if not tactics:
                tactics = ["unknown"]
            techniques = [t for t in mitre.get("techniques") or [] if isinstance(t, dict) and t.get("id")]
            current = maturity[detection_id]
            comment = (
                f"{detection.id} · maturity={current.value} · version={detection.version} "
                f"· status={detection.status}"
            )
            for technique in techniques:
                technique_id = str(technique["id"])
                for tactic in tactics:
                    key = (technique_id, tactic)
                    entry = merged.get(key)
                    if entry is None:
                        merged[key] = {
                            "techniqueID": technique_id,
                            "tactic": tactic,
                            "score": MATURITY_SCORE[current],
                            "color": MATURITY_COLOR[current],
                            "comment": comment,
                            "enabled": current is not Maturity.DEPRECATED,
                        }
                    else:
                        entry["score"] = max(entry["score"], MATURITY_SCORE[current])
                        entry["color"] = MATURITY_COLOR[current] if MATURITY_SCORE[current] >= entry["score"] else entry["color"]
                        entry["comment"] = entry["comment"] + "; " + comment
                        entry["enabled"] = entry["enabled"] or current is not Maturity.DEPRECATED
        return {
            "name": "HDV Detection Validation Coverage",
            "versions": {"attack": "20.1", "navigator": "5.1.0", "layer": "4.5"},
            "domain": "enterprise-attack",
            "description": "Coverage and evidence-derived maturity for HDV detections (offline report).",
            "techniques": [merged[key] for key in sorted(merged)],
            "gradient": {"colors": ["#9e9e9e", "#c62828", "#66bb6a", "#2e7d32"], "minValue": 0, "maxValue": 3},
            "legendItems": [
                {"label": m.value, "color": MATURITY_COLOR[m]} for m in Maturity
            ],
        }

    # -- file writing ----------------------------------------------------------
    def write_report(self, out_dir: Path | str, *, run_id: str | None = None) -> ReportPaths:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        layer = self.attack_layer()
        if run_id is not None:
            run = self.repo.get_run(run_id)
            if run is None:
                raise ReportError(f"unknown run '{run_id}'")
            runs = [run]
            stem = f"run-{run_id}"
        else:
            runs = self.repo.list_runs()
            stem = "report"
        layer_path = out / "attack-layer.json"
        layer_path.write_text(json.dumps(self.sanitize_obj(layer), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        markdown = self._render_markdown(runs, run_id)
        html_text = self._render_html(runs, run_id)
        md_path = out / f"{stem}.md"
        html_path = out / f"{stem}.html"
        md_path.write_text(markdown, encoding="utf-8")
        html_path.write_text(html_text, encoding="utf-8")
        return ReportPaths(markdown=md_path, html=html_path, attack_layer=layer_path)

    # -- shared data -----------------------------------------------------------
    def _run_bundle(self, run: RunRow) -> dict[str, Any]:
        return {
            "run": run,
            "executions": self.repo.get_executions(run.run_id),
            "verdicts": self.repo.get_verdicts(run_id=run.run_id),
            "evidence": self.repo.get_evidence(run.run_id),
            "incidents": self.repo.get_incident_checks(run_id=run.run_id),
        }

    # -- Markdown --------------------------------------------------------------
    def _render_markdown(self, runs: list[RunRow], selected_run_id: str | None) -> str:
        maturity = self.maturity_by_detection()
        lines: list[str] = ["# HDV validation report", ""]
        lines.append(f"Selected run: `{selected_run_id}`" if selected_run_id else "Scope: all runs")
        lines.append("")
        if not runs:
            lines.append("_No validation runs persisted._")
            lines.append("")
        for run in runs:
            b = self._run_bundle(run)
            lines.extend(self._markdown_run(b))
        lines.extend(["## Maturity derived from evidence", ""])
        lines.append("| Detection | Version | Status | Linked scenarios | Maturity |")
        lines.append("|---|---|---|---|---|")
        for detection_id, detection in sorted(self.catalog.detections.items()):
            lines.append(
                f"| `{_md_cell(detection.id)}` | {_md_cell(detection.version)} | {_md_cell(detection.status)} "
                f"| {_md_cell(', '.join(detection.linked_scenarios) or '-')} | **{maturity[detection_id].value}** |"
            )
        lines.extend(["", "## ATT&CK coverage", ""])
        layer = self.attack_layer()
        if not layer["techniques"]:
            lines.append("_No techniques found in detection content._")
        else:
            lines.append("| Technique | Tactic | Score |")
            lines.append("|---|---|---|")
            for tech in layer["techniques"]:
                lines.append(
                    f"| `{_md_cell(tech['techniqueID'])}` | {_md_cell(tech['tactic'])} | {tech['score']} |"
                )
        lines.append("")
        return self.sanitize("\n".join(lines))

    def _markdown_run(self, bundle: dict[str, Any]) -> list[str]:
        run: RunRow = bundle["run"]
        lines = [
            f"## Run `{run.run_id}` — {run.scenario_id}",
            "",
            f"- Status: **{run.status}**",
            f"- Overall verdict: **{_verdict_text(run.overall_verdict) or 'n/a'}**",
            f"- Primary reason: `{run.primary_reason_code or '-'}`"
            + (f" — {reason_description(run.primary_reason_code)}" if run.primary_reason_code else ""),
            f"- Marker: `{run.marker or '-'}`",
            f"- Operator: {run.operator or '-'}",
            f"- Approved: {run.approved}",
            f"- Started: {_fmt(run.started_at)}",
            f"- Finished: {_fmt(run.finished_at) or '-'}",
            f"- Cleanup: {run.cleanup_status or '-'}",
            f"- Lab state after run: {run.lab_state_after or '-'}",
            f"- Detail: {run.detail or '-'}",
            "",
        ]
        preflight = run.details.get("preflight") if isinstance(run.details, dict) else None
        if isinstance(preflight, list) and preflight:
            lines.append("### Pre-flight checks")
            lines.append("")
            lines.append("| Check | Result | Reason | Detail |")
            lines.append("|---|---|---|---|")
            for check in preflight:
                if not isinstance(check, dict):
                    continue
                lines.append(
                    f"| {_md_cell(check.get('name'))} | {'PASS' if check.get('ok') else 'FAIL'} "
                    f"| `{_md_cell(check.get('reason_code') or '-')}` | {_md_cell(check.get('detail'))} |"
                )
            lines.append("")

        executions: list[ExecutionRow] = bundle["executions"]
        if executions:
            lines.append("### Executions")
            lines.append("")
            lines.append("| # | Phase | Script | Status | Exit | Started (UTC) | Finished (UTC) |")
            lines.append("|---|---|---|---|---|---|---|")
            for ex in executions:
                lines.append(
                    f"| {ex.sequence} | {_md_cell(ex.phase)} | `{_md_cell(ex.script)}` | {_md_cell(ex.status)} "
                    f"| {'' if ex.exit_code is None else ex.exit_code} | {_md_cell(_fmt(ex.started_at))} "
                    f"| {_md_cell(_fmt(ex.finished_at))} |"
                )
            for ex in executions:
                if ex.arguments:
                    lines.append(f"- `{ex.phase}` args: `{_md_cell(' '.join(ex.arguments))}`")
                if ex.error:
                    lines.append(f"- `{ex.phase}` error: {_md_cell(ex.error)}")
            lines.append("")

        verdicts: list[StoredVerdict] = bundle["verdicts"]
        if verdicts:
            lines.append("### Verdicts")
            lines.append("")
            lines.append("| Detection | Version | Expected | Verdict | Reason | Evidence complete | Detail |")
            lines.append("|---|---|---|---|---|---|---|")
            for v in verdicts:
                lines.append(
                    f"| `{_md_cell(v.detection_id)}` | {_md_cell(v.detection_version)} | {_md_cell(v.expected_outcome)} "
                    f"| **{v.verdict.value}** | `{_md_cell(v.reason_code or '-')}` | {v.evidence_complete} "
                    f"| {_md_cell(v.detail)} |"
                )
            lines.append("")

        evidence: list[LayerEvidenceRecord] = bundle["evidence"]
        if evidence:
            lines.append("### Layer evidence")
            lines.append("")
            for ev in evidence:
                lines.append(
                    f"#### {ev.detection_id} {ev.layer} — matched={ev.matched} rows={ev.row_count} "
                    f"adapter={ev.adapter}"
                )
                lines.append("")
                lines.append(f"- Window: {_fmt(ev.window_start)} → {_fmt(ev.window_end)}")
                lines.append(f"- Detail: {ev.detail or '-'}")
                if ev.reason_code:
                    lines.append(f"- Reason: `{ev.reason_code}`")
                lines.append("")
                lines.append("~~~kql")
                lines.append(ev.query_text)
                lines.append("~~~")
                if ev.rows:
                    lines.append("")
                    lines.append("```json")
                    lines.append(json.dumps(self.sanitize_obj(ev.rows), indent=2, default=str, sort_keys=True))
                    lines.append("```")
                lines.append("")

        incidents: list[IncidentCheckRow] = bundle["incidents"]
        if incidents:
            lines.append("### Incident checks (separate from verdict)")
            lines.append("")
            lines.append("| Detection | Expected | Status | Reason | Alert | Incident | Detail |")
            lines.append("|---|---|---|---|---|---|---|")
            for inc in incidents:
                lines.append(
                    f"| `{_md_cell(inc.detection_id)}` | {inc.expected} | **{_md_cell(inc.status)}** "
                    f"| `{_md_cell(inc.reason_code or '-')}` | {_md_cell(inc.alert_id or '-')} "
                    f"| {_md_cell(inc.incident_id or '-')} | {_md_cell(inc.detail)} |"
                )
            lines.append("")
        return lines

    # -- HTML ------------------------------------------------------------------
    def _render_html(self, runs: list[RunRow], selected_run_id: str | None) -> str:
        maturity = self.maturity_by_detection()
        layer = self.attack_layer()
        parts: list[str] = [
            "<!DOCTYPE html>",
            '<html lang="en"><head><meta charset="utf-8">',
            "<title>HDV validation report</title>",
            "<style>"
            "body{font-family:system-ui,-apple-system,sans-serif;margin:2rem;line-height:1.45;color:#1f2937}"
            "table{border-collapse:collapse;width:100%;margin:0.75rem 0 1.5rem}"
            "th,td{border:1px solid #d1d5db;padding:0.4rem 0.55rem;text-align:left;vertical-align:top}"
            "th{background:#f3f4f6}code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:0.85rem}"
            "pre{background:#f9fafb;border:1px solid #e5e7eb;padding:0.75rem;overflow:auto;white-space:pre-wrap}"
            ".PASS{color:#166534;font-weight:600}.FAIL{color:#b91c1c;font-weight:600}"
            ".INCONCLUSIVE{color:#92400e;font-weight:600}.muted{color:#6b7280}"
            "</style></head><body>",
            "<h1>HDV validation report</h1>",
            f"<p class=\"muted\">Selected run: <code>{_esc(selected_run_id)}</code></p>"
            if selected_run_id
            else "<p class=\"muted\">Scope: all runs</p>",
        ]
        if not runs:
            parts.append("<p><em>No validation runs persisted.</em></p>")
        for run in runs:
            parts.extend(self._html_run(self._run_bundle(run)))

        parts.append("<h2>Maturity derived from evidence</h2>")
        parts.append("<table><thead><tr><th>Detection</th><th>Version</th><th>Status</th><th>Linked scenarios</th><th>Maturity</th></tr></thead><tbody>")
        for detection_id, detection in sorted(self.catalog.detections.items()):
            parts.append(
                "<tr>"
                f"<td><code>{_esc(detection.id)}</code></td><td>{_esc(detection.version)}</td>"
                f"<td>{_esc(detection.status)}</td><td>{_esc(', '.join(detection.linked_scenarios) or '-')}</td>"
                f"<td><strong>{_esc(maturity[detection_id].value)}</strong></td>"
                "</tr>"
            )
        parts.append("</tbody></table>")

        parts.append("<h2>ATT&amp;CK coverage</h2>")
        if layer["techniques"]:
            parts.append("<table><thead><tr><th>Technique</th><th>Tactic</th><th>Score</th><th>Comment</th></tr></thead><tbody>")
            for tech in layer["techniques"]:
                parts.append(
                    "<tr>"
                    f"<td><code>{_esc(tech['techniqueID'])}</code></td><td>{_esc(tech['tactic'])}</td>"
                    f"<td>{tech['score']}</td><td>{_esc(tech['comment'])}</td>"
                    "</tr>"
                )
            parts.append("</tbody></table>")
        else:
            parts.append("<p><em>No techniques found in detection content.</em></p>")
        parts.extend(["</body></html>", ""])
        return self.sanitize("\n".join(parts))

    def _verdict_class(self, value: Any) -> str:
        text = _verdict_text(value) if isinstance(value, Verdict) else str(value or "")
        return text if text in ("PASS", "FAIL", "INCONCLUSIVE") else ""

    def _html_run(self, bundle: dict[str, Any]) -> list[str]:
        run: RunRow = bundle["run"]
        parts = [
            f"<h2>Run <code>{_esc(run.run_id)}</code> — {_esc(run.scenario_id)}</h2>",
            "<ul>",
            f"<li>Status: <strong>{_esc(run.status)}</strong></li>",
            f"<li>Overall verdict: <strong class=\"{self._verdict_class(run.overall_verdict)}\">{_esc(_verdict_text(run.overall_verdict) or 'n/a')}</strong></li>",
            f"<li>Primary reason: <code>{_esc(run.primary_reason_code or '-')}</code> {_esc(reason_description(run.primary_reason_code))}</li>",
            f"<li>Marker: <code>{_esc(run.marker or '-')}</code></li>",
            f"<li>Operator: {_esc(run.operator or '-')}; Approved: {_esc(run.approved)}</li>",
            f"<li>Started: {_esc(_fmt(run.started_at))}; Finished: {_esc(_fmt(run.finished_at) or '-')}</li>",
            f"<li>Cleanup: {_esc(run.cleanup_status or '-')}; Lab state after run: {_esc(run.lab_state_after or '-')}</li>",
            f"<li>Detail: {_esc(run.detail or '-')}</li>",
            "</ul>",
        ]
        preflight = run.details.get("preflight") if isinstance(run.details, dict) else None
        if isinstance(preflight, list) and preflight:
            parts.append("<h3>Pre-flight checks</h3><table><thead><tr><th>Check</th><th>Result</th><th>Reason</th><th>Detail</th></tr></thead><tbody>")
            for check in preflight:
                if not isinstance(check, dict):
                    continue
                parts.append(
                    "<tr>"
                    f"<td>{_esc(check.get('name'))}</td>"
                    f"<td class=\"{'PASS' if check.get('ok') else 'FAIL'}\">{'PASS' if check.get('ok') else 'FAIL'}</td>"
                    f"<td><code>{_esc(check.get('reason_code') or '-')}</code></td>"
                    f"<td>{_esc(check.get('detail'))}</td>"
                    "</tr>"
                )
            parts.append("</tbody></table>")

        executions: list[ExecutionRow] = bundle["executions"]
        if executions:
            parts.append("<h3>Executions</h3><table><thead><tr><th>#</th><th>Phase</th><th>Script</th><th>Status</th><th>Exit</th><th>Started</th><th>Finished</th><th>Args / error</th></tr></thead><tbody>")
            for ex in executions:
                extra = " ".join(ex.arguments)
                if ex.error:
                    extra = (extra + " | " if extra else "") + ex.error
                parts.append(
                    "<tr>"
                    f"<td>{ex.sequence}</td><td>{_esc(ex.phase)}</td><td><code>{_esc(ex.script)}</code></td>"
                    f"<td>{_esc(ex.status)}</td><td>{'' if ex.exit_code is None else _esc(ex.exit_code)}</td>"
                    f"<td>{_esc(_fmt(ex.started_at))}</td><td>{_esc(_fmt(ex.finished_at))}</td>"
                    f"<td>{_esc(extra)}</td>"
                    "</tr>"
                )
            parts.append("</tbody></table>")

        verdicts: list[StoredVerdict] = bundle["verdicts"]
        if verdicts:
            parts.append("<h3>Verdicts</h3><table><thead><tr><th>Detection</th><th>Version</th><th>Expected</th><th>Verdict</th><th>Reason</th><th>Evidence complete</th><th>Detail</th></tr></thead><tbody>")
            for v in verdicts:
                parts.append(
                    "<tr>"
                    f"<td><code>{_esc(v.detection_id)}</code></td><td>{_esc(v.detection_version)}</td>"
                    f"<td>{_esc(v.expected_outcome)}</td>"
                    f"<td class=\"{self._verdict_class(v.verdict)}\">{_esc(v.verdict.value)}</td>"
                    f"<td><code>{_esc(v.reason_code or '-')}</code></td><td>{_esc(v.evidence_complete)}</td>"
                    f"<td>{_esc(v.detail)}</td>"
                    "</tr>"
                )
            parts.append("</tbody></table>")

        evidence: list[LayerEvidenceRecord] = bundle["evidence"]
        if evidence:
            parts.append("<h3>Layer evidence</h3>")
            for ev in evidence:
                parts.append(
                    f"<h4>{_esc(ev.detection_id)} {_esc(ev.layer)} — matched={_esc(ev.matched)} "
                    f"rows={ev.row_count} adapter={_esc(ev.adapter)}</h4>"
                    f"<p class=\"muted\">Window: {_esc(_fmt(ev.window_start))} → {_esc(_fmt(ev.window_end))}; "
                    f"{_esc(ev.detail or '-')}"
                    + (f"; reason <code>{_esc(ev.reason_code)}</code>" if ev.reason_code else "")
                    + "</p>"
                    f"<pre>{_esc(ev.query_text)}</pre>"
                )
                if ev.rows:
                    parts.append(
                        "<pre>"
                        + _esc(json.dumps(self.sanitize_obj(ev.rows), indent=2, default=str, sort_keys=True))
                        + "</pre>"
                    )

        incidents: list[IncidentCheckRow] = bundle["incidents"]
        if incidents:
            parts.append("<h3>Incident checks (separate from verdict)</h3><table><thead><tr><th>Detection</th><th>Expected</th><th>Status</th><th>Reason</th><th>Alert</th><th>Incident</th><th>Detail</th></tr></thead><tbody>")
            for inc in incidents:
                parts.append(
                    "<tr>"
                    f"<td><code>{_esc(inc.detection_id)}</code></td><td>{_esc(inc.expected)}</td>"
                    f"<td class=\"{self._verdict_class(inc.status)}\">{_esc(inc.status)}</td>"
                    f"<td><code>{_esc(inc.reason_code or '-')}</code></td>"
                    f"<td>{_esc(inc.alert_id or '-')}</td><td>{_esc(inc.incident_id or '-')}</td>"
                    f"<td>{_esc(inc.detail)}</td>"
                    "</tr>"
                )
            parts.append("</tbody></table>")
        return parts
