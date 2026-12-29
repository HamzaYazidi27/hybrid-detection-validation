"""Load detection/scenario YAML and resolve scenario <-> detection pairs for the engine."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterable

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DURATION_RE = re.compile(
    r"^P(?=\d|T\d)(?:(?P<days>\d+)D)?(?:T(?=\d)(?:(?P<hours>\d+)H)?(?:(?P<minutes>\d+)M)?(?:(?P<seconds>\d+)S)?)?$"
)


class ContentLoadError(RuntimeError):
    """Raised when content cannot be loaded safely."""


class PlanError(RuntimeError):
    """Raised when a scenario/detection pair is not eligible for the lab."""


@dataclass(frozen=True)
class DetectionDoc:
    id: str
    version: str
    status: str
    path: Path
    data: dict[str, Any]

    @property
    def sentinel_rule_id(self) -> str:
        return str((self.data.get("rule") or {}).get("sentinel_rule_id", ""))

    @property
    def linked_scenarios(self) -> list[str]:
        return list((self.data.get("validation") or {}).get("scenarios") or [])

    @property
    def required_tables(self) -> list[str]:
        return [str(s["table"]) for s in self.data.get("data_sources") or [] if isinstance(s, dict) and s.get("table")]

    @property
    def licensing_gates(self) -> list[str]:
        return list((self.data.get("prerequisites") or {}).get("licensing_gates") or [])


@dataclass(frozen=True)
class ScenarioDoc:
    id: str
    version: str
    status: str
    path: Path
    data: dict[str, Any]

    @property
    def expected_detections(self) -> list[dict[str, Any]]:
        return [d for d in self.data.get("expected_detections") or [] if isinstance(d, dict)]

    @property
    def expected_tables(self) -> list[str]:
        return [str(t["table"]) for t in self.data.get("expected_telemetry") or [] if isinstance(t, dict) and t.get("table")]

    @property
    def requires_manual_approval(self) -> bool:
        return bool((self.data.get("safety") or {}).get("requires_manual_approval") is True)

    @property
    def cleanup_required(self) -> bool:
        return bool((self.data.get("cleanup") or {}).get("required"))


@dataclass
class ContentCatalog:
    detections: dict[str, DetectionDoc]
    scenarios: dict[str, ScenarioDoc]
    root: Path = REPO_ROOT

    def scenario(self, scenario_id: str) -> ScenarioDoc:
        try:
            return self.scenarios[scenario_id]
        except KeyError:
            raise PlanError(f"unknown scenario '{scenario_id}'") from None

    def detection(self, detection_id: str) -> DetectionDoc:
        try:
            return self.detections[detection_id]
        except KeyError:
            raise PlanError(f"unknown detection '{detection_id}'") from None

    def pairs_for(self, scenario_id: str | None = None) -> list[tuple[ScenarioDoc, list[tuple[DetectionDoc, dict[str, Any]]]]]:
        """Return scenario -> [(detection, expected_detection entry)] with lab-only checks."""
        if scenario_id is not None:
            scenario = self.scenario(scenario_id)
            _require_lab_scenario(scenario)
            return [(scenario, _resolve_expected(scenario, self))]
        result = []
        for scenario in sorted(self.scenarios.values(), key=lambda s: s.id):
            _require_lab_scenario(scenario)
            result.append((scenario, _resolve_expected(scenario, self)))
        return result


def parse_duration(value: str) -> timedelta:
    match = DURATION_RE.match(value or "")
    if not match:
        raise ValueError(f"invalid ISO 8601 duration {value!r}")
    parts = {k: int(v) if v else 0 for k, v in match.groupdict().items()}
    return timedelta(**parts)


def _load_folder(folder: Path) -> list[tuple[Path, dict[str, Any]]]:
    if not folder.is_dir():
        return []
    loaded = []
    for path in sorted(folder.rglob("*.yml")) + sorted(folder.rglob("*.yaml")):
        relative = path.relative_to(folder)
        if "scripts" in relative.parts:
            continue
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ContentLoadError(f"cannot load {path}: {exc}") from None
        if not isinstance(data, dict) or not isinstance(data.get("id"), str):
            raise ContentLoadError(f"{path}: expected a mapping with a string id")
        loaded.append((path, data))
    return loaded


def load_catalog(root: Path = REPO_ROOT) -> ContentCatalog:
    root = Path(root)
    detections: dict[str, DetectionDoc] = {}
    scenarios: dict[str, ScenarioDoc] = {}
    for path, data in _load_folder(root / "detections"):
        doc_id = data["id"]
        if doc_id in detections:
            raise ContentLoadError(f"duplicate detection id '{doc_id}'")
        detections[doc_id] = DetectionDoc(
            id=doc_id,
            version=str(data.get("version", "")),
            status=str(data.get("status", "")),
            path=path,
            data=data,
        )
    for path, data in _load_folder(root / "scenarios"):
        doc_id = data["id"]
        if doc_id in scenarios:
            raise ContentLoadError(f"duplicate scenario id '{doc_id}'")
        scenarios[doc_id] = ScenarioDoc(
            id=doc_id,
            version=str(data.get("version", "")),
            status=str(data.get("status", "")),
            path=path,
            data=data,
        )
    return ContentCatalog(detections=detections, scenarios=scenarios, root=root)


def _require_lab_scenario(scenario: ScenarioDoc) -> None:
    environments = (scenario.data.get("safety") or {}).get("allowed_environments") or []
    if environments != ["lab"]:
        raise PlanError(f"{scenario.id}: only allowed_environments: [lab] can be planned")


def _resolve_expected(scenario: ScenarioDoc, catalog: ContentCatalog) -> list[tuple[DetectionDoc, dict[str, Any]]]:
    resolved = []
    for expected in scenario.expected_detections:
        detection_id = expected.get("detection_id")
        if not isinstance(detection_id, str):
            raise PlanError(f"{scenario.id}: expected_detections entry without detection_id")
        detection = catalog.detections.get(detection_id)
        if detection is None:
            raise PlanError(f"{scenario.id}: references unknown detection '{detection_id}'")
        if scenario.id not in detection.linked_scenarios:
            raise PlanError(
                f"{scenario.id}: detection {detection_id} does not list this scenario in validation.scenarios"
            )
        placement = (scenario.data.get("run_marker") or {}).get("placement")
        strategy = ((detection.data.get("validation") or {}).get("correlation") or {}).get("strategy")
        if strategy == "run_marker" and placement == "none":
            raise PlanError(f"{scenario.id}: run_marker correlation is impossible with run_marker.placement=none")
        resolved.append((detection, expected))
    if not resolved:
        raise PlanError(f"{scenario.id}: no expected_detections to validate")
    return resolved


def detection_timeout(scenario: ScenarioDoc, detection: DetectionDoc, expected: dict[str, Any]) -> timedelta:
    if expected.get("timeout"):
        return parse_duration(str(expected["timeout"]))
    return parse_duration(str((detection.data.get("validation") or {}).get("timeout", "PT30M")))


def scenario_executor(scenario: ScenarioDoc) -> dict[str, Any]:
    executor = scenario.data.get("executor") or {}
    if not isinstance(executor, dict):
        raise PlanError(f"{scenario.id}: missing executor")
    return executor


def cleanup_executor(scenario: ScenarioDoc) -> dict[str, Any] | None:
    cleanup = scenario.data.get("cleanup") or {}
    if cleanup.get("required") is True:
        executor = cleanup.get("executor")
        if not isinstance(executor, dict):
            raise PlanError(f"{scenario.id}: cleanup.required is true but cleanup.executor is missing")
        return executor
    return None


def render_marker(scenario: ScenarioDoc, run_id: str) -> str:
    marker = scenario.data.get("run_marker") or {}
    template = marker.get("template") or "HDV-{run_id}"
    rendered = str(template).replace("{run_id}", run_id)
    if not rendered.startswith("HDV-") or not re.fullmatch(r"HDV-[A-Za-z0-9_.-]+", rendered):
        raise PlanError(f"{scenario.id}: rendered marker is unsafe: {rendered!r}")
    return rendered


def input_names(scenario: ScenarioDoc) -> Iterable[str]:
    return sorted((scenario.data.get("inputs") or {}).keys())
