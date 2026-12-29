"""Interfaces shared by pre-flight, evaluation and the alert/telemetry adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol


class AdapterError(RuntimeError):
    """Any telemetry, alert, incident or rule-source API failure (incl. throttling)."""


@dataclass(frozen=True)
class RuleState:
    rule_id: str
    enabled: bool
    display_name: str | None = None
    severity: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class QueryResult:
    rows: list[dict[str, Any]]
    query: str
    adapter: str
    raw: dict[str, Any] | None = None


class TelemetrySource(Protocol):
    adapter_name: str

    def query(self, kql: str, start: datetime, end: datetime) -> QueryResult: ...
    def latest_record(self, table: str) -> datetime | None: ...
    def ingestion_capped(self) -> bool: ...


class AlertSource(Protocol):
    adapter_name: str

    def alerts(self, rule_id: str, start: datetime, end: datetime) -> list[dict[str, Any]]: ...


class IncidentSource(Protocol):
    adapter_name: str

    def incidents(
        self, rule_id: str, alert_id: str | None, start: datetime, end: datetime
    ) -> list[dict[str, Any]]: ...


class RuleSource(Protocol):
    adapter_name: str

    def get_rule(self, rule_id: str) -> RuleState | None: ...


class EnvironmentSource(Protocol):
    adapter_name: str

    def observed_tenant_id(self) -> str: ...
    def observed_ad_domain(self) -> str: ...
