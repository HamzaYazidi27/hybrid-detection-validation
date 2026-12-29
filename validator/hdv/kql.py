"""KQL builders for L1/L2/L3 evidence, freshness and incident checks.

Table and column names come from schema-validated content; values are still escaped so that
untrusted content cannot break out of a KQL string literal.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

TABLE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
COLUMN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def kql_string(value: str) -> str:
    if "\x00" in value:
        raise ValueError("NUL is not allowed in KQL literals")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _identifier(value: str, pattern: re.Pattern[str], label: str) -> str:
    if not isinstance(value, str) or not pattern.match(value):
        raise ValueError(f"unsafe KQL {label}: {value!r}")
    return value


def _dt(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    value = value.astimezone(timezone.utc)
    return f"datetime({value.isoformat().replace('+00:00', 'Z')})"


def l1_query(table: str, event_ids: list[int] | None, start: datetime, end: datetime) -> str:
    table = _identifier(table, TABLE_RE, "table")
    lines = [
        table,
        f"| where TimeGenerated between ({_dt(start)} .. {_dt(end)})",
    ]
    if event_ids:
        lines.append("| where EventID in (" + ", ".join(str(int(i)) for i in event_ids) + ")")
    return "\n".join(lines)


def latest_record_query(table: str) -> str:
    table = _identifier(table, TABLE_RE, "table")
    return f"{table}\n| summarize Latest = max(TimeGenerated)"


def alert_query(rule_id: str, start: datetime, end: datetime) -> str:
    rule_id = _identifier(rule_id, GUID_RE, "rule id")
    return "\n".join(
        [
            "SecurityAlert",
            f"| where TimeGenerated between ({_dt(start)} .. {_dt(end)})",
            f"| where AlertType =~ {kql_string(rule_id)} or AlertType endswith {kql_string('_' + rule_id)}",
        ]
    )


def incident_query(rule_id: str, alert_id: str | None, start: datetime, end: datetime) -> str:
    rule_id = _identifier(rule_id, GUID_RE, "rule id")
    lines = [
        "SecurityIncident",
        f"| where TimeGenerated between ({_dt(start)} .. {_dt(end)})",
        f"| where RelatedAnalyticRuleIds has {kql_string(rule_id)}",
    ]
    if alert_id:
        lines.append(f"| where AlertIds has {kql_string(alert_id)}")
    return "\n".join(lines)


def ingestion_cap_query() -> str:
    return "\n".join(
        [
            "Operation",
            "| where TimeGenerated > ago(1h)",
            '| where OperationCategory =~ "Ingestion"',
            '| where OperationStatus =~ "Error"',
            '| where Detail has_any ("cap", "quota")',
            "| summarize CapEvents = count()",
        ]
    )
