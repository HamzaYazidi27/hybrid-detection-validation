"""Portal-independent adapters for Log Analytics and Sentinel ARM.

Transport is injected (Protocol `JsonTransport`): tests replay recorded-format API payloads
without any network access; the live transport uses urllib with a bearer token provider that
is never persisted or logged.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Protocol

from .executors import Clock, SystemClock
from .interfaces import AdapterError, QueryResult, RuleState
from .kql import (
    alert_query,
    incident_query,
    ingestion_cap_query,
    latest_record_query,
)

SENTINEL_API_VERSION = "2024-09-01"
DEFAULT_TIMEOUT_SECONDS = 30


class AdapterHttpError(AdapterError):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(f"HTTP {status_code}: {message}")
        self.status_code = status_code


class JsonTransport(Protocol):
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...


class UrllibJsonTransport:
    def __init__(
        self,
        token_provider: Callable[[], str],
        *,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self.token_provider = token_provider
        self.timeout = timeout

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        data = None
        request_headers = {"Accept": "application/json"}
        if headers:
            request_headers.update(headers)
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")
        try:
            token = self.token_provider()
        except Exception as exc:  # noqa: BLE001
            raise AdapterError(f"token provider failed: {type(exc).__name__}") from None
        if not isinstance(token, str) or not token:
            raise AdapterError("empty access token")
        request_headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, data=data, headers=request_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                payload = response.read(4 * 1024 * 1024)
                status = response.status
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read(2048).decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                pass
            raise AdapterHttpError(exc.code, f"{exc.reason}; {body[:300]}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise AdapterError(f"transport error: {exc}") from None
        if status != 200:
            raise AdapterHttpError(status, "unexpected status")
        try:
            parsed = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AdapterError(f"invalid JSON response: {exc}") from None
        if not isinstance(parsed, dict):
            raise AdapterError("JSON response is not an object")
        return parsed


def _iso_z(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class LogAnalyticsClient:
    def __init__(
        self,
        workspace_id: str,
        transport: JsonTransport,
        *,
        endpoint: str = "https://api.loganalytics.io/v1/workspaces",
    ) -> None:
        if not isinstance(workspace_id, str) or not workspace_id.strip():
            raise AdapterError("workspace_id is required")
        self.workspace_id = workspace_id.strip()
        self.transport = transport
        self.endpoint = endpoint.rstrip("/")
        self.adapter_name = "log_analytics"

    def query(self, kql: str, start: datetime, end: datetime) -> QueryResult:
        if not isinstance(kql, str) or not kql.strip():
            raise AdapterError("KQL query is empty")
        url = f"{self.endpoint}/{urllib.parse.quote(self.workspace_id, safe='')}/query"
        body = {"query": kql, "timespan": f"{_iso_z(start)}/{_iso_z(end)}"}
        response = self.transport.request("POST", url, json_body=body)
        if "error" in response:
            raise AdapterError(f"Log Analytics error: {str(response['error'])[:300]}")
        tables = response.get("tables")
        if not isinstance(tables, list) or not tables:
            raise AdapterError("Log Analytics response has no tables")
        table = next((t for t in tables if isinstance(t, dict) and t.get("name") == "PrimaryResult"), tables[0])
        if not isinstance(table, dict):
            raise AdapterError("Log Analytics table is malformed")
        columns = table.get("columns")
        rows = table.get("rows")
        if not isinstance(columns, list) or not isinstance(rows, list):
            raise AdapterError("Log Analytics table missing columns/rows")
        names: list[str] = []
        for column in columns:
            if not isinstance(column, dict) or not isinstance(column.get("name"), str):
                raise AdapterError("Log Analytics column is malformed")
            names.append(column["name"])
        out: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, list) or len(row) != len(names):
                raise AdapterError("Log Analytics row does not match columns")
            out.append(dict(zip(names, row)))
        return QueryResult(rows=out, query=kql, adapter=self.adapter_name, raw=response)


class LogAnalyticsTelemetrySource:
    adapter_name = "log_analytics"

    def __init__(self, client: LogAnalyticsClient, clock: Clock | None = None) -> None:
        self.client = client
        self.clock = clock or SystemClock()

    def query(self, kql: str, start: datetime, end: datetime) -> QueryResult:
        return self.client.query(kql, start, end)

    def latest_record(self, table: str) -> datetime | None:
        now = self.clock.now()
        result = self.client.query(latest_record_query(table), now - timedelta(days=30), now + timedelta(minutes=1))
        if not result.rows:
            return None
        row = result.rows[0]
        value = row.get("Latest")
        if value is None and row:
            value = next(iter(row.values()))
        if value is None:
            return None
        parsed = _parse_utc(value)
        if parsed is None:
            raise AdapterError(f"malformed Latest timestamp for table {table!r}")
        return parsed

    def ingestion_capped(self) -> bool:
        now = self.clock.now()
        result = self.client.query(ingestion_cap_query(), now - timedelta(hours=1), now + timedelta(minutes=1))
        if not result.rows:
            return False
        row = result.rows[0]
        value = row.get("CapEvents")
        if value is None and row:
            value = next(iter(row.values()))
        try:
            return int(value or 0) > 0
        except (TypeError, ValueError):
            raise AdapterError("malformed CapEvents value") from None


def _decode_dynamic_list(value: Any) -> Any:
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
        except (TypeError, ValueError):
            return value
        if isinstance(decoded, list):
            return [str(entry) for entry in decoded if entry is not None]
    return value


class LogAnalyticsAlertSource:
    adapter_name = "log_analytics_alerts"

    def __init__(self, client: LogAnalyticsClient) -> None:
        self.client = client

    def alerts(self, rule_id: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        result = self.client.query(alert_query(rule_id, start, end), start, end)
        return result.rows

    def incidents(
        self, rule_id: str, alert_id: str | None, start: datetime, end: datetime
    ) -> list[dict[str, Any]]:
        result = self.client.query(incident_query(rule_id, alert_id, start, end), start, end)
        rows: list[dict[str, Any]] = []
        for row in result.rows:
            item = dict(row)
            for key in ("AlertIds", "RelatedAnalyticRuleIds"):
                if key in item:
                    item[key] = _decode_dynamic_list(item[key])
            rows.append(item)
        return rows


def _arm_workspace_url(subscription_id: str, resource_group: str, workspace_name: str) -> str:
    parts = [subscription_id, resource_group, workspace_name]
    if any(not isinstance(p, str) or not p.strip() for p in parts):
        raise AdapterError("subscription_id, resource_group and workspace_name are required")
    return (
        "https://management.azure.com/subscriptions/"
        + urllib.parse.quote(subscription_id.strip(), safe="")
        + "/resourceGroups/"
        + urllib.parse.quote(resource_group.strip(), safe="")
        + "/providers/Microsoft.OperationalInsights/workspaces/"
        + urllib.parse.quote(workspace_name.strip(), safe="")
    )


class _SentinelArmBase:
    adapter_name = "sentinel_arm"

    def __init__(
        self,
        transport: JsonTransport,
        *,
        subscription_id: str,
        resource_group: str,
        workspace_name: str,
        api_version: str = SENTINEL_API_VERSION,
    ) -> None:
        self.transport = transport
        self.subscription_id = subscription_id
        self.resource_group = resource_group
        self.workspace_name = workspace_name
        self.api_version = api_version

    def _workspace_url(self) -> str:
        return _arm_workspace_url(self.subscription_id, self.resource_group, self.workspace_name)


class SentinelArmRuleSource(_SentinelArmBase):
    def get_rule(self, rule_id: str) -> RuleState | None:
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise AdapterError("rule_id is required")
        url = (
            self._workspace_url()
            + "/providers/Microsoft.SecurityInsights/alertRules/"
            + urllib.parse.quote(rule_id.strip(), safe="")
            + f"?api-version={self.api_version}"
        )
        try:
            response = self.transport.request("GET", url)
        except AdapterHttpError as exc:
            if exc.status_code == 404:
                return None
            raise
        properties = response.get("properties")
        if not isinstance(properties, dict) or "enabled" not in properties:
            raise AdapterError("Sentinel rule response missing properties.enabled")
        return RuleState(
            rule_id=rule_id.strip(),
            enabled=bool(properties.get("enabled")),
            display_name=properties.get("displayName"),
            severity=properties.get("severity"),
            raw=response,
        )


def _flatten_incident(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise AdapterError("incident item is not an object")
    properties = item.get("properties") if isinstance(item.get("properties"), dict) else {}
    alert_ids: list[str] = []
    for candidate in (
        properties.get("alertIds"),
        (properties.get("additionalData") or {}).get("alertIds") if isinstance(properties.get("additionalData"), dict) else None,
    ):
        if isinstance(candidate, list):
            alert_ids.extend(str(a) for a in candidate if a)
    alerts = properties.get("alerts")
    if isinstance(alerts, list):
        for alert in alerts:
            if isinstance(alert, dict):
                for key in ("alertId", "systemAlertId", "id"):
                    if alert.get(key):
                        alert_ids.append(str(alert[key]))
            elif isinstance(alert, str):
                alert_ids.append(alert)
    rule_ids = properties.get("relatedAnalyticRuleIds")
    if not isinstance(rule_ids, list):
        rule_ids = []
    normalized_rule_ids = []
    for rule in rule_ids:
        text = str(rule)
        normalized_rule_ids.append(text.rsplit("/", 1)[-1])
    return {
        "IncidentId": item.get("name") or properties.get("incidentNumber") or "",
        "IncidentNumber": properties.get("incidentNumber"),
        "Title": properties.get("title") or "",
        "Severity": properties.get("severity"),
        "Status": properties.get("status"),
        "CreatedTime": properties.get("createdTimeUtc"),
        "LastModifiedTime": properties.get("lastModifiedTimeUtc"),
        "RelatedAnalyticRuleIds": normalized_rule_ids,
        "AlertIds": sorted(set(alert_ids)),
        "raw": item,
    }


class SentinelArmIncidentSource(_SentinelArmBase):
    adapter_name = "sentinel_incidents"

    def _get_json(self, url: str) -> dict[str, Any]:
        try:
            return self.transport.request("GET", url)
        except AdapterError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise AdapterError(f"{type(exc).__name__}: {exc}") from None

    def incidents(
        self, rule_id: str, alert_id: str | None, start: datetime, end: datetime
    ) -> list[dict[str, Any]]:
        url: str | None = (
            self._workspace_url()
            + f"/providers/Microsoft.SecurityInsights/incidents?api-version={self.api_version}"
        )
        rows: list[dict[str, Any]] = []
        pages = 0
        while url:
            pages += 1
            if pages > 10:
                raise AdapterError("incident pagination exceeded 10 pages")
            response = self._get_json(url)
            values = response.get("value")
            if not isinstance(values, list):
                raise AdapterError("Sentinel incidents response missing value[]")
            for item in values:
                row = _flatten_incident(item)
                if rule_id and rule_id.lower() not in {r.lower() for r in row["RelatedAnalyticRuleIds"]}:
                    continue
                if alert_id and alert_id.lower() not in {a.lower() for a in row["AlertIds"]}:
                    continue
                created = _parse_utc(row.get("CreatedTime"))
                modified = _parse_utc(row.get("LastModifiedTime"))
                if created is None and modified is None:
                    rows.append(row)
                    continue
                reference = modified or created
                if reference is not None and (reference < start or reference > end + timedelta(minutes=1)):
                    # keep rows whose created time is inside the window even if modified later
                    if created is not None and start <= created <= end + timedelta(minutes=1):
                        rows.append(row)
                    continue
                rows.append(row)
            next_link = response.get("@odata.nextLink")
            url = next_link if isinstance(next_link, str) and next_link else None
        return rows


class LogAnalyticsSentinelPlatform:
    """Composite platform used by the CLI/runtime (all calls through injected transports)."""

    adapter_name = "log_analytics_sentinel"

    def __init__(
        self,
        *,
        log_analytics: LogAnalyticsClient,
        arm_transport: JsonTransport,
        subscription_id: str,
        resource_group: str,
        workspace_name: str,
        observed_tenant_id: str,
        observed_ad_domain: str,
        clock: Clock | None = None,
    ) -> None:
        self.clock = clock or SystemClock()
        self.telemetry = LogAnalyticsTelemetrySource(log_analytics, self.clock)
        self.alert_source = LogAnalyticsAlertSource(log_analytics)
        self.rule_source = SentinelArmRuleSource(
            arm_transport,
            subscription_id=subscription_id,
            resource_group=resource_group,
            workspace_name=workspace_name,
        )
        self.incident_source = self.alert_source
        self._observed_tenant_id = observed_tenant_id
        self._observed_ad_domain = observed_ad_domain

    def observed_tenant_id(self) -> str:
        return self._observed_tenant_id

    def observed_ad_domain(self) -> str:
        return self._observed_ad_domain

    def redaction_values(self) -> list[str]:
        values = (
            self.telemetry.client.workspace_id,
            self.rule_source.subscription_id,
            self._observed_tenant_id,
        )
        return [value for value in values if isinstance(value, str) and value]

    def query(self, kql: str, start: datetime, end: datetime) -> QueryResult:
        return self.telemetry.query(kql, start, end)

    def latest_record(self, table: str) -> datetime | None:
        return self.telemetry.latest_record(table)

    def ingestion_capped(self) -> bool:
        return self.telemetry.ingestion_capped()

    def get_rule(self, rule_id: str) -> RuleState | None:
        return self.rule_source.get_rule(rule_id)

    def alerts(self, rule_id: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
        return self.alert_source.alerts(rule_id, start, end)

    def incidents(
        self, rule_id: str, alert_id: str | None, start: datetime, end: datetime
    ) -> list[dict[str, Any]]:
        return self.incident_source.incidents(rule_id, alert_id, start, end)
