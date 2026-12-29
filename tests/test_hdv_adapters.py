from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from hdv.adapters import (
    AdapterHttpError,
    LogAnalyticsAlertSource,
    LogAnalyticsClient,
    LogAnalyticsSentinelPlatform,
    LogAnalyticsTelemetrySource,
    SentinelArmIncidentSource,
    SentinelArmRuleSource,
    UrllibJsonTransport,
)
from hdv.evaluation import incident_contains_alert
from hdv.interfaces import AdapterError

from hdv_support import DEFAULT_NOW, FakeClock, load_recorded

RULE_ID = "e1393a86-fd07-44aa-b89a-2b6b0cbb4dd7"


class ScriptedTransport:
    def __init__(self, handler):
        self.handler = handler
        self.requests: list[dict] = []

    def request(self, method, url, *, headers=None, json_body=None):
        record = {"method": method, "url": url, "headers": headers, "json_body": json_body}
        self.requests.append(record)
        result = self.handler(method, url, json_body, record)
        if isinstance(result, Exception):
            raise result
        return deepcopy(result)


def _start():
    return DEFAULT_NOW - timedelta(minutes=5)


def _end():
    return DEFAULT_NOW + timedelta(minutes=5)


def test_log_analytics_alert_source_uses_recorded_response():
    transport = ScriptedTransport(lambda method, url, body, rec: load_recorded("log_analytics_alerts.json"))
    client = LogAnalyticsClient("workspace-test", transport)
    source = LogAnalyticsAlertSource(client)
    rows = source.alerts(RULE_ID, _start(), _end())
    assert len(rows) == 1
    assert rows[0]["SystemAlertId"] == "alert-123"
    assert rows[0]["AlertType"].endswith(RULE_ID)
    request = transport.requests[0]
    assert request["method"] == "POST"
    assert request["url"].endswith("/workspaces/workspace-test/query")
    query = request["json_body"]["query"]
    assert "SecurityAlert" in query
    assert "AlertType" in query and RULE_ID in query
    assert "AlertRuleId" not in query
    assert request["json_body"]["timespan"].startswith("2026-12-28T09:55:00Z/")


def test_log_analytics_incident_source_uses_recorded_response():
    transport = ScriptedTransport(lambda method, url, body, rec: load_recorded("log_analytics_incidents.json"))
    client = LogAnalyticsClient("workspace-test", transport)
    source = LogAnalyticsAlertSource(client)
    rows = source.incidents(RULE_ID, "alert-123", _start(), _end())
    assert rows[0]["IncidentNumber"] == 7
    assert rows[0]["AlertIds"] == ["alert-123"]
    assert rows[0]["RelatedAnalyticRuleIds"] == [RULE_ID]
    query = transport.requests[0]["json_body"]["query"]
    assert "SecurityIncident" in query
    assert "RelatedAnalyticRuleIds has" in query
    assert "AlertIds has" in query
    assert incident_contains_alert(rows[0], "alert-123")
    assert not incident_contains_alert(rows[0], "alert-other")


def test_log_analytics_telemetry_latest_and_ingestion_cap_recorded():
    clock = FakeClock()

    def handler(method, url, body, rec):
        if "summarize Latest" in body["query"]:
            return load_recorded("log_analytics_latest.json")
        if "CapEvents" in body["query"]:
            return load_recorded("log_analytics_ingestion_cap.json")
        return {"tables": []}

    transport = ScriptedTransport(handler)
    telemetry = LogAnalyticsTelemetrySource(LogAnalyticsClient("workspace-test", transport), clock)
    latest = telemetry.latest_record("Event")
    assert latest == datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)
    assert telemetry.ingestion_capped() is False


@pytest.mark.parametrize(
    "payload",
    [
        {"tables": []},
        {"tables": [{"name": "PrimaryResult", "columns": [{"name": "x"}], "rows": [["a", "b"]]}]},
        {"tables": "nope"},
        {"error": {"code": "BadArgument", "message": "bad query"}},
    ],
)
def test_log_analytics_malformed_responses_fail_closed(payload):
    transport = ScriptedTransport(lambda method, url, body, rec: payload)
    client = LogAnalyticsClient("workspace-test", transport)
    with pytest.raises(AdapterError):
        client.query("SecurityAlert", _start(), _end())


def test_log_analytics_malformed_latest_and_cap_fail_closed():
    clock = FakeClock()
    transport = ScriptedTransport(
        lambda method, url, body, rec: {
            "tables": [{"name": "PrimaryResult", "columns": [{"name": "Latest"}], "rows": [["not-a-date"]]}]
        }
    )
    telemetry = LogAnalyticsTelemetrySource(LogAnalyticsClient("workspace-test", transport), clock)
    with pytest.raises(AdapterError):
        telemetry.latest_record("Event")
    transport2 = ScriptedTransport(
        lambda method, url, body, rec: {
            "tables": [{"name": "PrimaryResult", "columns": [{"name": "CapEvents"}], "rows": [["x"]]}]
        }
    )
    telemetry2 = LogAnalyticsTelemetrySource(LogAnalyticsClient("workspace-test", transport2), clock)
    with pytest.raises(AdapterError):
        telemetry2.ingestion_capped()


def test_sentinel_rule_enabled_disabled_missing_and_malformed():
    enabled = ScriptedTransport(lambda *a: load_recorded("sentinel_rule_enabled.json"))
    rule = SentinelArmRuleSource(
        enabled, subscription_id="sub", resource_group="rg-lab", workspace_name="law-lab"
    ).get_rule(RULE_ID)
    assert rule is not None and rule.enabled is True
    assert rule.display_name and "DET-AD-002" in rule.display_name
    url = enabled.requests[0]["url"]
    assert "/subscriptions/sub/resourceGroups/rg-lab/providers/Microsoft.OperationalInsights/workspaces/law-lab" in url
    assert f"/alertRules/{RULE_ID}" in url
    assert "api-version=" in url

    disabled = ScriptedTransport(lambda *a: load_recorded("sentinel_rule_disabled.json"))
    rule_disabled = SentinelArmRuleSource(
        disabled, subscription_id="sub", resource_group="rg-lab", workspace_name="law-lab"
    ).get_rule(RULE_ID)
    assert rule_disabled is not None and rule_disabled.enabled is False

    missing = ScriptedTransport(lambda *a: AdapterHttpError(404, "not found"))
    assert (
        SentinelArmRuleSource(
            missing, subscription_id="sub", resource_group="rg-lab", workspace_name="law-lab"
        ).get_rule(RULE_ID)
        is None
    )

    throttled = ScriptedTransport(lambda *a: AdapterHttpError(429, "throttled"))
    with pytest.raises(AdapterError):
        SentinelArmRuleSource(
            throttled, subscription_id="sub", resource_group="rg-lab", workspace_name="law-lab"
        ).get_rule(RULE_ID)

    malformed = ScriptedTransport(lambda *a: {"properties": {}})
    with pytest.raises(AdapterError):
        SentinelArmRuleSource(
            malformed, subscription_id="sub", resource_group="rg-lab", workspace_name="law-lab"
        ).get_rule(RULE_ID)


def test_sentinel_incident_source_recorded_filtering_and_contains_alert():
    transport = ScriptedTransport(lambda *a: load_recorded("sentinel_incidents.json"))
    source = SentinelArmIncidentSource(
        transport, subscription_id="sub", resource_group="rg-lab", workspace_name="law-lab"
    )
    rows = source.incidents(RULE_ID, "alert-123", _start(), _end())
    assert len(rows) == 1
    assert rows[0]["IncidentNumber"] == 42
    assert rows[0]["AlertIds"] == ["alert-123"]
    assert incident_contains_alert(rows[0], "alert-123")
    assert not incident_contains_alert(rows[0], "alert-other")
    assert "/providers/Microsoft.SecurityInsights/incidents" in transport.requests[0]["url"]
    # outside window is filtered out
    future_start = DEFAULT_NOW + timedelta(hours=2)
    assert source.incidents(RULE_ID, "alert-123", future_start, future_start + timedelta(minutes=5)) == []


def test_sentinel_incident_source_normalizes_resource_ids_and_filters_rule_and_alert():
    payload = {
        "value": [
            {
                "name": "incident-match",
                "properties": {
                    "incidentNumber": 7,
                    "title": "match",
                    "createdTimeUtc": "2026-12-28T10:06:00Z",
                    "lastModifiedTimeUtc": "2026-12-28T10:06:00Z",
                    "relatedAnalyticRuleIds": [
                        f"/subscriptions/sub/resourceGroups/rg-lab/providers/Microsoft.SecurityInsights/alertRules/{RULE_ID}"
                    ],
                    "alerts": [{"alertId": "alert-123"}],
                },
            },
            {
                "name": "incident-other-rule",
                "properties": {
                    "incidentNumber": 8,
                    "title": "other",
                    "createdTimeUtc": "2026-12-28T10:06:00Z",
                    "lastModifiedTimeUtc": "2026-12-28T10:06:00Z",
                    "relatedAnalyticRuleIds": [
                        "/subscriptions/sub/resourceGroups/rg-lab/providers/Microsoft.SecurityInsights/alertRules/00000000-0000-0000-0000-000000000000"
                    ],
                    "alerts": [{"alertId": "alert-123"}],
                },
            },
        ]
    }
    transport = ScriptedTransport(lambda *a: payload)
    source = SentinelArmIncidentSource(
        transport, subscription_id="sub", resource_group="rg-lab", workspace_name="law-lab"
    )
    rows = source.incidents(RULE_ID, "alert-123", _start(), _end())
    assert len(rows) == 1
    assert rows[0]["IncidentNumber"] == 7
    assert rows[0]["RelatedAnalyticRuleIds"] == [RULE_ID]
    assert source.incidents(RULE_ID, "alert-other", _start(), _end()) == []


def test_composite_platform_wires_all_sources():
    def handler(method, url, body, rec):
        if "api.loganalytics.io" in url:
            if "CapEvents" in body["query"]:
                return load_recorded("log_analytics_ingestion_cap.json")
            if "summarize Latest" in body["query"]:
                return load_recorded("log_analytics_latest.json")
            if "SecurityAlert" in body["query"]:
                return load_recorded("log_analytics_alerts.json")
            return load_recorded("log_analytics_incidents.json")
        if "/incidents" in url:
            return load_recorded("sentinel_incidents.json")
        return load_recorded("sentinel_rule_enabled.json")

    transport = ScriptedTransport(handler)
    platform = LogAnalyticsSentinelPlatform(
        log_analytics=LogAnalyticsClient("workspace-test", transport),
        arm_transport=transport,
        subscription_id="sub",
        resource_group="rg-lab",
        workspace_name="law-lab",
        observed_tenant_id="tenant-lab-0001",
        observed_ad_domain="lab.hdv.test",
        clock=FakeClock(),
    )
    assert platform.observed_tenant_id() == "tenant-lab-0001"
    assert platform.latest_record("Event") is not None
    assert platform.get_rule(RULE_ID).enabled is True
    assert len(platform.alerts(RULE_ID, _start(), _end())) == 1
    assert len(platform.incidents(RULE_ID, "alert-123", _start(), _end())) == 1


def test_urllib_transport_requires_token_without_network():
    with pytest.raises(AdapterError):
        UrllibJsonTransport(lambda: "").request("GET", "https://example.invalid")
