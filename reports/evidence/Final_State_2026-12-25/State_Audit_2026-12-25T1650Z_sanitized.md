# HDV hybrid detection lab — final state audit (sanitized)

- Date (UTC): 2026-12-25
- Workspace: `law-hdv-lab-fr` (resource group `rg-hdv-lab`, France Central)
- Mode: READ-ONLY for Azure (ARM GET and Log Analytics query API only; no PUT/POST/PATCH/DELETE on Azure resources, no incident triage, no rule/DCR/association/workspace change). Only local evidence files were written.
- Observation times (UTC):
  - ARM GET snapshots: 2026-12-25T16:23:59Z – 2026-12-25T16:24:10Z (HTTP 200)
  - Log Analytics query API (B1–B6): 2026-12-25T16:24Z
  - Final alert/incident quiet check: 2026-12-25T16:50:30Z
  - Defender portal screenshots: 2026-12-25T16:27:41Z – 2026-12-25T16:32:08Z
  - Log Analytics portal (Logs blade) screenshots: 2026-12-25T16:47:44Z – 2026-12-25T16:48:56Z
- Sanitization: rule/alert/incident IDs, tenant/subscription/resource/workspace IDs, account names, e-mails, SIDs and tokens are omitted or masked in this report and all evidence files.

## A. Azure resources state (ARM GET, read-only)

### A1. Workspace `law-hdv-lab-fr`

| Field | Value |
|---|---|
| provisioningState | Succeeded |
| SKU / pricing tier | PerGB2018 (lastSkuUpdate 2026-12-22T16:27:19.8090461Z) |
| retentionInDays | 30 |
| workspaceCapping.dailyQuotaGb | 1.0 |
| workspaceCapping.dataIngestionStatus | RespectQuota |
| workspaceCapping.quotaNextResetTime | 2026-12-23T16:00:00Z |
| publicNetworkAccessForIngestion / Query | Enabled / Enabled |
| features.disableLocalAuth | False |
| features.unifiedSentinelBillingOnly | True |
| features.enableLogAccessUsingOnlyResourcePermissions | True |
| createdDate | 2026-12-22T16:27:19.8090461Z |
| modifiedDate | 2026-12-22T16:27:46.8010647Z |
| Sentinel onboarding | ON — `onboardingStates/default` exists (properties `{}`) |

### A2. Data collection rule and association

DCR `dcr-wec22-forwarded-4728`:

| Field | Value |
|---|---|
| location | francecentral |
| provisioningState | Succeeded |
| dataSources.windowsEventLogs[0].name | eventLogsDataSource |
| dataSources.windowsEventLogs[0].streams | `Microsoft-Event` |
| dataSources.windowsEventLogs[0].xPathQueries | `ForwardedEvents!*[System[(EventID=4720 or EventID=4722 or EventID=4725 or EventID=4728 or EventID=4729 or EventID=4771)]]` |
| destinations.logAnalytics[0].name | `la-843104804` |
| destinations.logAnalytics[0].workspaceName | `law-hdv-lab-fr` |
| dataFlows[0].streams | `Microsoft-Event` |
| dataFlows[0].destinations | `la-843104804` |
| XPath contains 6 IDs (4720, 4722, 4725, 4728, 4729, 4771) | YES |

Association `dcr-wec22-forwarded-4728-association`:

| Field | Value |
|---|---|
| type | Microsoft.Insights/dataCollectionRuleAssociations |
| dataCollectionRuleName | `dcr-wec22-forwarded-4728` |
| targetResource | Microsoft.HybridCompute/machines — `WEC22` |
| associations listed on WEC22 | 1 |

Sanitized JSON: `dcr.json`, `dcr_association.json`.

### A3. Arc machine `WEC22`

| Field | Value |
|---|---|
| provisioningState | Succeeded |
| status (connectivity) | Connected |
| lastStatusChange | 2026-12-25T14:48:33.5330114Z |
| agentVersion | 1.71.03627.3635 |
| displayName / machineFqdn | WEC22 / WEC22.ad.hdv.test |
| osName / osVersion / osSku | windows / 10.0.20348.587 / Windows Server 2022 Standard Evaluation |
| domainName | ad.hdv.test |
| Extension | AzureMonitorWindowsAgent (Microsoft.Azure.Monitor) |
| Extension typeHandlerVersion | 1.47.1.0 |
| Extension provisioningState | Succeeded |
| Extension autoUpgradeMinorVersion / enableAutomaticUpgrade | true / true |
| Extension status message | `Extension Message: ExtensionOperation:enable. Status:Success` |
| Extension systemData.createdAt | 2026-12-24T19:34:53.8252751Z |

Read via ARM GET only; `azcmagent` was not run.

### A4. Analytics rules

Rules returned for the workspace: 2 total.
- BuiltInFusion — "Advanced Multistage Attack Detection", kind Fusion, enabled True (pre-existing, High).
- ONE HDV Scheduled rule — "HDV - Account lifecycle and security group change on DC01", enabled True, Medium.
- Conclusion: exactly ONE HDV analytics rule; no duplicate.

HDV rule definition (rule GUID omitted):

| Field | Expected | Actual | Match |
|---|---|---|---|
| kind | Scheduled | Scheduled | YES |
| displayName | HDV - Account lifecycle and security group change on DC01 | HDV - Account lifecycle and security group change on DC01 | YES |
| enabled | true | true | YES |
| severity | Medium | Medium | YES |
| tactics | Persistence | ["Persistence"] | YES |
| techniques | — | [] | — |
| queryFrequency | PT5M | PT5M | YES |
| queryPeriod | PT15M | PT15M | YES |
| triggerOperator / triggerThreshold | GreaterThan / 0 | GreaterThan / 0 | YES |
| eventGroupingSettings.aggregationKind | SingleAlert | SingleAlert | YES |
| suppressionEnabled | false | false (suppressionDuration PT1H) | YES |
| incidentConfiguration.createIncident | true | true | YES |
| incident grouping | enabled, AllEntities, PT15M, reopenClosedIncident false | enabled, AllEntities, PT15M, reopenClosedIncident false | YES |
| entityMappings | Host / HostName <- Computer | Host / HostName <- Computer | YES |
| alertDetailsOverride | display name / description formats present | present | YES |
| lastModifiedUtc | — | 2026-12-25T15:18:30.1197082Z | — |

Query:

```kql
Event
| where EventLog == "Security"
| where Computer has "DC01"
| where EventID in (4720, 4722, 4725, 4728, 4729, 4771)
| project TimeGenerated, Computer, EventID, EventLog, RenderedDescription
```

Sanitized JSON: `analytics_rule.json`.

## B. Data verification (Log Analytics query API, 2026-12-25T16:24Z)

### B1. Event summary since 2026-12-24T20:00:00Z — expected 12 events total

```kql
Event | where TimeGenerated > datetime(2026-12-24T20:00:00Z) | where Computer has "DC01" | where EventID in (4720, 4722, 4725, 4728, 4729, 4771) | summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by EventID, Computer | order by EventID asc
```

| EventID | Computer | Count | First (UTC) | Last (UTC) |
|---|---|---|---|---|
| 4720 | DC01.ad.hdv.test | 3 | 2026-12-24T20:39:08.4591211Z | 2026-12-25T15:58:34.121692Z |
| 4722 | DC01.ad.hdv.test | 2 | 2026-12-24T20:42:47.7885003Z | 2026-12-25T15:58:34.1984396Z |
| 4725 | DC01.ad.hdv.test | 1 | 2026-12-24T20:43:18.245175Z | 2026-12-24T20:43:18.245175Z |
| 4728 | DC01.ad.hdv.test | 1 | 2026-12-24T20:44:01.5617884Z | 2026-12-24T20:44:01.5617884Z |
| 4729 | DC01.ad.hdv.test | 1 | 2026-12-24T20:44:31.223045Z | 2026-12-24T20:44:31.223045Z |
| 4771 | DC01.ad.hdv.test | 4 | 2026-12-25T16:08:09.5016882Z | 2026-12-25T16:08:11.8173714Z |

Total: 12 events (3+2+1+1+1+4). Result: 6 grouped rows. MATCHES expected (12 events; distribution 3/2/1/1/1/4).

### B2. Event detail rows for 2026-12-25 after 15:30:00Z — expected 7 rows

Query (API):
```kql
Event | where TimeGenerated > datetime(2026-12-25T15:30:00Z) | where Computer has "DC01" | where EventID in (4720, 4722, 4725, 4728, 4729, 4771) | project TimeGenerated, Computer, EventID, EventLog, RenderedDescription | order by TimeGenerated asc
```

Sanitized rows (SIDs and account names masked):

| TimeGenerated (UTC) | Computer | EventID | EventLog | RenderedDescription (sanitized summary) |
|---|---|---|---|---|
| 2026-12-25T15:36:46.7098798Z | DC01.ad.hdv.test | 4720 | Security | A user account was created (SIDs/account names masked) |
| 2026-12-25T15:58:34.121692Z | DC01.ad.hdv.test | 4720 | Security | A user account was created (SIDs/account names masked) |
| 2026-12-25T15:58:34.1984396Z | DC01.ad.hdv.test | 4722 | Security | A user account was enabled (SIDs/account names masked) |
| 2026-12-25T16:08:09.5016882Z | DC01.ad.hdv.test | 4771 | Security | Kerberos pre-authentication failed; Failure Code 0x18; Client Address ::ffff:172.27.60.31; Client Port 50120 (SIDs/account names masked) |
| 2026-12-25T16:08:09.5408099Z | DC01.ad.hdv.test | 4771 | Security | Kerberos pre-authentication failed; Failure Code 0x18; Client Address ::ffff:172.27.60.31; Client Port 50122 (SIDs/account names masked) |
| 2026-12-25T16:08:11.8023351Z | DC01.ad.hdv.test | 4771 | Security | Kerberos pre-authentication failed; Failure Code 0x18; Client Address ::ffff:172.27.60.31; Client Port 50125 (SIDs/account names masked) |
| 2026-12-25T16:08:11.8173714Z | DC01.ad.hdv.test | 4771 | Security | Kerberos pre-authentication failed; Failure Code 0x18; Client Address ::ffff:172.27.60.31; Client Port 50127 (SIDs/account names masked) |

7 rows; MATCHES expected (4720 @15:36:46, 4720 @15:58:34, 4722 @15:58:34, 4771 ×2 @16:08:09 and ×2 @16:08:11, all Security on DC01.ad.hdv.test).

Note for the screenshot `Sentinel_Final_Logs_Query2_EventDetail_7rows_2026-12-25T1648Z_sanitized.png`: the RenderedDescription projection was wrapped in `replace_regex(...)` to replace `S-1-5-21-…` SIDs with `S-1-5-21-REDACTED` and account names with `REDACTED` at render time, so the saved screenshot contains no SID/account name.

### B3. Heartbeat WEC22 last 1 day

```kql
Heartbeat | where TimeGenerated > ago(1d) | where Computer has "WEC22" | summarize Rows=count(), Latest=max(TimeGenerated)
```

| Observation | Rows | Latest (UTC) |
|---|---|---|
| Query API, 2026-12-25T16:24Z | 154 | 2026-12-25T16:23:39.6623973Z |
| Portal Logs screenshot, run 2026-12-25T16:48:56Z | 178 | 2026-12-25T16:47:39.823Z |

WEC22 Heartbeat is flowing; latest row is minutes old in both observations.

### B4. SecurityAlert for "HDV account lifecycle event on DC01" since 2026-12-24T20:00:00Z — 9 alerts

Query (sanitized; IDs not projected):
```kql
SecurityAlert | where TimeGenerated > datetime(2026-12-24T20:00:00Z) | where AlertName == "HDV account lifecycle event on DC01" | project TimeGenerated, AlertName, AlertSeverity, Status, StartTime, EndTime, ExtendedProperties | order by TimeGenerated asc
```
Event count, Query Start/End are parsed from `ExtendedProperties` ("Search Query Results Overall Count", "Query Start Time UTC", "Query End Time UTC"). Alert IDs / correlation IDs omitted.

| # | TimeGenerated (UTC) | AlertName | Severity | Status | Events in alert | Event range Start → End (UTC) | Query window end (UTC) | Incident |
|---|---|---|---|---|---|---|---|---|
| 1 | 2026-12-25T15:13:54.7064482Z | HDV account lifecycle event on DC01 | Medium | New | 5 | 2026-12-24T20:39:08.4591211Z → 2026-12-24T20:44:31.223045Z | 2026-12-25 15:08:53Z (Query Period 1.00:00:00) | #1 |
| 2 | 2026-12-25T15:43:42.2502422Z | HDV account lifecycle event on DC01 | Medium | New | 1 | 2026-12-25T15:36:46.7098798Z → 2026-12-25T15:36:46.7098798Z | 2026-12-25 15:38:39Z | #2 |
| 3 | 2026-12-25T15:48:42.5500896Z | HDV account lifecycle event on DC01 | Medium | New | 1 | 2026-12-25T15:36:46.7098798Z → 2026-12-25T15:36:46.7098798Z | 2026-12-25 15:43:39Z | #2 |
| 4 | 2026-12-25T15:53:40.4680647Z | HDV account lifecycle event on DC01 | Medium | New | 1 | 2026-12-25T15:36:46.7098798Z → 2026-12-25T15:36:46.7098798Z | 2026-12-25 15:48:39Z | #2 |
| 5 | 2026-12-25T16:03:42.1739825Z | HDV account lifecycle event on DC01 | Medium | New | 2 | 2026-12-25T15:58:34.121692Z → 2026-12-25T15:58:34.1984396Z | 2026-12-25 15:58:39Z | #3 |
| 6 | 2026-12-25T16:08:42.178633Z | HDV account lifecycle event on DC01 | Medium | New | 2 | 2026-12-25T15:58:34.121692Z → 2026-12-25T15:58:34.1984396Z | 2026-12-25 16:03:39Z | #3 |
| 7 | 2026-12-25T16:13:39.6870046Z | HDV account lifecycle event on DC01 | Medium | New | 6 | 2026-12-25T15:58:34.121692Z → 2026-12-25T16:08:11.8173714Z | 2026-12-25 16:08:39Z | #3 |
| 8 | 2026-12-25T16:18:39.8602693Z | HDV account lifecycle event on DC01 | Medium | New | 4 | 2026-12-25T16:08:09.5016882Z → 2026-12-25T16:08:11.8173714Z | 2026-12-25 16:13:39Z | #3 |
| 9 | 2026-12-25T16:23:42.4659905Z | HDV account lifecycle event on DC01 | Medium | New | 4 | 2026-12-25T16:08:09.5016882Z → 2026-12-25T16:08:11.8173714Z | 2026-12-25 16:18:39Z | #3 |

- Total alerts: 9 (all Medium / New; all TimeGenerated on 2026-12-25).
- Per incident: #1 = 1 alert; #2 = 3 alerts (#2–#4); #3 = 5 alerts (#5–#9).
- Alerts with 6 events (#7, 16:13:39.6870046Z) include 4720 + 4722 + 4×4771.
- Alerts #8 and #9 contain 4×4771 each (the two extra alerts compared with the expected 6).

### B5. SecurityIncident since 2026-12-24T20:00:00Z — 3 incidents

```kql
SecurityIncident | where TimeGenerated > datetime(2026-12-24T20:00:00Z) | summarize arg_max(TimeGenerated, *) by IncidentNumber | project IncidentNumber, Title, CreatedTime, LastModifiedTime, TimeGenerated, Status, Severity, Classification, Alerts=array_length(AlertIds), Tactics=tostring(Tactics) | order by IncidentNumber asc
```

| IncidentNumber | Title | CreatedTime (UTC) | LastModifiedTime (UTC) | Status | Severity | Classification | Alerts | Tactics |
|---|---|---|---|---|---|---|---|---|
| 1 | HDV account lifecycle event on DC01 | 2026-12-25T15:13:56.9166667Z | 2026-12-25T15:13:56.9166667Z | New | Medium | (blank; Defender UI shows Unknown) | 1 | ["Persistence"] |
| 2 | HDV account lifecycle event on DC01 | 2026-12-25T15:43:58.12Z | 2026-12-25T15:54:06.5689369Z | New | Medium | (blank; Defender UI shows Unknown) | 3 | ["Persistence"] |
| 3 | HDV account lifecycle event on DC01 | 2026-12-25T16:04:00.57Z | 2026-12-25T16:24:02.4515984Z | New | Medium | (blank; Defender UI shows Unknown) | 5 | ["Persistence"] |

Expected incident #2 CreatedTime 15:43:58Z and #3 CreatedTime 16:04:00Z match.

#### Quiet check after 2026-12-25T16:23:00Z (final check at 2026-12-25T16:50:30Z)

- SecurityAlert since 2026-12-24T20:00:00Z: Total=9, Max TimeGenerated=2026-12-25T16:23:42.4659905Z, alerts with TimeGenerated > 2026-12-25T16:24:00Z = 0.
- SecurityAlert rows after 2026-12-25T16:24:00Z: 0.
- SecurityIncident since 2026-12-24T20:00:00Z: 3 distinct incidents, Max row TimeGenerated=2026-12-25T16:24:02.4515984Z, rows after 2026-12-25T16:25:00Z = 0.
- Conclusion: the rule was NOT fully quiet until after 16:24Z — one alert was created at 16:23:42.4659905Z and incident #3 was updated at 16:24:02.4515984Z (no new incident number). From 16:24:02Z through 16:50:30Z no new alert or incident row appeared.

### B6. Ingestion health (DCR errors, last 24h)

- Table `DCRLogErrors` exists in the workspace.
- Query: `DCRLogErrors | where TimeGenerated > ago(24h) | summarize Count=count(), Latest=max(TimeGenerated)` → Count=0, Latest=null.
- Sample query: `DCRLogErrors | where TimeGenerated > ago(24h) | take 5` → 0 rows.
- Result: 0 DCR errors in the last 24 hours as of 2026-12-25T16:24Z.

## C. Deviations from expected values (reported, not fixed)

1. **5-event alert / incident #1 date is 2026-12-25, not 2026-12-24.**
   - Expected: 1 alert on 2026-12-24 (~20:4xZ, 5 events) and incident #1 created 2026-12-24.
   - Actual: the 5-event alert covering the 2026-12-24 20:39–20:44 events has TimeGenerated 2026-12-25T15:13:54.7064482Z; incident #1 CreatedTime is 2026-12-25T15:13:56.9166667Z. This is the alert produced by the temporary P1D lookback validation documented in `Sentinel_Rule_Validation_Closeout_2026-12-25T1527Z_sanitized.md`; data itself is 2026-12-24.

2. **9 alerts total instead of expected 7; incident #3 has 5 alerts instead of expected 3.**
   - Expected: 1 alert on 2026-12-24 + 6 alerts on 2026-12-25 (3 on incident #2, 3 on incident #3; last 16:13:39Z with 6 events incl. 4×4771).
   - Actual: 0 alerts with TimeGenerated on 2026-12-24; 9 alerts on 2026-12-25.
   - Incident #2 has 3 alerts as expected.
   - Incident #3 has 5 alerts (not 3): the two extra alerts are:
     - 2026-12-25T16:18:39.8602693Z — 4 events, all 4×4771 — Query End 16:13:39Z (Query Period 00:15:00)
     - 2026-12-25T16:23:42.4659905Z — 4 events, all 4×4771 — Query End 16:18:39Z (Query Period 00:15:00)
   - Cause (factual): consecutive scheduled runs with a 15-minute lookback kept matching the 16:08:09–16:08:11Z 4771 events while those events were still inside their 15-minute window.

3. **An alert was created after 2026-12-25T16:23:00Z.**
   - Expected: no new alert/incident after 16:23:00Z.
   - Actual: alert #9 created at 2026-12-25T16:23:42.4659905Z (4 events, 4×4771); incident #3 LastModifiedTime updated at 2026-12-25T16:24:02.4515984Z with Alerts=5. No new incident number was created (still 3 incidents).
   - After 16:24:02Z the rule was quiet through 2026-12-25T16:50:30Z (0 alerts with TimeGenerated > 16:24:00Z; 0 incident rows after 16:25:00Z).

4. **Everything else matched expected values:** A1–A4 (workspace, Sentinel ON, DCR 6-ID XPath/stream/destination/association WEC22, Arc Connected, AzureMonitorWindowsAgent 1.47.1.0 Succeeded, exactly one HDV rule with expected settings), B1 (12 events, 3/2/1/1/1/4), B2 (7 rows), B3 (Heartbeat flowing), B5 (incidents #1/#2/#3, all Medium/New, #2 at 15:43:58Z, #3 at 16:04:00Z), B6 (0 DCR errors).

## D. Evidence files created in `reports/evidence/Final_State_2026-12-25/`

Sanitized JSON:
- `dcr.json`
- `dcr_association.json`
- `analytics_rule.json`

Sanitized screenshots (top browser header with account/e-mail/directory removed; PNG 3456×1692 after cropping 120 px from the top):
- `Sentinel_Final_AnalyticsRules_List_2026-12-25T1630Z_sanitized.png` — Analytics rules list: 1 active rule, row "HDV - Account li…", Severity Medium, Status Enabled, Tactics Persistence (menu/header cropped).
- `Sentinel_Final_Rule_Schedule_2026-12-25T1632Z_sanitized.png` — Rule configuration panel: full rule name, Medium, Enabled, "Run query every 5 minutes", "Last 15 minutes data", trigger > 0, SingleAlert, create incidents Enabled, alert grouping Enabled, Suppression not configured.
- `Sentinel_Final_Incidents_List_2026-12-25T1627Z_sanitized.png` — Defender Cases/Incidents list: 3 items (incident IDs 3, 2, 1; all New / Medium / Classification Unknown; created Dec 25 2026 4:04 PM, 3:43 PM, 3:13 PM).
- `Sentinel_Final_Incident3_Details_6events_2026-12-25T1629Z_sanitized.png` — Incident #3 details: ID 3: HDV account lifecycle event on DC01; New / Medium; Alerts badge 5; expanded alert shows Query results "6 items" with EventIDs 4720, 4722, 4771, 4771, 4771, 4771 on DC01.ad.hdv.test.
- `Sentinel_Final_Logs_Query1_EventSummary_2026-12-25T1647Z_sanitized.png` — Logs blade, query 1 result: 6 grouped rows (4720×3, 4722×2, 4725×1, 4728×1, 4729×1, 4771×4 = 12), "1 - 6 sur 6", time range "Défini dans la requête".
- `Sentinel_Final_Logs_Query2_EventDetail_7rows_2026-12-25T1648Z_sanitized.png` — Logs blade, query 2 result: 7 rows with masked RenderedDescription (S-1-5-21-REDACTED, REDACTED), "1 - 7 sur 7".
- `Sentinel_Final_Logs_Heartbeat_2026-12-25T1648Z_sanitized.png` — Logs blade, Heartbeat result: Rows 178, Latest 2026-12-25T16:47:39.823Z (screenshot run at 2026-12-25T16:48:56Z).

Report:
- `State_Audit_2026-12-25T1650Z_sanitized.md` (this file)

Notes:
- Raw API responses and uncropped screenshots were kept only under `/tmp` (not part of the repository evidence).
- No Azure resource was created, modified, deleted, closed or triaged during this audit.
