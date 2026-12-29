# HDV Sentinel analytics rule - validation close-out (sanitized)

Date (UTC): 2026-12-25T15:27Z
Workspace: law-hdv-lab-fr (France Central)
Rule: HDV - Account lifecycle and security group change on DC01
Scope: only this analytics rule was modified, and only its schedule fields. No change to DCR, Arc, AMA, WEF subscription, GPO, workspace settings or any other resource. No rule, alert or incident was created or deleted by hand.

## 1. Live alert / incident (read-only verification)

Temporary schedule used for validation: queryFrequency PT5M, queryPeriod P1D (PUT 2026-12-25T15:13:40Z).
Note: P2D with PT5M was rejected by the API (HTTP 400: queryPeriod >= 2 days requires queryFrequency >= 1 hour), so P1D was used temporarily.

Alert (SecurityAlert table):

- Alert display name: HDV account lifecycle event on DC01
- Severity: Medium
- Status: New
- TimeGenerated: 2026-12-25T15:13:54.7064482Z
- Tactic: Persistence (from incident)
- Event count: 5 (Search Query Results Overall Count = 5)
- Query Period metadata: 1.00:00:00
- Query Start Time UTC: 2026-12-24 15:08:52Z / Query End Time UTC: 2026-12-25 15:08:53Z
- Event grouping: SingleAlert
- Entity: HostName DC01.ad.hdv.test
- Data source: law-hdv-lab-fr

Incident (SecurityIncident table):

- Incident number (portal ID): 1
- Title: HDV account lifecycle event on DC01
- Description: Account lifecycle or security group change (4720/4722/4725/4728/4729/4771) on DC01.ad.hdv.test, forwarded via WEC22.
- Severity: Medium
- Status: New
- Tactic: Persistence
- CreatedTime (UTC): 2026-12-25T15:13:56.9166667Z
- FirstActivityTime (UTC): 2026-12-24T20:39:08Z
- LastActivityTime (UTC): 2026-12-24T20:44:31Z
- Alerts in incident: 1
- Related analytics rule: HDV - Account lifecycle and security group change on DC01

Alert/incident GUIDs are intentionally omitted from this evidence file.

### Events contained in the alert (5)

| TimeGenerated (UTC) | EventID | Computer | EventLog |
|---|---|---|---|
| 2026-12-24T20:39:08.4591211Z | 4720 | DC01.ad.hdv.test | Security |
| 2026-12-24T20:42:47.7885003Z | 4722 | DC01.ad.hdv.test | Security |
| 2026-12-24T20:43:18.245175Z | 4725 | DC01.ad.hdv.test | Security |
| 2026-12-24T20:44:01.5617884Z | 4728 | DC01.ad.hdv.test | Security |
| 2026-12-24T20:44:31.223045Z | 4729 | DC01.ad.hdv.test | Security |

No Event 4771 row exists (never generated; not approved/tested). SIDs, account names and descriptions are omitted.

## 2. Rule revert (existing rule, PUT)

- Revert PUT start: 2026-12-25T15:18:29Z (HTTP 200)
- Azure lastModifiedUtc after revert: 2026-12-25T15:18:30.1197082Z
- Changed fields: queryPeriod P1D -> PT15M, queryFrequency kept PT5M. All other fields kept identical.

## 3. Final state read-back (ARM GET, 2026-12-25T15:26:06Z, HTTP 200)

- Display name: HDV - Account lifecycle and security group change on DC01
- Enabled: true
- Severity: Medium
- Tactics: Persistence
- queryFrequency: PT5M (5 minutes)
- queryPeriod: PT15M (15 minutes)
- Trigger operator: GreaterThan, triggerThreshold: 0 (more than 0 results)
- Event grouping: SingleAlert (group all events into a single alert)
- Suppression: disabled (PT1H default)
- Incident creation: true; grouping enabled, AllEntities, lookback PT15M, reopenClosedIncident false
- Entity mapping: Host / HostName <- Computer
- alertDetailsOverride:
  - alertDisplayNameFormat: HDV account lifecycle event on DC01
  - alertDescriptionFormat: Account lifecycle or security group change (4720/4722/4725/4728/4729/4771) on DC01.ad.hdv.test, forwarded via WEC22.
- Query (unchanged):

```kql
Event
| where EventLog == "Security"
| where Computer has "DC01"
| where EventID in (4720, 4722, 4725, 4728, 4729, 4771)
| project TimeGenerated, Computer, EventID, EventLog, RenderedDescription
```

## 4. Post-revert observation (one full run cycle)

Logged-in check at 2026-12-25T15:26:45Z (about 8 minutes after revert, covering scheduled runs at ~15:18:40Z, 15:23:40Z and 15:26:40Z):

- SecurityAlert rows with TimeGenerated > 2026-12-25T15:18:30Z: 0
- SecurityIncident rows with TimeGenerated > 2026-12-25T15:18:30Z: 0
- Duplicate alerts/incidents from the temporary P1D lookback: none. No duplicate closing was needed.
- Only alert from this rule: 2026-12-25T15:13:54.7064482Z, Medium, status New.
- Only incident from this rule: #1, created 2026-12-25T15:13:56.9166667Z, Medium, status New.
- SentinelHealth query for this rule returned no rows at check time; not used as evidence.

## 5. Verdict (three-layer model)

- L1 Telemetry: partial 5/6 (4720, 4722, 4725, 4728, 4729 in Event; 4771 not present)
- L2 Logic: rule KQL matches the 5 rows
- L3 Alert: live scheduled run produced 1 alert and 1 incident containing the 5 events
- Incident check: 1 incident, created 2026-12-25T15:13:56.9166667Z

## 6. Evidence screenshots (sanitized, cropped to remove portal account header)

- Sentinel_Incident_1_Overview_2026-12-25T1513Z_sanitized.png
- Sentinel_Incident_1_QueryResults_5events_2026-12-25T1513Z_sanitized.png
- Sentinel_Incident_1_QueryResults_EventLog_2026-12-25T1513Z_sanitized.png
- Sentinel_Rule_Final_Config_Schedule_2026-12-25T1518Z_sanitized.png
- Sentinel_Rule_Final_Config_IncidentGrouping_2026-12-25T1518Z_sanitized.png

Sanitization: no SID, account name, tenant/subscription/resource/workspace ID, token or credential appears in this file or the screenshots.

## 7. Supersedes

- Sentinel_Rule_Create_Readback_2026-12-24T2106Z_sanitized.md (initial creation settings only)
- Sentinel_Rule_Test_Stage5_Window_2026-12-24T2106Z_sanitized.txt (pre-validation direct query test)
