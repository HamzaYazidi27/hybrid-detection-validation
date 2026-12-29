# HDV Sentinel analytics rule - creation read-back

Date (UTC): 2026-12-24T21:06Z
Workspace: law-hdv-lab-fr (Sentinel onboarded; only pre-existing rule was BuiltInFusion)
Action: created ONE Scheduled analytics rule via ARM API (HTTP 201). No DCR, association, stream, destination, AMA, GPO or WEF change.

## Rule settings (read-back from Azure)

- Display name: HDV - Account lifecycle and security group change on DC01
- Severity: Medium
- Enabled: true
- Tactics: Persistence, PrivilegeEscalation
- Query frequency: PT5M (5 minutes)
- Query period: PT10M (10 minutes)
- Trigger operator: GreaterThan
- Trigger threshold: 0 (greater than 0)
- Event grouping: SingleAlert (all events grouped into a single alert)
- Incident creation: true
- Incident grouping: enabled, AllEntities, lookback PT10M, reopenClosedIncident false
- Suppression: disabled (PT1H default)
- Entity mappings: none (no clean field for target account; EventData is XML in a single column)
- Last modified UTC: 2026-12-24T21:05:15Z

## Query

```kql
Event
| where EventLog == "Security"
| where Computer has "DC01"
| where EventID in (4720, 4722, 4725, 4728, 4729, 4771)
| project TimeGenerated, Computer, EventID, RenderedDescription
```

## Notes

- Rule targets table `Event`, where the DCR `dcr-wec22-forwarded-4728` currently delivers `Microsoft-Event`.
- No change to `WindowsEvent` or the DCR was made.
- Rule ID and Azure resource IDs intentionally omitted from this evidence file.

---
SUPERSEDED: see Sentinel_Rule_Validation_Closeout_2026-12-25T1527Z_sanitized.md for the validated rule settings and live alert/incident (2026-12-25).
