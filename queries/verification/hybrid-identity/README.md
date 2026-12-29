# Verification queries: Module 2.1 (hybrid identity)

KQL used to **verify** that Module 2.1 produces the expected telemetry. These are not detection
rules (those live in `detections/`).

> **Status:** HYB-V01–V03 were executed against `law-hdv-lab-fr` on 2026-12-28. HYB-V01
> returned 1 grouped row (2 successful Connect application sign-ins, 0 failures). HYB-V02 and
> HYB-V03 ran clean with 0 rows because `AuditLogs` was still empty 61 minutes after the benign
> change (LIC-001 FAIL); they do not validate a baseline. HYB-V04–V06 remain not executed
> (SYNC01 WEF/AMA telemetry not onboarded). No column-name mismatch was found against the
> workspace table schemas.

| ID | Purpose | Table | Licensing gate |
|---|---|---|---|
| HYB-V01 | Connect application sign-ins by source IP | `AADServicePrincipalSignInLogs` | LIC-003 |
| HYB-V02 | Credential changes on the Connect application | `AuditLogs` | LIC-001 |
| HYB-V03 | Directory changes initiated by Connect | `AuditLogs` | LIC-001 |
| HYB-V04 | Connect health events (WEF path) | `WindowsEvent` | none |
| HYB-V05 | Connect health events (direct AMA path) | `Event` | none |
| HYB-V06 | Connector-account replication requests (WEF path) | `WindowsEvent` | none |

All lab-specific values (Connect application ID, sync server name, connector SID) come from the
`HDV_EntraConnect` watchlist produced by `Export-HdvEntraConnectWatchlist.ps1`. Nothing is
hard-coded. Every file starts with a machine-checked header (`tests/test_verification_queries.py`):
tables must exist in the licensing matrix, and licensing gates must match it.
