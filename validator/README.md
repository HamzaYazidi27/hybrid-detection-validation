# Validation engine

Python package `validator/hdv/` implementing the Phase 4 validation loop
(architecture §5, ADR-0008/0006/0007/0013/0014).

| Module | Purpose |
|---|---|
| `hdv/lab_state.py` | Fail-closed CLEAN / DIRTY / UNINITIALISED lab state, atomic writes, run lock |
| `hdv/sweeper.py` | Idempotent cleanup sweeper with verification pass and dry-run default |
| `hdv/maturity.py` | Detection maturity derived from verdict evidence |
| `hdv/content.py`, `inventory.py`, `kql.py` | Content catalog, local inventory, safe KQL builders |
| `hdv/preflight.py` | Fail-closed pre-flight checks with reason codes |
| `hdv/executors.py` | Executor abstraction: `DryRunExecutor`, `FakeExecutor`, `SubprocessExecutor` |
| `hdv/evaluation.py` | L1 → L2 → L3 evaluation + separate incident check |
| `hdv/adapters.py` | Log Analytics / Sentinel ARM adapters (telemetry, alerts, rules, incidents) |
| `hdv/storage.py` | SQLite persistence (`runs`, `executions`, `layer_evidence`, `verdicts`, `incident_checks`) |
| `hdv/reports.py` | Markdown/HTML report, ATT&CK Navigator layer, derived maturity |
| `hdv/runner.py`, `cli.py` | Orchestration and CLI |

## CLI

Run from the repository root with the project virtualenv:

```bash
PYTHONPATH=validator .venv/bin/python -m hdv <command> [options]
```

| Command | Behaviour |
|---|---|
| `plan [--scenario SCN-...] [--json]` | Resolve scenario ↔ detection pairs (lab-only, mutual links checked). Read-only. |
| `preflight SCN-... [--approve]` | Read-only live pre-flight checks (lab state, tenant/domain, isolation, telemetry freshness, rule enabled, gates, scenario/approval). Exit `0` only when all checks pass. |
| `run SCN-... [--input NAME=VALUE ...]` | **Dry run by default**: prints the redacted scenario/cleanup/sweep preview. No state, DB or report is written. |
| `run SCN-... --execute [--approve] [--operator NAME] [--no-evaluate] [--no-report]` | Full run: lock → CLEAN requirement → pre-flight → execute → cleanup → evaluate → persist/report → unlock. Exit `0` only for `PASS`. |
| `record SCN-... --started-at UTC --finished-at UTC --exit-code N [--stdout-file FILE] [--stderr-file FILE] [cleanup options] [--host HOST] [--approve] [--operator NAME] [--input NAME=VALUE ...]` | Record an externally executed scenario (e.g. `vmrun` in a VM): same pre-flight/cleanup/evaluation/persistence/report rules as `run --execute`, but never spawns the script. Exit `0` only for `PASS`. |
| `sweep [--scenario SCN-...] [--input NAME=VALUE ...]` | Sweeper dry run by default. `--execute` removes leftovers and requires a clean verification pass before returning the lab to CLEAN. |
| `evaluate --run-id RUN_ID` | Re-evaluate an already executed run (`EXECUTED_PENDING_EVALUATION`, or after a previous evaluation). |
| `report [--run-id RUN_ID] [--redact VALUE ...]` | Write Markdown, HTML and `attack-layer.json` (default `<root>/reports/output`). |

Common options: `--root` (default repository root), `--state` (default `<root>/.hdv/lab-state.json`),
`--db` (default `<root>/results/hdv.sqlite3`), `--inventory` (default `<root>/lab.local.yml`),
`--out` (default `<root>/reports/output`). SQLite databases and reports are gitignored.

Safety defaults: dry run unless `--execute`; STOP kill switch (`<state dir>/STOP`) aborts and
marks the lab DIRTY; scripts are confined to `scenarios/scripts/` and executed as argv arrays
without a shell; sensitive inputs are redacted from persistence and reports. Live execution
requires the `HDV_*` environment variables in `cli.py::_live_platform` (never stored in the repo).
Sweep scripts must print a JSON object `{"found": N, "removed": M}` (or return the same via
executor metadata); an empty real sweep never clears a DIRTY lab. Scenario hosts, exact
commands and declared execution gaps are in
[`docs/runbooks/validation-runs.md`](../docs/runbooks/validation-runs.md).

### Local inventory (`lab.local.yml`, untracked)

Pre-flight reads `tenant.tenant_id`, `ad.dns_root`, optional `vms`, and the `validation` section:
`licensing_gates` (`LIC-001: FAIL`, ...), `isolation_checks` (`I1`–`I5`, `result`, `checked_at` UTC)
and optional `telemetry_max_age_minutes` / `isolation_max_age_minutes`.
No passwords or secrets belong in this file.

## Reason codes

Architecture §5.2 INCONCLUSIVE/refusal codes (exact contract, `hdv/reasons.py`):

| Code | Meaning |
|---|---|
| `LAB_NOT_CLEAN` | Lab state is DIRTY, UNINITIALISED, locked or unreadable |
| `PREFLIGHT_TENANT_MISMATCH` | Observed tenant or AD domain does not match the local inventory |
| `PREFLIGHT_ISOLATION` | Isolation readiness checks are missing, stale or failing |
| `PREFLIGHT_TELEMETRY_STALE` | A required telemetry table has no recent data |
| `PREFLIGHT_RULE_MISSING` | Sentinel rule is not deployed or is disabled |
| `LICENSING_GATE_OPEN` | A licensing gate required by the detection is not PASS |
| `EXECUTION_ERROR` | Scenario not executed or failed (status, approval, kill switch, executor error) |
| `L1_TIMEOUT` | Expected raw events never arrived before the timeout |
| `INGESTION_CAPPED` | Workspace daily ingestion cap is reached |
| `ADAPTER_ERROR` | Telemetry, alert, incident or rule-source API error or throttling |

Additional FAIL detail codes (attached to conclusive `FAIL` verdicts, not §5.2 refusals):

| Code | Meaning |
|---|---|
| `L2_NO_MATCH` | Detection rule query returned no matching rows over the run window |
| `L3_ALERT_MISSING` | No correlated `SecurityAlert` appeared before the timeout |
| `NEGATIVE_ALERT_FIRED` | A correlated alert fired for a `no_alert` scenario |
| `INCIDENT_NOT_FOUND` | Expected incident containing the alert did not appear before the timeout (incident check only; never changes the verdict) |

Not to be confused with [`tools/validate_content.py`](../tools/validate_content.py), which
statically validates YAML content in CI.
