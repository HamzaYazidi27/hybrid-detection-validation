# Runbook: execute validation scenarios (Phase 4, LOT 2)

> Operator runbook for the three Active Directory scenarios. **Content is reviewed and
> offline-tested; no live execution has happened yet.** Nothing here changes Azure
> (Sentinel rules, DCR, XPath, watchlists) or the on-prem baseline (GPO, WEF subscription,
> WEC22 forwarding). All commands target the isolated lab domain only.

## 1. Scenario map and hosts

There is **no WS01** in the lab; SYNC01 is not a scenario host.

| Scenario | Detection / technique | Execution host | Script (under `scenarios/scripts/ad/`) | Inputs | Cleanup / sweep | Approval | Expected telemetry | Detection timeout (incident) |
|---|---|---|---|---|---|---|---|---|
| **SCN-AD-001** | DET-AD-001 · T1003.006 DCSync | **WEC22** (targets DC01) | `Invoke-LabDcsync.ps1` | `replication_account=<hdv-* or svc-hdv-*>` | `Remove-LabReplicationRights.ps1` / `Invoke-LabReplicationRightsSweep.ps1` | **Yes** (explicit GO + `--approve`) | Event 4662, 4624 | PT45M (PT45M) |
| **SCN-AD-002** | DET-AD-002 · T1558.003 Kerberoasting | **DC01** | `Request-LabRc4ServiceTicket.ps1` | `service_account=svc-hdv-spn` | None (no directory change) | No | Event 4769 | PT30M (PT45M) |
| **SCN-AD-003** | DET-AD-003 · T1098 Account Manipulation | **DC01** | `Add-LabGroupMember.ps1` | `group_name=<HDV-*>` (must be in `HDV_PrivilegedADGroups`), `member_sam=hdv-*` | `Remove-LabGroupMember.ps1` / `Invoke-LabGroupMemberSweep.ps1` | No | Event 4728 | PT30M (PT45M) |

DET-AD-001/002/003 have `prerequisites.licensing: none` (no licensing gate required). All
three use correlation strategy `entity_and_time_window`; run markers are stored in the
database/report but `run_marker.placement: none` means **no marker is written to AD or
telemetry**.

## 2. Execution model and declared gaps

Read this before planning a live run; these are limits of the current engine, not optional
steps.

1. **No remote execution.** `SubprocessExecutor` runs scenario, cleanup and sweep scripts
   locally on the CLI machine (`powershell.exe` on Windows, `pwsh` elsewhere).
   `target.execution_host` is metadata only; there is no `vmrun` or remote executor.
   Consequently `run --execute` and `sweep` (even the default sweep dry run) must run on the
   Windows lab host that matches the scenario map, with the repository checkout, Python
   environment, ActiveDirectory RSAT module and the lab permissions. They cannot execute AD
   scripts from macOS.
2. **No CLI command to initialise or manually recover lab state.** `LabState.initialise`
   and `LabState.mark_clean` exist only in the Python API; the CLI exposes
   `plan`, `run`, `sweep`, `evaluate`, `report`. `sweep --execute` can return a DIRTY lab
   to CLEAN only when its own verification pass finds zero leftovers.
3. **Manual `vmrun` executions are recorded explicitly.** `record` (added for the Phase 4
   completion workflow) accepts the operator-supplied host evidence (UTC start/finish, exit
   code, stdout/stderr files, cleanup evidence) and runs the same fail-closed pre-flight,
   lab-state transitions, evaluation, SQLite persistence and report generation as
   `run --execute`. It never spawns the script itself; `run --execute` remains the only
   command that executes scripts locally via `SubprocessExecutor`.
4. **Observed identity values come from the environment.**
   `HDV_OBSERVED_TENANT_ID` and `HDV_OBSERVED_AD_DOMAIN` are compared with the local
   inventory; they are not queried live by the adapter. Use process environment variables
   only: never put tokens or the tenant ID in files, command-line arguments, shell history,
   reports or chat. Unset them after the run.
5. **DSInternals is required for SCN-AD-001.** `Invoke-LabDcsync.ps1` prefers
   `Get-ADReplAccount` (DSInternals) and falls back to `Sync-ADObject`.
   `Sync-ADObject` does not read secret attributes, so the 4662 event has no secret GUID and
   DET-AD-001 classifies it `replication_without_secrets` (no alert). Expect
   `method=get-adreplaccount` for a valid SCN-AD-001 run.

## 3. Prerequisites (each execution host)

- [ ] Lab snapshot taken and lab state `CLEAN` (`.hdv/lab-state.json`); no `STOP` file in the
      state directory; no `.lock` held by another process.
- [ ] `lab.local.yml` present **outside Git** (gitignored, file mode 600) with tenant,
      AD domain, `vms` entity data, `validation.licensing_gates` and fresh I1–I5
      `isolation_checks` (`isolation_max_age_minutes`, default 1440). No passwords in it.
- [ ] Telemetry for table `Event` is fresh (`telemetry_max_age_minutes`, default 60).
- [ ] The linked Sentinel rule is deployed and **enabled** (`PREFLIGHT_RULE_MISSING`
      otherwise; never disable a rule to test a failure path).
- [ ] Scenario status is `reviewed`; for SCN-AD-001 the owner has given an explicit GO and
      `--approve` will be passed.
- [ ] Windows host has PowerShell 5.1+, ActiveDirectory module (`Get-ADDomain`,
      `Get-ADForest`, `Get-ADUser`, `Get-ADGroup`, `Get-ADGroupMember`, `Remove-ADGroupMember`,
      `Get-Acl`, `Set-Acl`) and writes only to `*.hdv.test` (scripts refuse any other domain).
- [ ] SCN-AD-001: WEC22 has DSInternals (`Get-ADReplAccount`), the `AD:` provider and
      permission to modify the domain-root DACL as the operator; the dedicated
      `replication_account` is non-privileged, enabled and has **no** existing replication
      ACEs (otherwise the script refuses and asks for cleanup/sweep first).
- [ ] SCN-AD-002: DC01 has `klist.exe`; `svc-hdv-spn` is non-privileged, has an SPN and is
      configured RC4-only.
- [ ] SCN-AD-003: `<WATCHED_GROUP>` is in the live `HDV_PrivilegedADGroups` watchlist (for
      example `HDV-Groupe-Surveille`; verify in the watchlist); `<LAB_USER>` (`hdv-*`) exists
      and is not already a member.
- [ ] Environment variables for live runs (current process only, set by the operator from a
      password manager/secret store): `HDV_WORKSPACE_ID`, `HDV_SUBSCRIPTION_ID`,
      `HDV_RESOURCE_GROUP`, `HDV_WORKSPACE_NAME`, `HDV_OBSERVED_TENANT_ID`,
      `HDV_OBSERVED_AD_DOMAIN`, `HDV_LOG_ANALYTICS_TOKEN`, `HDV_ARM_TOKEN`.

`plan`, read-only previews and `report` do not need Azure tokens. Live `run --execute` and
`evaluate` do.

## 4. Run ID, marker and timing

- The engine generates `run_id` as `YYYYMMDDTHHMMSSZ-<6 hex>` at `--execute` time, for
  example `20261228T143015Z-a1b2c3`. Record it from the final output line.
- Marker: `HDV-<run_id>` (for example `HDV-20261228T143015Z-a1b2c3`). The dry-run preview
  shows `marker=HDV-dryrun`. With `run_marker.placement: none` the scripts receive no marker
  argument.
- Evaluation polls L1 → L2 → L3 (backoff 5 s up to 60 s) within the detection timeout
  (PT45M for DET-AD-001, PT30M for DET-AD-002/003), then checks the incident separately for
  up to PT45M. Most alerts appear within minutes; allow the full timeout.
- Exit code of `run --execute` is `0` **only** for `PASS`; `FAIL` and `INCONCLUSIVE` return
  `1`. A refused pre-flight still persists a run with `status=REFUSED` and a reason code, and
  creates no directory change.

## 5. Commands

Run from the repository root. On Windows execution hosts:

```powershell
$env:PYTHONPATH = "validator"
.\.venv\Scripts\python.exe -m hdv <command> [options]
```

On a read-only workstation (macOS/Linux) the same CLI is available as:

```bash
PYTHONPATH=validator .venv/bin/python -m hdv <command> [options]
```

Common options: `--root` (repo root), `--state` (default `<root>/.hdv/lab-state.json`),
`--db` (default `<root>/results/hdv.sqlite3`), `--inventory` (default
`<root>/lab.local.yml`), `--out` (default `<root>/reports/output`). SQLite databases,
`lab.local.yml` and reports are gitignored.

### 5.1 Read-only pre-flight (any host, live tokens)

```bash
PYTHONPATH=validator .venv/bin/python -m hdv preflight SCN-AD-002
```

It reports every check (`lab_clean`, `tenant_domain`, `isolation`, `telemetry_freshness`,
`rule_exists_enabled`, `licensing_gates`, `scenario_status`, `manual_approval`) and exits 0
only when all pass. It never changes Azure, the lab or SQLite.

### 5.2 Plan and dry-run preview (read-only, any host)

```bash
PYTHONPATH=validator .venv/bin/python -m hdv plan
PYTHONPATH=validator .venv/bin/python -m hdv run SCN-AD-001 --input replication_account=<REPLICATION_ACCOUNT>
PYTHONPATH=validator .venv/bin/python -m hdv run SCN-AD-002 --input service_account=svc-hdv-spn
PYTHONPATH=validator .venv/bin/python -m hdv run SCN-AD-003 --input group_name=<WATCHED_GROUP> --input member_sam=<LAB_USER>
```

Expected lines for each preview:

```text
DRY-RUN SCN-AD-00N marker=HDV-dryrun
  scenario: powershell scenarios/scripts/ad/<script>.ps1 <redacted arguments>
  cleanup: powershell scenarios/scripts/ad/<cleanup>.ps1 <redacted arguments>     # 001 and 003 only
  sweep: powershell scenarios/scripts/ad/<sweep>.ps1 <redacted arguments>       # 001 and 003 only
Nothing was executed; no lab state or database changes were made.
```

Dry-run previews make no Azure calls, start no script and write no state/DB/report.

### 5.3 SCN-AD-001 — DCSync via temporary replication rights (WEC22)

**Explicit owner GO is required before this command.** The script grants three replication
extended rights on the domain root, performs one DRS request as the dedicated account, and
leaves the rights for cleanup. The engine always runs cleanup afterwards; if cleanup fails
the lab becomes DIRTY.

Load the replication-account password into the engine process environment without echoing
it or writing it to a file (PowerShell):

```powershell
$sec = Read-Host -AsSecureString "HDV_REPLICATION_PASSWORD"
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try { $env:HDV_REPLICATION_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr); Remove-Variable sec, ptr }
```

Then run, on **WEC22**:

```powershell
$env:PYTHONPATH = "validator"
.\.venv\Scripts\python.exe -m hdv run SCN-AD-001 --execute --approve --operator <OPERATOR> --input replication_account=<REPLICATION_ACCOUNT>
Remove-Item Env:\HDV_REPLICATION_PASSWORD -ErrorAction SilentlyContinue
```

Without `HDV_REPLICATION_PASSWORD` the script refuses before any change (the engine invokes
PowerShell with `-NonInteractive`, so it cannot prompt). The password is never accepted as a
command-line argument.

Expected script stdout on success (stored in execution evidence):

```text
dcsync=true; replication_account=<REPLICATION_ACCOUNT>; domain=<AD_DNS_ROOT>; domain_controller=DC01.<AD_DNS_ROOT>; method=get-adreplaccount; aces_granted=3; started_utc=...; finished_utc=...
```

Expected cleanup stdout:

```text
removed=3; remaining=0; replication_account=<REPLICATION_ACCOUNT>; domain=<AD_DNS_ROOT>; started_utc=...; finished_utc=...
```

If the account is already clean, cleanup prints `already_clean=true; ...` and exits 0. If
the DRS request fails after granting rights, the script prints
`FAILED: <reason>; rollback=not_needed|succeeded(removed=3)|failed: ...` and exits 1; the
engine still runs cleanup.

Expected final CLI line on a green run:

```text
run=<RUN_ID> status=EVALUATED verdict=PASS reason=- cleanup=SUCCEEDED lab_state=CLEAN
  DET-AD-001: PASS reason=- <detail>
  report=<REPO_ROOT>/reports/output/run-<RUN_ID>.md <REPO_ROOT>/reports/output/run-<RUN_ID>.html
```

### 5.4 SCN-AD-002 — RC4 service ticket request (DC01)

No owner approval flag is needed (scenario is not `requires_manual_approval` and makes no
directory change). Run on **DC01**:

```powershell
$env:PYTHONPATH = "validator"
.\.venv\Scripts\python.exe -m hdv run SCN-AD-002 --execute --operator <OPERATOR> --input service_account=svc-hdv-spn
```

The script purges the current `klist` cache before the request, requests an RC4 service
ticket for the first matching SPN, and prints no ticket or secret. Expected stdout:

```text
requested=true; service_account=svc-hdv-spn; spn=<SPN>; domain=<AD_DNS_ROOT>; started_utc=...; finished_utc=...
```

Expected final CLI line on a green run:

```text
run=<RUN_ID> status=EVALUATED verdict=PASS reason=- cleanup=NOT_REQUIRED lab_state=CLEAN
  DET-AD-002: PASS reason=- <detail>
  report=...run-<RUN_ID>.md ...run-<RUN_ID>.html
```

There is no cleanup or sweep for this scenario.

### 5.5 SCN-AD-003 — add lab user to a watched group (DC01)

The operator session needs delegated/administrator rights on the watched lab test group; the
member is a dedicated low-privilege lab user. Run on **DC01**:

```powershell
$env:PYTHONPATH = "validator"
.\.venv\Scripts\python.exe -m hdv run SCN-AD-003 --execute --operator <OPERATOR> --input group_name=<WATCHED_GROUP> --input member_sam=<LAB_USER>
```

Expected script stdout:

```text
added=true; group=<WATCHED_GROUP>; member=<LAB_USER>; domain=<AD_DNS_ROOT>; started_utc=...; finished_utc=...
```

Expected cleanup stdout (idempotent):

```text
removed=true; group=<WATCHED_GROUP>; member=<LAB_USER>; domain=<AD_DNS_ROOT>; started_utc=...; finished_utc=...
```

If the membership is already absent cleanup prints `already_absent=true; ...` (or
`reason=group_not_found`) and exits 0. Expected final CLI line on a green run:

```text
run=<RUN_ID> status=EVALUATED verdict=PASS reason=- cleanup=SUCCEEDED lab_state=CLEAN
  DET-AD-003: PASS reason=- <detail>
  report=...run-<RUN_ID>.md ...run-<RUN_ID>.html
```

## 6. Sweep, DIRTY recovery and STOP

Sweep scripts print a final JSON line `{"found": N, "removed": M}`; errors exit 1. On the
appropriate Windows host:

```powershell
# Dry run: reports leftovers, changes nothing, never changes lab state.
.\.venv\Scripts\python.exe -m hdv sweep --scenario SCN-AD-001 --input replication_account=<REPLICATION_ACCOUNT>
# Real sweep: removes leftovers, then verifies; returns DIRTY to CLEAN only if zero remain.
.\.venv\Scripts\python.exe -m hdv sweep --scenario SCN-AD-001 --execute --operator <OPERATOR> --input replication_account=<REPLICATION_ACCOUNT>
.\.venv\Scripts\python.exe -m hdv sweep --scenario SCN-AD-003 --execute --operator <OPERATOR> --input member_sam=<LAB_USER>
```

Expected real sweep output with nothing left:

```text
sweep dry_run=False state_before=CLEAN state_after=CLEAN found=0 ok=True
  SCN-AD-001: found=0 removed=0 remaining=0 errors=-
```

A dry run always prints `ok=False`: only a real sweep with a clean verification pass can be
`ok=True`. **Do not run `sweep --execute` from a host without PowerShell/AD** — an executor
error marks the lab DIRTY.

- A cleanup failure or a scenario timeout/error/STOP during the run marks the lab DIRTY. A
  non-zero scenario exit with a successful cleanup leaves the lab CLEAN (verdict
  `INCONCLUSIVE` / `EXECUTION_ERROR`).
- While DIRTY, the next `run --execute` is refused with `LAB_NOT_CLEAN` until a successful
  real sweep clears it. If no sweep item covers the cause (for example SCN-AD-002), recovery
  needs the `LabState.mark_clean` Python API with a justification; there is no CLI command.
- `STOP`: create `<state dir>/STOP` to abort before the next run or during a run. The run is
  aborted as `INCONCLUSIVE` / `EXECUTION_ERROR` and the lab becomes DIRTY. Remove `STOP`
  only after recovery is complete.

## 7. Manual execution in the VM (`vmrun` / console) and recording

Use this only when the engine cannot run on the execution host. Copy **only**
`scenarios/scripts/ad/*.ps1` to `C:\hdv\scenarios\scripts\ad\` inside the VM; never copy
`lab.local.yml`, `.env*`, tokens, results or reports into a VM or into the repository.

From macOS (VMware Fusion), with the guest password typed by the operator and never stored:

```bash
VMRUN="/Applications/VMware Fusion.app/Contents/Library/vmrun"
"$VMRUN" -T fusion runProgramInGuest "/path/to/DC01.vmx" \
  -gu "<LAB-ADMIN>" -gp "<LAB-ADMIN-PASSWORD>" \
  powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass \
  -File "C:\hdv\scenarios\scripts\ad\Request-LabRc4ServiceTicket.ps1" -ServiceAccount svc-hdv-spn
```

SCN-AD-003 on DC01:

```bash
"$VMRUN" -T fusion runProgramInGuest "/path/to/DC01.vmx" \
  -gu "<LAB-ADMIN>" -gp "<LAB-ADMIN-PASSWORD>" \
  powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass \
  -File "C:\hdv\scenarios\scripts\ad\Add-LabGroupMember.ps1" \
  -GroupName <WATCHED_GROUP> -MemberSamAccountName <LAB_USER>
```

Cleanup and sweep (DC01; always run cleanup even if the scenario failed):

```bash
"$VMRUN" -T fusion runProgramInGuest "/path/to/DC01.vmx" \
  -gu "<LAB-ADMIN>" -gp "<LAB-ADMIN-PASSWORD>" \
  powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass \
  -File "C:\hdv\scenarios\scripts\ad\Remove-LabGroupMember.ps1" \
  -GroupName <WATCHED_GROUP> -MemberSamAccountName <LAB_USER>

"$VMRUN" -T fusion runProgramInGuest "/path/to/DC01.vmx" \
  -gu "<LAB-ADMIN>" -gp "<LAB-ADMIN-PASSWORD>" \
  powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass \
  -File "C:\hdv\scenarios\scripts\ad\Invoke-LabGroupMemberSweep.ps1" \
  -MemberSamAccountName <LAB_USER>
```

For **SCN-AD-001** run in the **WEC22** console (interactive secure password prompt; no
password in any command line):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\hdv\scenarios\scripts\ad\Invoke-LabDcsync.ps1" -ReplicationAccount <REPLICATION_ACCOUNT>
```

It prompts `Password for <account>@<domain>` with masked input. Preview first with the same
command plus `-WhatIf`; the preview needs no credential and changes nothing (it prints
`WOULD grant 3 replication extended rights then perform a DRS request; ...`). After the run,
always clean up and verify on WEC22 or DC01:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\hdv\scenarios\scripts\ad\Remove-LabReplicationRights.ps1" -ReplicationAccount <REPLICATION_ACCOUNT>
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\hdv\scenarios\scripts\ad\Invoke-LabReplicationRightsSweep.ps1" -ReplicationAccount <REPLICATION_ACCOUNT> -WhatIf
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\hdv\scenarios\scripts\ad\Invoke-LabReplicationRightsSweep.ps1" -ReplicationAccount <REPLICATION_ACCOUNT>
```

Return to the operator: scenario, host, exact stdout lines including `started_utc` /
`finished_utc`, exit code, and cleanup/sweep output. Never send passwords, tokens, ticket
content, tenant ID or subscription ID.

On the read-only workstation, save scenario/cleanup stdout and stderr in separate local files
(gitignored, deleted after the run) and record the execution with the CLI (timestamps must be
UTC with `Z` or an offset):

```bash
PYTHONPATH=validator .venv/bin/python -m hdv record SCN-AD-002 \
  --started-at <YYYY-MM-DDTHH:MM:SSZ> --finished-at <YYYY-MM-DDTHH:MM:SSZ> \
  --exit-code 0 --stdout-file <SCENARIO_STDOUT> --stderr-file <SCENARIO_STDERR> \
  --host DC01 --operator <OPERATOR> --input service_account=svc-hdv-spn
```

For SCN-AD-003 add cleanup evidence (`--cleanup-started-at`, `--cleanup-finished-at`,
`--cleanup-exit-code`, `--cleanup-stdout-file`, `--cleanup-stderr-file`) and inputs
`group_name=<WATCHED_GROUP> member_sam=<LAB_USER>`. For SCN-AD-001 add `--approve` and the
replication-account input; the temporary rights must be removed by the operator on WEC22
and the cleanup evidence supplied. `record` re-runs the fail-closed checks and refuses with
`LAB_NOT_CLEAN`/`PREFLIGHT_*` if the lab/inventory/telemetry/rule is not valid; a failed
cleanup marks the lab DIRTY. Sweep recovery stays explicit via `sweep --execute` (or the
Python API when no sweep covers the cause).

## 8. Reports and re-evaluation

```bash
PYTHONPATH=validator .venv/bin/python -m hdv report --run-id <RUN_ID> --redact <EXTRA_VALUE>
PYTHONPATH=validator .venv/bin/python -m hdv evaluate --run-id <RUN_ID>
```

`report` writes `run-<RUN_ID>.md`, `run-<RUN_ID>.html` and `attack-layer.json` under
`reports/output/` (gitignored) and prints their paths. The tenant ID from local inventory
and sensitive inputs are redacted automatically. `evaluate` re-evaluates an already
executed run from SQLite using the live read-only adapters; it does not work for a manual
VM run that has no execution row.

## 9. Safety checklist before and after each run

- [ ] Owner approval obtained for SCN-AD-001; no other Azure/Entra/AD baseline change.
- [ ] Lab CLEAN, STOP absent, rule enabled, isolation and telemetry fresh.
- [ ] Inputs are dedicated lab objects only (`hdv-*`, `svc-hdv-*`, `HDV-*`).
- [ ] No secret in arguments, files, repository, reports, evidence or chat.
- [ ] After the run: verdict and reason persisted, `lab_state=CLEAN`, cleanup `SUCCEEDED` or
      `NOT_REQUIRED`, sweep finds zero leftovers, report generated.
