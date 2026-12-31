"""Offline behaviour tests for scenarios/scripts/ad/*.ps1.

Runs only when PowerShell 7 (pwsh) is available (set HDV_PWSH or put pwsh on PATH).
No AD, VM, network or Azure resource is touched: ActiveDirectory cmdlets, ACLs and klist are
replaced by fakes backed by a temporary JSON state file.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
PWSH = os.environ.get("HDV_PWSH") or shutil.which("pwsh")
SCRIPTS_DIR = REPO_ROOT / "scenarios" / "scripts" / "ad"
SCRIPTS = sorted(SCRIPTS_DIR.glob("*.ps1"))

G_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
G_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
G_IN_FILTERED_SET = "89e95b76-444d-4c62-991a-0facbeda640c"
G_NOT_REPLICATION = "00000000-0000-0000-0000-0000000000ff"

pytestmark = pytest.mark.skipif(PWSH is None, reason="PowerShell 7 (pwsh) not available")


def ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def ps_args(args: list[str]) -> str:
    rendered: list[str] = []
    for token in args:
        if token.startswith("-") and len(token) > 1 and token[1:].replace("-", "").isalnum():
            rendered.append(token)
        else:
            rendered.append(ps_quote(token))
    return " ".join(rendered)


FAKE_HEADER = r"""
$ErrorActionPreference = 'Stop'

class FakeAcl {
    [System.Collections.ArrayList]$Access
    FakeAcl() { $this.Access = [System.Collections.ArrayList]::new() }
    [void] AddAccessRule([object]$rule) { [void]$this.Access.Add($rule) }
    [void] RemoveAccessRuleSpecific([object]$rule) {
        for ($i = $this.Access.Count - 1; $i -ge 0; $i--) {
            $item = $this.Access[$i]
            if (([string]$item.IdentityReference -eq [string]$rule.IdentityReference) -and
                ([string]$item.ObjectType -eq [string]$rule.ObjectType) -and
                ([int]$item.ActiveDirectoryRights -eq [int]$rule.ActiveDirectoryRights)) {
                $this.Access.RemoveAt($i)
            }
        }
    }
}

$global:StatePath = '__STATE_PATH__'
$global:LogPath = '__LOG_PATH__'

function Get-FakeState {
    return (Get-Content -Raw -LiteralPath $global:StatePath | ConvertFrom-Json)
}

function Save-FakeState {
    param([Parameter(Mandatory = $true)] [object] $State)
    $WhatIfPreference = $false
    $State | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $global:StatePath -Encoding UTF8
}

function Add-FakeLog {
    param([Parameter(Mandatory = $true)] [string] $Entry)
    $WhatIfPreference = $false
    Add-Content -LiteralPath $global:LogPath -Value $Entry
}

function Get-ADDomain {
    [CmdletBinding()] param()
    $s = Get-FakeState
    if ($s.options.failDomain) { throw 'fake Get-ADDomain failure' }
    return [pscustomobject]@{
        DNSRoot = [string]$s.domain.DNSRoot
        DistinguishedName = [string]$s.domain.DistinguishedName
        NetBIOSName = [string]$s.domain.NetBIOSName
    }
}

function Get-ADForest {
    [CmdletBinding()] param()
    $s = Get-FakeState
    return [pscustomobject]@{ Domains = @($s.forest.Domains | ForEach-Object { [string]$_ }) }
}

function Get-ADUser {
    [CmdletBinding()] param([string] $Identity, [object[]] $Properties)
    $s = Get-FakeState
    $prop = $s.users.PSObject.Properties[$Identity]
    if ($null -eq $prop) { return $null }
    Add-FakeLog "Get-ADUser $Identity"
    return $prop.Value
}

function Get-ADGroup {
    [CmdletBinding()] param([string] $Identity, [string] $Filter, [object[]] $Properties)
    $s = Get-FakeState
    if ($Identity) {
        if ($s.options.failGetGroup) { throw 'fake Get-ADGroup failure: access denied' }
        $prop = $s.groups.PSObject.Properties[$Identity]
        if ($null -eq $prop) { throw "Cannot find an object with identity: '$Identity'." }
        return [pscustomobject]@{ SamAccountName = $Identity; GroupCategory = [string]$prop.Value.GroupCategory }
    }
    if ($s.options.failGroupList) { throw 'fake Get-ADGroup list failure: access denied' }
    $out = @()
    foreach ($p in $s.groups.PSObject.Properties) {
        $out += [pscustomobject]@{ SamAccountName = $p.Name; GroupCategory = [string]$p.Value.GroupCategory }
    }
    return $out
}

function Get-ADGroupMember {
    [CmdletBinding()] param([string] $Identity)
    $s = Get-FakeState
    $prop = $s.groups.PSObject.Properties[$Identity]
    if ($null -eq $prop) { throw "Cannot find group '$Identity'." }
    $out = @()
    if ($null -ne $prop.Value.Members) {
        foreach ($m in @($prop.Value.Members)) {
            if ($null -ne $m -and [string]$m -ne '') { $out += [pscustomobject]@{ SamAccountName = [string]$m } }
        }
    }
    Add-FakeLog "Get-ADGroupMember $Identity"
    return $out
}

function Add-ADGroupMember {
    [CmdletBinding()] param([string] $Identity, [object[]] $Members, [switch] $Confirm)
    $s = Get-FakeState
    if ($s.options.failAdd) { throw 'fake Add-ADGroupMember failure' }
    $prop = $s.groups.PSObject.Properties[$Identity]
    if ($null -eq $prop) { throw "Cannot find group '$Identity'." }
    $current = @()
    if ($null -ne $prop.Value.Members) { $current = @($prop.Value.Members | ForEach-Object { [string]$_ }) }
    foreach ($m in $Members) { if ($current -notcontains [string]$m) { $current += [string]$m } }
    $prop.Value.Members = $current
    Save-FakeState $s
    Add-FakeLog "Add-ADGroupMember $Identity $($Members -join ',')"
}

function Remove-ADGroupMember {
    [CmdletBinding()] param([string] $Identity, [object[]] $Members, [switch] $Confirm)
    $s = Get-FakeState
    if ($s.options.failRemove) { throw 'fake Remove-ADGroupMember failure' }
    $prop = $s.groups.PSObject.Properties[$Identity]
    if ($null -eq $prop) { throw "Cannot find group '$Identity'." }
    $current = @()
    if ($null -ne $prop.Value.Members) { $current = @($prop.Value.Members | ForEach-Object { [string]$_ }) }
    $next = @()
    foreach ($entry in $current) { if ($Members -notcontains $entry) { $next += $entry } }
    if (-not $s.options.removeNoop) {
        $prop.Value.Members = $next
        Save-FakeState $s
    }
    Add-FakeLog "Remove-ADGroupMember $Identity $($Members -join ',')"
}

function Get-Acl {
    [CmdletBinding()] param([string] $Path)
    $s = Get-FakeState
    if ($s.options.failGetAcl) { throw 'fake Get-Acl failure' }
    $acl = [FakeAcl]::new()
    if ($null -ne $s.acl) {
        foreach ($r in @($s.acl)) {
            [void]$acl.Access.Add([pscustomobject]@{
                IdentityReference = [string]$r.IdentityReference
                ActiveDirectoryRights = [int]$r.ActiveDirectoryRights
                ObjectType = ([string]$r.ObjectType).ToLowerInvariant()
                AccessControlType = [string]$r.AccessControlType
            })
        }
    }
    Add-FakeLog "Get-Acl $Path"
    return $acl
}

function Set-Acl {
    [CmdletBinding()] param([string] $Path, [object] $AclObject)
    $s = Get-FakeState
    if ($s.options.failSetAcl) { throw 'fake Set-Acl failure' }
    Add-FakeLog "Set-Acl $Path"
    if ($s.options.setAclNoop) { return }
    $rules = @()
    foreach ($r in @($AclObject.Access)) {
        $rules += [pscustomobject]@{
            IdentityReference = [string]$r.IdentityReference
            ActiveDirectoryRights = [int]$r.ActiveDirectoryRights
            ObjectType = ([string]$r.ObjectType).ToLowerInvariant()
            AccessControlType = [string]$r.AccessControlType
        }
    }
    $s.acl = $rules
    Save-FakeState $s
}

function New-Object {
    if ([string]$args[0] -eq 'System.Security.Principal.SecurityIdentifier') {
        return [pscustomobject]@{ Value = [string]$args[1] }
    }
    $ctor = $args[1]
    $identity = $ctor[0]
    if ($null -ne $identity -and $null -ne $identity.PSObject.Properties['Value']) {
        $identity = $identity.Value
    }
    return [pscustomobject]@{
        IdentityReference = [string]$identity
        ActiveDirectoryRights = [int]$ctor[1]
        ObjectType = (([Guid]$ctor[3]).ToString())
        AccessControlType = [string]$ctor[2]
    }
}

__DRS_BLOCK__
"""

DRS_REPL = r"""
function Get-ADReplAccount {
    [CmdletBinding()] param([object[]] $SamAccountName, [string] $Server, [object] $Credential, [object[]] $Properties)
    $s = Get-FakeState
    Add-FakeLog "Get-ADReplAccount $($SamAccountName -join ',') $Server"
    if ($s.options.failDrs) { throw 'fake Get-ADReplAccount failure' }
    return [pscustomobject]@{ SecretMaterial = 'SECRET_SHOULD_NOT_BE_PRINTED' }
}
"""

DRS_SYNC = r"""
function Sync-ADObject {
    [CmdletBinding()] param([string] $Object, [string] $Source, [string] $Destination, [object] $Credential)
    $s = Get-FakeState
    Add-FakeLog "Sync-ADObject $Object $Source $Destination"
    if ($s.options.failDrs) { throw 'fake Sync-ADObject failure' }
    return [pscustomobject]@{ SecretMaterial = 'SECRET_SHOULD_NOT_BE_PRINTED' }
}
"""


def base_state() -> dict:
    return {
        "domain": {
            "DNSRoot": "AD.HDV.TEST",
            "DistinguishedName": "DC=ad,DC=hdv,DC=test",
            "NetBIOSName": "AD",
        },
        "forest": {"Domains": ["AD.HDV.TEST"]},
        "users": {
            "svc-hdv-spn": {
                "Enabled": True,
                "MemberOf": ["CN=Domain Users,CN=Users,DC=ad,DC=hdv,DC=test"],
                "msDS-SupportedEncryptionTypes": 4,
                "ServicePrincipalNames": ["svc-hdv-spn/DC01.ad.hdv.test"],
            },
            "hdv-labuser": {
                "Enabled": True,
                "MemberOf": ["CN=Domain Users,CN=Users,DC=ad,DC=hdv,DC=test"],
                "PrimaryGroupID": 513,
                "SID": "S-1-5-21-1000-1105",
                "ObjectSid": "S-1-5-21-1000-1105",
            },
            "hdv-repl": {
                "Enabled": True,
                "MemberOf": ["CN=Domain Users,CN=Users,DC=ad,DC=hdv,DC=test"],
                "PrimaryGroupID": 513,
                "SID": "S-1-5-21-1000-1205",
                "ObjectSid": "S-1-5-21-1000-1205",
            },
        },
        "groups": {},
        "acl": [],
        "options": {
            "failAdd": False,
            "failRemove": False,
            "removeNoop": False,
            "failGetGroup": False,
            "failGroupList": False,
            "failSetAcl": False,
            "setAclNoop": False,
            "failGetAcl": False,
            "failDomain": False,
            "failDrs": False,
        },
    }


def run_script(
    tmp_path: Path,
    script_name: str,
    args: list[str],
    state: dict,
    *,
    drs_block: str = DRS_REPL,
    env_overrides: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], dict, list[str]]:
    state_path = tmp_path / "state.json"
    log_path = tmp_path / "calls.log"
    if log_path.exists():
        log_path.unlink()
    state_path.write_text(json.dumps(state), encoding="utf-8")
    driver_path = tmp_path / "driver.ps1"
    header = FAKE_HEADER.replace("__STATE_PATH__", str(state_path)).replace("__LOG_PATH__", str(log_path))
    header = header.replace("__DRS_BLOCK__", drs_block)
    script_path = SCRIPTS_DIR / script_name
    call = f"& {ps_quote(str(script_path))}"
    rendered = ps_args(args)
    if rendered:
        call += " " + rendered
    driver_path.write_text(header + "\n" + call + "\n$code = $LASTEXITCODE\nif ($null -eq $code) { $code = 0 }\nexit $code\n", encoding="utf-8")
    env = os.environ.copy()
    env.pop("HDV_REPLICATION_PASSWORD", None)
    if env_overrides:
        env.update(env_overrides)
    result = subprocess.run(
        [PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(driver_path)],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    final_state = json.loads(state_path.read_text(encoding="utf-8"))
    log = log_path.read_text(encoding="utf-8").splitlines() if log_path.exists() else []
    return result, final_state, log


def make_klist(tmp_path: Path) -> Path:
    klist = tmp_path / "klist"
    klist.write_text(
        f"#!{sys.executable}\n"
        "import sys\nfrom pathlib import Path\n"
        "log = Path(__file__).with_suffix('.log')\n"
        "with log.open('a') as handle:\n"
        "    handle.write(' '.join(sys.argv[1:]) + '\\n')\n"
        "if len(sys.argv) > 1 and sys.argv[1] == 'get':\n"
        "    print('TICKET_MATERIAL_SHOULD_NOT_BE_PRINTED')\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    klist.chmod(klist.stat().st_mode | stat.S_IXUSR)
    return klist


def assert_single_refused(result: subprocess.CompletedProcess[str], fragment: str) -> None:
    output = result.stdout + result.stderr
    assert result.returncode == 1, output
    assert "REFUSED:" in output, output
    assert "REFUSED: REFUSED:" not in output, output
    assert fragment.lower() in output.lower(), output


# --------------------------------------------------------------------------- #
# Static parsing
# --------------------------------------------------------------------------- #
def test_expected_scenario_scripts_exist() -> None:
    assert {p.name for p in SCRIPTS} == {
        "Add-LabGroupMember.ps1",
        "Invoke-LabDcsync.ps1",
        "Invoke-LabGroupMemberSweep.ps1",
        "Invoke-LabReplicationRightsSweep.ps1",
        "Remove-LabGroupMember.ps1",
        "Remove-LabReplicationRights.ps1",
        "Request-LabRc4ServiceTicket.ps1",
    }


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_scenario_script_parses_without_errors(script: Path) -> None:
    command = (
        "$t=$null; $e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile("
        f"{ps_quote(str(script))}, [ref]$t, [ref]$e); $e | ForEach-Object {{ $_.Message }}; exit @($e).Count"
    )
    result = subprocess.run(
        [PWSH, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr


# --------------------------------------------------------------------------- #
# Request-LabRc4ServiceTicket.ps1 (SCN-AD-002)
# --------------------------------------------------------------------------- #
def test_rc4_whatif_changes_nothing(tmp_path: Path) -> None:
    klist = make_klist(tmp_path)
    result, _, log = run_script(
        tmp_path,
        "Request-LabRc4ServiceTicket.ps1",
        ["-ServiceAccount", "svc-hdv-spn", "-KlistPath", str(klist), "-WhatIf"],
        base_state(),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "WOULD request RC4 service ticket" in result.stdout
    assert log == ["Get-ADUser svc-hdv-spn"]
    assert not klist.with_suffix(".log").exists()


def test_rc4_real_requests_ticket_and_discards_material(tmp_path: Path) -> None:
    klist = make_klist(tmp_path)
    result, _, log = run_script(
        tmp_path,
        "Request-LabRc4ServiceTicket.ps1",
        ["-ServiceAccount", "svc-hdv-spn", "-KlistPath", str(klist)],
        base_state(),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "requested=true; service_account=svc-hdv-spn; spn=svc-hdv-spn/DC01.ad.hdv.test" in result.stdout
    assert "TICKET_MATERIAL_SHOULD_NOT_BE_PRINTED" not in result.stdout
    klist_log = klist.with_suffix(".log").read_text(encoding="utf-8").splitlines()
    assert klist_log == ["purge", "get svc-hdv-spn/DC01.ad.hdv.test", "purge"]


@pytest.mark.parametrize(
    ("account", "mutate", "fragment", "klist_path"),
    [
        ("Administrator", lambda s: None, "outside the dedicated lab namespace", False),
        ("svc-hdv-spn", lambda s: s["domain"].update(DNSRoot="corp.example.com"), "outside the isolated HDV lab namespace", False),
        ("svc-hdv-spn", lambda s: s["forest"].update(Domains=["AD.HDV.TEST", "other.hdv.test"]), "single lab domain", False),
        ("svc-hdv-spn", lambda s: s["users"]["svc-hdv-spn"].update(Enabled=False), "is disabled", False),
        (
            "svc-hdv-spn",
            lambda s: s["users"]["svc-hdv-spn"].update(MemberOf=["CN=Domain Admins,CN=Users,DC=ad,DC=hdv,DC=test"]),
            "privileged built-in group",
            False,
        ),
        ("svc-hdv-spn", lambda s: s["users"]["svc-hdv-spn"].update({"msDS-SupportedEncryptionTypes": 24}), "RC4-only", False),
        ("svc-hdv-spn", lambda s: s["users"]["svc-hdv-spn"].pop("msDS-SupportedEncryptionTypes"), "no msDS-SupportedEncryptionTypes", False),
        ("svc-hdv-spn", lambda s: s["users"]["svc-hdv-spn"].update(ServicePrincipalNames=[]), "has no servicePrincipalName", False),
        ("svc-hdv-spn", lambda s: s["users"]["svc-hdv-spn"].update(ServicePrincipalNames=["HTTP/other.ad.hdv.test"]), "no SPN belongs", False),
        ("svc-hdv-spn", lambda s: s["users"].pop("svc-hdv-spn"), "was not found", False),
        ("svc-hdv-spn", lambda s: None, "klist executable not found", True),
    ],
)
def test_rc4_refusals(tmp_path: Path, account, mutate, fragment, klist_path) -> None:
    state = base_state()
    mutate(state)
    klist = make_klist(tmp_path)
    klist_arg = str(tmp_path / "missing-klist") if klist_path else str(klist)
    result, _, _ = run_script(
        tmp_path,
        "Request-LabRc4ServiceTicket.ps1",
        ["-ServiceAccount", account, "-KlistPath", klist_arg],
        state,
    )
    assert_single_refused(result, fragment)
    assert not klist.with_suffix(".log").exists()


# --------------------------------------------------------------------------- #
# Add-LabGroupMember.ps1 / Remove-LabGroupMember.ps1 / Invoke-LabGroupMemberSweep.ps1 (SCN-AD-003)
# --------------------------------------------------------------------------- #
def group_state() -> dict:
    state = base_state()
    state["groups"] = {
        "HDV-Groupe-Surveille": {"GroupCategory": "Security", "Members": []},
        "HDV-Other": {"GroupCategory": "Security", "Members": []},
        "Some-Distro": {"GroupCategory": "Distribution", "Members": []},
    }
    return state


def test_group_add_whatif_changes_nothing(tmp_path: Path) -> None:
    result, state, log = run_script(
        tmp_path,
        "Add-LabGroupMember.ps1",
        ["-GroupName", "HDV-Groupe-Surveille", "-MemberSamAccountName", "hdv-labuser", "-WhatIf"],
        group_state(),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "WOULD add hdv-labuser to HDV-Groupe-Surveille" in result.stdout
    assert state["groups"]["HDV-Groupe-Surveille"]["Members"] == []
    assert not any(line.startswith("Add-ADGroupMember") for line in log)


def test_group_add_real_adds_member(tmp_path: Path) -> None:
    result, state, log = run_script(
        tmp_path,
        "Add-LabGroupMember.ps1",
        ["-GroupName", "HDV-Groupe-Surveille", "-MemberSamAccountName", "hdv-labuser"],
        group_state(),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "added=true; group=HDV-Groupe-Surveille; member=hdv-labuser" in result.stdout
    assert state["groups"]["HDV-Groupe-Surveille"]["Members"] == ["hdv-labuser"]
    assert any(line.startswith("Add-ADGroupMember HDV-Groupe-Surveille hdv-labuser") for line in log)


@pytest.mark.parametrize(
    ("group", "member", "mutate", "fragment"),
    [
        ("Domain Admins", "hdv-labuser", lambda s: None, "outside the lab namespace"),
        ("HDV-Groupe-Surveille", "Administrator", lambda s: None, "outside the lab namespace"),
        ("HDV-Groupe-Surveille", "hdv-labuser", lambda s: s["groups"]["HDV-Groupe-Surveille"].update(Members=["hdv-labuser"]), "already a member"),
        ("HDV-Groupe-Surveille", "hdv-labuser", lambda s: s["groups"]["HDV-Groupe-Surveille"].update(GroupCategory="Distribution"), "not a security group"),
        ("HDV-Missing", "hdv-labuser", lambda s: None, "Cannot find an object"),
        ("HDV-Groupe-Surveille", "hdv-labuser", lambda s: s["users"]["hdv-labuser"].update(Enabled=False), "is disabled"),
        ("HDV-Groupe-Surveille", "hdv-nope", lambda s: None, "was not found"),
        ("HDV-Groupe-Surveille", "hdv-labuser", lambda s: s.update(domain={"DNSRoot": "corp.example.com", "DistinguishedName": "DC=corp,DC=example,DC=com", "NetBIOSName": "CORP"}), "outside the isolated HDV lab namespace"),
        ("HDV-Groupe-Surveille", "hdv-labuser", lambda s: s["options"].update(failAdd=True), "fake Add-ADGroupMember failure"),
    ],
)
def test_group_add_refusals_and_failures(tmp_path: Path, group, member, mutate, fragment) -> None:
    state = group_state()
    mutate(state)
    result, final_state, log = run_script(
        tmp_path,
        "Add-LabGroupMember.ps1",
        ["-GroupName", group, "-MemberSamAccountName", member],
        state,
    )
    if "fake Add-ADGroupMember failure" in fragment:
        assert result.returncode == 1, result.stdout + result.stderr
        assert f"FAILED: {fragment}" in result.stdout
    else:
        assert_single_refused(result, fragment)


def test_group_remove_real_removes_member(tmp_path: Path) -> None:
    state = group_state()
    state["groups"]["HDV-Groupe-Surveille"]["Members"] = ["hdv-labuser", "hdv-other"]
    result, final_state, log = run_script(
        tmp_path,
        "Remove-LabGroupMember.ps1",
        ["-GroupName", "HDV-Groupe-Surveille", "-MemberSamAccountName", "hdv-labuser"],
        state,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "removed=true; group=HDV-Groupe-Surveille; member=hdv-labuser" in result.stdout
    assert final_state["groups"]["HDV-Groupe-Surveille"]["Members"] == ["hdv-other"]
    assert any(line.startswith("Remove-ADGroupMember HDV-Groupe-Surveille hdv-labuser") for line in log)


def test_group_remove_whatif_changes_nothing(tmp_path: Path) -> None:
    state = group_state()
    state["groups"]["HDV-Groupe-Surveille"]["Members"] = ["hdv-labuser"]
    result, final_state, log = run_script(
        tmp_path,
        "Remove-LabGroupMember.ps1",
        ["-GroupName", "HDV-Groupe-Surveille", "-MemberSamAccountName", "hdv-labuser", "-WhatIf"],
        state,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "WOULD remove hdv-labuser from HDV-Groupe-Surveille" in result.stdout
    assert final_state["groups"]["HDV-Groupe-Surveille"]["Members"] == ["hdv-labuser"]
    assert not any(line.startswith("Remove-ADGroupMember") for line in log)


def test_group_remove_already_absent_and_missing_group(tmp_path: Path) -> None:
    state = group_state()
    result, _, log = run_script(
        tmp_path,
        "Remove-LabGroupMember.ps1",
        ["-GroupName", "HDV-Groupe-Surveille", "-MemberSamAccountName", "hdv-labuser"],
        state,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "already_absent=true; group=HDV-Groupe-Surveille; member=hdv-labuser" in result.stdout
    assert "reason=group_not_found" not in result.stdout
    assert not any(line.startswith("Remove-ADGroupMember") for line in log)

    state = group_state()
    state["groups"] = {}
    result, _, log = run_script(
        tmp_path,
        "Remove-LabGroupMember.ps1",
        ["-GroupName", "HDV-Groupe-Surveille", "-MemberSamAccountName", "hdv-labuser"],
        state,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "already_absent=true; group=HDV-Groupe-Surveille; member=hdv-labuser; reason=group_not_found" in result.stdout
    assert not any(line.startswith("Remove-ADGroupMember") for line in log)


@pytest.mark.parametrize(
    ("group", "member", "mutate", "expected"),
    [
        ("Domain Admins", "hdv-labuser", lambda s: None, "refused"),
        ("HDV-Groupe-Surveille", "Administrator", lambda s: None, "refused"),
        ("HDV-Groupe-Surveille", "hdv-labuser", lambda s: s["options"].update(failGetGroup=True), "refused"),
        ("HDV-Groupe-Surveille", "hdv-labuser", lambda s: s["options"].update(failRemove=True), "failed"),
        ("HDV-Groupe-Surveille", "hdv-labuser", lambda s: s["options"].update(removeNoop=True), "failed"),
        ("HDV-Groupe-Surveille", "hdv-labuser", lambda s: s.update(forest={"Domains": ["AD.HDV.TEST", "other.hdv.test"]}), "refused"),
    ],
)
def test_group_remove_refusals_and_failures(tmp_path: Path, group, member, mutate, expected) -> None:
    state = group_state()
    state["groups"]["HDV-Groupe-Surveille"]["Members"] = ["hdv-labuser"]
    mutate(state)
    result, _, _ = run_script(
        tmp_path,
        "Remove-LabGroupMember.ps1",
        ["-GroupName", group, "-MemberSamAccountName", member],
        state,
    )
    if expected == "refused":
        output = result.stdout + result.stderr
        assert result.returncode == 1, output
        assert "REFUSED:" in output and "REFUSED: REFUSED:" not in output, output
    else:
        assert result.returncode == 1, result.stdout + result.stderr
        assert "FAILED:" in result.stdout


def sweep_group_state() -> dict:
    state = base_state()
    state["groups"] = {
        "HDV-Groupe-Surveille": {"GroupCategory": "Security", "Members": ["hdv-labuser", "other"]},
        "HDV-Other": {"GroupCategory": "Security", "Members": ["hdv-labuser"]},
        "HDV-Clean": {"GroupCategory": "Security", "Members": ["someone"]},
        "Other-Group": {"GroupCategory": "Security", "Members": ["hdv-labuser"]},
    }
    return state


def test_group_sweep_whatif_reports_found_without_changes(tmp_path: Path) -> None:
    result, final_state, log = run_script(
        tmp_path,
        "Invoke-LabGroupMemberSweep.ps1",
        ["-MemberSamAccountName", "hdv-labuser", "-WhatIf"],
        sweep_group_state(),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip().splitlines()[-1] == '{"found":2,"removed":0}'
    assert final_state["groups"] == sweep_group_state()["groups"]
    assert not any(line.startswith("Remove-ADGroupMember") for line in log)


def test_group_sweep_real_is_idempotent(tmp_path: Path) -> None:
    result, final_state, log = run_script(
        tmp_path,
        "Invoke-LabGroupMemberSweep.ps1",
        ["-MemberSamAccountName", "hdv-labuser"],
        sweep_group_state(),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip().splitlines()[-1] == '{"found":2,"removed":2}'
    assert final_state["groups"]["HDV-Groupe-Surveille"]["Members"] == ["other"]
    assert final_state["groups"]["HDV-Other"]["Members"] == []
    assert final_state["groups"]["HDV-Clean"]["Members"] == ["someone"]
    assert final_state["groups"]["Other-Group"]["Members"] == ["hdv-labuser"]
    assert len([line for line in log if line.startswith("Remove-ADGroupMember")]) == 2

    again, final_again, log_again = run_script(
        tmp_path,
        "Invoke-LabGroupMemberSweep.ps1",
        ["-MemberSamAccountName", "hdv-labuser"],
        final_state,
    )
    assert again.returncode == 0, again.stdout + again.stderr
    assert again.stdout.strip().splitlines()[-1] == '{"found":0,"removed":0}'
    assert final_again == final_state
    assert not any(line.startswith("Remove-ADGroupMember") for line in log_again)


@pytest.mark.parametrize(
    ("member", "mutate", "expected"),
    [
        ("Administrator", lambda s: None, "refused"),
        ("hdv-labuser", lambda s: s.update(domain={"DNSRoot": "corp.example.com", "DistinguishedName": "DC=corp,DC=example,DC=com", "NetBIOSName": "CORP"}), "refused"),
        ("hdv-labuser", lambda s: s["options"].update(failGroupList=True), "refused"),
        ("hdv-labuser", lambda s: s["options"].update(failRemove=True), "failed"),
    ],
)
def test_group_sweep_refusals_and_failures(tmp_path: Path, member, mutate, expected) -> None:
    state = sweep_group_state()
    mutate(state)
    result, _, _ = run_script(
        tmp_path,
        "Invoke-LabGroupMemberSweep.ps1",
        ["-MemberSamAccountName", member],
        state,
    )
    assert result.returncode == 1, result.stdout + result.stderr
    if expected == "refused":
        assert "REFUSED:" in result.stdout and "REFUSED: REFUSED:" not in result.stdout
    else:
        assert "FAILED:" in result.stdout
        assert not result.stdout.strip().splitlines()[-1].startswith("{")


# --------------------------------------------------------------------------- #
# Replication rights scripts (SCN-AD-001)
# --------------------------------------------------------------------------- #
def ace(identity: str, object_type: str = G_GET_CHANGES_ALL, rights: int = 256, access: str = "Allow") -> dict:
    return {
        "IdentityReference": identity,
        "ActiveDirectoryRights": rights,
        "ObjectType": object_type,
        "AccessControlType": access,
    }


TARGET_SID = "S-1-5-21-1000-1205"
OTHER_SID = "S-1-5-21-1000-9999"
DOMAIN_ADMINS_SID = "S-1-5-21-1000-512"


def replication_acl_state() -> dict:
    state = base_state()
    state["acl"] = [
        ace(TARGET_SID, G_GET_CHANGES),
        ace(DOMAIN_ADMINS_SID, G_GET_CHANGES_ALL, 983551),
        ace(TARGET_SID, G_GET_CHANGES_ALL),
        ace(OTHER_SID, G_GET_CHANGES_ALL),
        ace(TARGET_SID, G_IN_FILTERED_SET),
        ace(TARGET_SID, G_NOT_REPLICATION, 256),
        ace(TARGET_SID, G_GET_CHANGES_ALL, 16),
        ace("AD\\HDV-REPL", G_IN_FILTERED_SET),
    ]
    return state


def target_replication_rule_count(state: dict) -> int:
    count = 0
    for rule in state["acl"]:
        identity = rule["IdentityReference"].upper()
        is_target = identity == TARGET_SID.upper() or identity.endswith("\\HDV-REPL")
        rights = int(rule["ActiveDirectoryRights"])
        is_repl = (rights & 256) != 0 and rule["ObjectType"].lower() in {
            G_GET_CHANGES,
            G_GET_CHANGES_ALL,
            G_IN_FILTERED_SET,
        } and rule["AccessControlType"] == "Allow"
        if is_target and is_repl:
            count += 1
    return count


def test_replication_cleanup_whatif_changes_nothing(tmp_path: Path) -> None:
    state = replication_acl_state()
    before = copy.deepcopy(state["acl"])
    result, final_state, log = run_script(
        tmp_path,
        "Remove-LabReplicationRights.ps1",
        ["-ReplicationAccount", "hdv-repl", "-WhatIf"],
        state,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "WOULD remove 4 replication ACE(s) for hdv-repl" in result.stdout
    assert final_state["acl"] == before
    assert not any(line.startswith("Set-Acl") for line in log)


def test_replication_cleanup_real_removes_only_target_aces(tmp_path: Path) -> None:
    state = replication_acl_state()
    result, final_state, log = run_script(
        tmp_path,
        "Remove-LabReplicationRights.ps1",
        ["-ReplicationAccount", "hdv-repl"],
        state,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "removed=4; remaining=0; replication_account=hdv-repl" in result.stdout
    assert target_replication_rule_count(final_state) == 0
    assert len(final_state["acl"]) == len(state["acl"]) - 4
    assert any(rule["IdentityReference"] == OTHER_SID for rule in final_state["acl"])
    assert any(rule["IdentityReference"] == DOMAIN_ADMINS_SID for rule in final_state["acl"])
    assert any(rule["IdentityReference"] == TARGET_SID and rule["ObjectType"] == G_NOT_REPLICATION for rule in final_state["acl"])
    assert any(rule["IdentityReference"] == TARGET_SID and rule["ActiveDirectoryRights"] == 16 for rule in final_state["acl"])
    assert len([line for line in log if line.startswith("Set-Acl")]) == 1


def test_replication_cleanup_already_clean(tmp_path: Path) -> None:
    state = base_state()
    state["acl"] = [ace(OTHER_SID, G_GET_CHANGES_ALL), ace(DOMAIN_ADMINS_SID, G_GET_CHANGES_ALL, 983551)]
    result, final_state, log = run_script(
        tmp_path,
        "Remove-LabReplicationRights.ps1",
        ["-ReplicationAccount", "hdv-repl"],
        state,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "already_clean=true; replication_account=hdv-repl; domain=AD.HDV.TEST" in result.stdout
    assert final_state["acl"] == state["acl"]
    assert not any(line.startswith("Set-Acl") for line in log)


@pytest.mark.parametrize(
    ("account", "mutate", "expected"),
    [
        ("Administrator", lambda s: None, "refused"),
        ("svc-other", lambda s: None, "refused"),
        ("hdv-nope", lambda s: None, "refused"),
        ("hdv-repl", lambda s: s["options"].update(failGetAcl=True), "refused"),
        ("hdv-repl", lambda s: s["options"].update(failSetAcl=True), "failed"),
        ("hdv-repl", lambda s: s["options"].update(setAclNoop=True), "failed"),
        ("hdv-repl", lambda s: s["domain"].update(DNSRoot="corp.example.com"), "refused"),
        ("hdv-repl", lambda s: s["forest"].update(Domains=["AD.HDV.TEST", "other.hdv.test"]), "refused"),
    ],
)
def test_replication_cleanup_refusals_and_failures(tmp_path: Path, account, mutate, expected) -> None:
    state = replication_acl_state()
    mutate(state)
    result, _, _ = run_script(
        tmp_path,
        "Remove-LabReplicationRights.ps1",
        ["-ReplicationAccount", account],
        state,
    )
    assert result.returncode == 1, result.stdout + result.stderr
    if expected == "refused":
        output = result.stdout + result.stderr
        assert "REFUSED:" in output and "REFUSED: REFUSED:" not in output, output
    else:
        assert "FAILED:" in result.stdout, result.stdout + result.stderr


def test_replication_sweep_whatif_and_real_are_idempotent(tmp_path: Path) -> None:
    state = replication_acl_state()
    before = copy.deepcopy(state["acl"])
    whatif, final_whatif, log = run_script(
        tmp_path,
        "Invoke-LabReplicationRightsSweep.ps1",
        ["-ReplicationAccount", "hdv-repl", "-WhatIf"],
        state,
    )
    assert whatif.returncode == 0, whatif.stdout + whatif.stderr
    assert whatif.stdout.strip().splitlines()[-1] == '{"found":4,"removed":0}'
    assert final_whatif["acl"] == before
    assert not any(line.startswith("Set-Acl") for line in log)

    real, final_real, log = run_script(
        tmp_path,
        "Invoke-LabReplicationRightsSweep.ps1",
        ["-ReplicationAccount", "hdv-repl"],
        state,
    )
    assert real.returncode == 0, real.stdout + real.stderr
    assert real.stdout.strip().splitlines()[-1] == '{"found":4,"removed":4}'
    assert target_replication_rule_count(final_real) == 0
    assert len(final_real["acl"]) == len(before) - 4
    assert len([line for line in log if line.startswith("Set-Acl")]) == 1

    again, final_again, log_again = run_script(
        tmp_path,
        "Invoke-LabReplicationRightsSweep.ps1",
        ["-ReplicationAccount", "hdv-repl"],
        final_real,
    )
    assert again.returncode == 0, again.stdout + again.stderr
    assert again.stdout.strip().splitlines()[-1] == '{"found":0,"removed":0}'
    assert final_again == final_real
    assert not any(line.startswith("Set-Acl") for line in log_again)


def test_replication_sweep_no_aces(tmp_path: Path) -> None:
    state = base_state()
    result, final_state, log = run_script(
        tmp_path,
        "Invoke-LabReplicationRightsSweep.ps1",
        ["-ReplicationAccount", "hdv-repl"],
        state,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip().splitlines()[-1] == '{"found":0,"removed":0}'
    assert final_state == state
    assert not any(line.startswith("Set-Acl") for line in log)


@pytest.mark.parametrize(
    ("account", "mutate", "expected"),
    [
        ("Administrator", lambda s: None, "refused"),
        ("hdv-nope", lambda s: None, "refused"),
        ("hdv-repl", lambda s: s["options"].update(failGetAcl=True), "refused"),
        ("hdv-repl", lambda s: s["domain"].update(DNSRoot="corp.example.com"), "refused"),
        ("hdv-repl", lambda s: s["options"].update(failSetAcl=True), "failed"),
        ("hdv-repl", lambda s: s["options"].update(setAclNoop=True), "failed"),
    ],
)
def test_replication_sweep_refusals_and_failures(tmp_path: Path, account, mutate, expected) -> None:
    state = replication_acl_state()
    mutate(state)
    result, _, _ = run_script(
        tmp_path,
        "Invoke-LabReplicationRightsSweep.ps1",
        ["-ReplicationAccount", account],
        state,
    )
    assert result.returncode == 1, result.stdout + result.stderr
    if expected == "refused":
        output = result.stdout + result.stderr
        assert "REFUSED:" in output and "REFUSED: REFUSED:" not in output, output
        assert not result.stdout.strip().splitlines()[-1].startswith("{")
    else:
        assert "FAILED:" in result.stdout, result.stdout + result.stderr
        assert not result.stdout.strip().splitlines()[-1].startswith("{")


# --------------------------------------------------------------------------- #
# Invoke-LabDcsync.ps1 (SCN-AD-001)
# --------------------------------------------------------------------------- #
def test_dcsync_whatif_needs_no_credential_and_changes_nothing(tmp_path: Path) -> None:
    result, final_state, log = run_script(
        tmp_path,
        "Invoke-LabDcsync.ps1",
        ["-ReplicationAccount", "hdv-repl", "-WhatIf"],
        base_state(),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "WOULD grant 3 replication extended rights then perform a DRS request" in result.stdout
    assert "replication_account=hdv-repl; domain=AD.HDV.TEST; domain_controller=DC01.ad.hdv.test; method=get-adreplaccount" in result.stdout
    assert final_state["acl"] == []
    assert not any(line.startswith("Set-Acl") for line in log)
    assert not any(line.startswith("Get-ADReplAccount") for line in log)


def test_dcsync_real_grants_rights_and_requests_replication_without_printing_material(tmp_path: Path) -> None:
    result, final_state, log = run_script(
        tmp_path,
        "Invoke-LabDcsync.ps1",
        ["-ReplicationAccount", "hdv-repl"],
        base_state(),
        env_overrides={"HDV_REPLICATION_PASSWORD": "fake-test-password"},
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert "dcsync=true; replication_account=hdv-repl; domain=AD.HDV.TEST; domain_controller=DC01.ad.hdv.test; method=get-adreplaccount; aces_granted=3" in result.stdout
    assert "SECRET_SHOULD_NOT_BE_PRINTED" not in output
    assert "fake-test-password" not in output
    assert sorted(rule["ObjectType"] for rule in final_state["acl"]) == sorted(
        [G_GET_CHANGES, G_GET_CHANGES_ALL, G_IN_FILTERED_SET]
    )
    assert all(rule["IdentityReference"] == TARGET_SID for rule in final_state["acl"])
    assert all(rule["ActiveDirectoryRights"] == 256 and rule["AccessControlType"] == "Allow" for rule in final_state["acl"])
    assert any(line.startswith("Get-ADReplAccount hdv-repl DC01.ad.hdv.test") for line in log)
    assert any(line.startswith("Set-Acl") for line in log)


def test_dcsync_fallback_to_sync_adobject(tmp_path: Path) -> None:
    result, final_state, log = run_script(
        tmp_path,
        "Invoke-LabDcsync.ps1",
        ["-ReplicationAccount", "hdv-repl"],
        base_state(),
        drs_block=DRS_SYNC,
        env_overrides={"HDV_REPLICATION_PASSWORD": "fake-test-password"},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "method=sync-adobject; aces_granted=3" in result.stdout
    assert "SECRET_SHOULD_NOT_BE_PRINTED" not in result.stdout
    assert any(line.startswith("Sync-ADObject DC=ad,DC=hdv,DC=test DC01.ad.hdv.test DC01.ad.hdv.test") for line in log)
    assert len(final_state["acl"]) == 3


def test_dcsync_without_credential_refuses_before_changes(tmp_path: Path) -> None:
    result, final_state, log = run_script(
        tmp_path,
        "Invoke-LabDcsync.ps1",
        ["-ReplicationAccount", "hdv-repl"],
        base_state(),
    )
    assert_single_refused(result, "no credential")
    assert final_state["acl"] == []
    assert not any(line.startswith("Set-Acl") for line in log)
    assert not any(line.startswith("Get-ADReplAccount") for line in log)


def test_dcsync_drs_failure_rolls_back_rights(tmp_path: Path) -> None:
    state = base_state()
    state["options"]["failDrs"] = True
    result, final_state, _ = run_script(
        tmp_path,
        "Invoke-LabDcsync.ps1",
        ["-ReplicationAccount", "hdv-repl"],
        state,
        env_overrides={"HDV_REPLICATION_PASSWORD": "fake-test-password"},
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert "FAILED: fake Get-ADReplAccount failure; rollback=succeeded(removed=3)" in result.stdout
    assert "fake-test-password" not in result.stdout
    assert final_state["acl"] == []


def test_dcsync_set_acl_failure_is_reported_without_rollback_claim(tmp_path: Path) -> None:
    state = base_state()
    state["options"]["failSetAcl"] = True
    result, final_state, _ = run_script(
        tmp_path,
        "Invoke-LabDcsync.ps1",
        ["-ReplicationAccount", "hdv-repl"],
        state,
        env_overrides={"HDV_REPLICATION_PASSWORD": "fake-test-password"},
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert "FAILED: fake Set-Acl failure; rollback=not_needed" in result.stdout
    assert final_state["acl"] == []


def test_dcsync_without_drs_cmdlet_refuses(tmp_path: Path) -> None:
    result, final_state, _ = run_script(
        tmp_path,
        "Invoke-LabDcsync.ps1",
        ["-ReplicationAccount", "hdv-repl", "-WhatIf"],
        base_state(),
        drs_block="",
    )
    assert_single_refused(result, "no DRS request cmdlet is available")
    assert final_state["acl"] == []


@pytest.mark.parametrize(
    ("account", "mutate", "fragment"),
    [
        ("Administrator", lambda s: None, "outside the lab namespace"),
        ("svc-other", lambda s: None, "outside the lab namespace"),
        ("hdv-nope", lambda s: None, "was not found"),
        ("hdv-repl", lambda s: s["users"]["hdv-repl"].update(Enabled=False), "is disabled"),
        (
            "hdv-repl",
            lambda s: s["users"]["hdv-repl"].update(MemberOf=["CN=Domain Admins,CN=Users,DC=ad,DC=hdv,DC=test"]),
            "privileged built-in group",
        ),
        ("hdv-repl", lambda s: s["users"]["hdv-repl"].update(PrimaryGroupID=512), "privileged or domain-controller primary group"),
        ("hdv-repl", lambda s: s["acl"].append(ace(TARGET_SID, G_GET_CHANGES_ALL)), "already holds 1 replication ACE"),
        ("hdv-repl", lambda s: s["domain"].update(DNSRoot="corp.example.com"), "outside the isolated HDV lab namespace"),
        ("hdv-repl", lambda s: s["forest"].update(Domains=["AD.HDV.TEST", "other.hdv.test"]), "single lab domain"),
        ("hdv-repl", lambda s: s["options"].update(failDomain=True), "fake Get-ADDomain failure"),
    ],
)
def test_dcsync_refusals(tmp_path: Path, account, mutate, fragment) -> None:
    state = base_state()
    mutate(state)
    result, final_state, log = run_script(
        tmp_path,
        "Invoke-LabDcsync.ps1",
        ["-ReplicationAccount", account, "-WhatIf"],
        state,
    )
    assert_single_refused(result, fragment)
    assert final_state["acl"] == state["acl"]
    assert not any(line.startswith("Set-Acl") for line in log)
