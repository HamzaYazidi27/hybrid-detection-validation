#Requires -Version 5.1
<#
.SYNOPSIS
    Requests an RC4 Kerberos service ticket for the dedicated lab SPN account (SCN-AD-002).

.DESCRIPTION
    Runs on the lab domain controller (DC01). It purges the current logon's Kerberos ticket
    cache, requests a service ticket for the configured SPN of the dedicated lab service
    account, and purges the cache again. It changes no directory object, group or ACL.

    FAIL-CLOSED PREFLIGHT (nothing is requested unless every check passes):
      - the live AD domain is the single-domain HDV lab domain (*.hdv.test);
      - the service account matches the dedicated lab namespace svc-hdv-*;
      - the account exists, is enabled, is not a privileged built-in group member, has an SPN
        starting with its sAMAccountName, and is configured RC4-only
        (msDS-SupportedEncryptionTypes = 4).

    -WhatIf prints the plan and touches neither the ticket cache nor the network.

.EXAMPLE
    .\Request-LabRc4ServiceTicket.ps1 -ServiceAccount svc-hdv-spn -WhatIf

.EXAMPLE
    .\Request-LabRc4ServiceTicket.ps1 -ServiceAccount svc-hdv-spn
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $ServiceAccount,

    [ValidateNotNullOrEmpty()]
    [string] $KlistPath = 'klist.exe'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-HdvUtcNow {
    return (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Assert-HdvLabServiceAccount {
    param([Parameter(Mandatory = $true)] [string] $Value)
    if ($Value -cnotmatch '^svc-hdv-[A-Za-z0-9-]{1,12}$') {
        throw "REFUSED: service account '$Value' is outside the dedicated lab namespace (expected svc-hdv-*)."
    }
    return $Value
}

function Assert-HdvActiveDirectoryAvailable {
    if (-not (Get-Command -Name Get-ADDomain -ErrorAction SilentlyContinue)) {
        try {
            Import-Module -Name ActiveDirectory -ErrorAction Stop
        }
        catch {
            throw "REFUSED: the ActiveDirectory PowerShell module is required: $($_.Exception.Message)"
        }
    }
    foreach ($name in @('Get-ADDomain', 'Get-ADForest', 'Get-ADUser')) {
        if (-not (Get-Command -Name $name -ErrorAction SilentlyContinue)) {
            throw "REFUSED: required ActiveDirectory cmdlet '$name' is not available."
        }
    }
}

function Get-HdvLabDomain {
    $domain = Get-ADDomain -ErrorAction Stop
    if ($null -eq $domain) {
        throw 'REFUSED: Get-ADDomain returned no domain.'
    }
    $dns = ([string]$domain.DNSRoot).Trim().TrimEnd('.').ToLowerInvariant()
    if ($dns -notmatch '(^|\.)hdv\.test$') {
        throw "REFUSED: live AD domain '$dns' is outside the isolated HDV lab namespace (*.hdv.test)."
    }
    $forest = Get-ADForest -ErrorAction Stop
    $domains = @($forest.Domains | ForEach-Object { ([string]$_).Trim().TrimEnd('.').ToLowerInvariant() })
    if ($domains.Count -ne 1 -or $domains[0] -ne $dns) {
        throw "REFUSED: the forest must contain exactly the single lab domain '$dns' (found: $($domains -join ', '))."
    }
    return $domain
}

function Get-HdvPropertyValue {
    param(
        [Parameter(Mandatory = $true)] [object] $Object,
        [Parameter(Mandatory = $true)] [string] $Name
    )
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

try {
    $ServiceAccount = Assert-HdvLabServiceAccount -Value $ServiceAccount
    Assert-HdvActiveDirectoryAvailable
    if (-not (Get-Command -Name $KlistPath -ErrorAction SilentlyContinue)) {
        throw "REFUSED: klist executable not found: $KlistPath"
    }
    $domain = Get-HdvLabDomain

    $user = Get-ADUser -Identity $ServiceAccount -Properties 'Enabled', 'MemberOf', 'msDS-SupportedEncryptionTypes', 'ServicePrincipalNames' -ErrorAction Stop
    if ($null -eq $user) {
        throw "REFUSED: service account '$ServiceAccount' was not found in the lab domain."
    }
    $enabled = Get-HdvPropertyValue -Object $user -Name 'Enabled'
    if (($null -ne $enabled) -and (-not [bool]$enabled)) {
        throw "REFUSED: service account '$ServiceAccount' is disabled."
    }
    $memberOf = @(Get-HdvPropertyValue -Object $user -Name 'MemberOf' | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
    foreach ($dn in $memberOf) {
        if ($dn -imatch '^CN=(Domain Admins|Enterprise Admins|Administrators),') {
            throw "REFUSED: service account '$ServiceAccount' belongs to a privileged built-in group ($dn)."
        }
    }
    $encValue = Get-HdvPropertyValue -Object $user -Name 'msDS-SupportedEncryptionTypes'
    if ($null -eq $encValue) {
        throw "REFUSED: service account '$ServiceAccount' has no msDS-SupportedEncryptionTypes value; configure it RC4-only (4)."
    }
    $enc = [int]$encValue
    if ($enc -ne 4) {
        throw "REFUSED: service account '$ServiceAccount' must be configured RC4-only (msDS-SupportedEncryptionTypes = 4), got 0x$($enc.ToString('X'))."
    }
    $spns = @(Get-HdvPropertyValue -Object $user -Name 'ServicePrincipalNames' | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { ([string]$_).Trim() })
    if ($spns.Count -eq 0) {
        throw "REFUSED: service account '$ServiceAccount' has no servicePrincipalName."
    }
    $spn = $null
    foreach ($candidate in $spns) {
        if ($candidate -imatch ('^' + [regex]::Escape($ServiceAccount) + '/[^\s]+$')) {
            $spn = $candidate
            break
        }
    }
    if ($null -eq $spn) {
        throw "REFUSED: no SPN belongs to the dedicated service account '$ServiceAccount'."
    }
}
catch {
    $message = $_.Exception.Message
    if ($message -notmatch '^REFUSED:') { $message = "REFUSED: $message" }
    Write-Output $message
    exit 1
}

$target = "$($domain.DNSRoot)\$ServiceAccount"
$operation = "Purge Kerberos tickets, request RC4 service ticket for $spn, then purge tickets again"
if (-not $PSCmdlet.ShouldProcess($target, $operation)) {
    Write-Output "WOULD request RC4 service ticket; service_account=$ServiceAccount; spn=$spn; domain=$($domain.DNSRoot)"
    exit 0
}

$startedUtc = Get-HdvUtcNow
try {
    $null = & $KlistPath purge 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "klist purge failed with exit code $LASTEXITCODE."
    }
    $null = & $KlistPath get $spn 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "klist get failed with exit code $LASTEXITCODE."
    }
    $finishedUtc = Get-HdvUtcNow
    try {
        $null = & $KlistPath purge 2>&1
    }
    catch {
        # The ticket request already succeeded; leaving an ephemeral cache entry is not a directory change.
    }
    Write-Output "requested=true; service_account=$ServiceAccount; spn=$spn; domain=$($domain.DNSRoot); started_utc=$startedUtc; finished_utc=$finishedUtc"
    exit 0
}
catch {
    try { $null = & $KlistPath purge 2>&1 } catch { }
    Write-Output "FAILED: $($_.Exception.Message)"
    exit 1
}
