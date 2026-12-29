#Requires -Version 5.1
<#
.SYNOPSIS
    Removes temporary replication extended rights from the lab domain root (SCN-AD-001 cleanup).

.DESCRIPTION
    Idempotent. Runs on a lab host with the ActiveDirectory module and RSAT AD PowerShell.
    Removes only the DACL Allow ACEs on the domain root that grant the three replication
    extended rights to the dedicated lab account -ReplicationAccount. Other ACEs are untouched.
    Verifies the ACEs are absent after Set-Acl.

    -WhatIf prints the plan and changes nothing. Exit 0 on success or already clean, 1 on error.

.EXAMPLE
    .\Remove-LabReplicationRights.ps1 -ReplicationAccount hdv-repl -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $ReplicationAccount
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ReplicationGuids = @(
    '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2',
    '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2',
    '89e95b76-444d-4c62-991a-0facbeda640c'
)

function Get-HdvUtcNow {
    return (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Assert-HdvLabReplicationAccount {
    param([Parameter(Mandatory = $true)] [string] $Value)
    if ($Value -cnotmatch '^(hdv-[A-Za-z0-9-]{1,16}|svc-hdv-[A-Za-z0-9-]{1,12})$') {
        throw "REFUSED: replication account '$Value' is outside the lab namespace (expected hdv-* or svc-hdv-*)."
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
    foreach ($name in @('Get-ADDomain', 'Get-ADForest', 'Get-ADUser', 'Get-Acl', 'Set-Acl')) {
        if (-not (Get-Command -Name $name -ErrorAction SilentlyContinue)) {
            throw "REFUSED: required cmdlet '$name' is not available."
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

function Get-HdvAccountSid {
    param([Parameter(Mandatory = $true)] [object] $User)
    foreach ($name in @('SID', 'ObjectSid')) {
        $property = $User.PSObject.Properties[$name]
        if ($null -eq $property -or $null -eq $property.Value) { continue }
        $value = $property.Value
        if ($value -is [string]) { return $value }
        $valueProperty = $value.PSObject.Properties['Value']
        if ($null -ne $valueProperty -and $null -ne $valueProperty.Value) { return [string]$valueProperty.Value }
        return [string]$value
    }
    return $null
}

function Test-HdvAceForAccount {
    param(
        [Parameter(Mandatory = $true)] [object] $Rule,
        [Parameter(Mandatory = $true)] [string] $Account,
        [AllowNull()] [string] $Sid
    )
    $identityProperty = $Rule.PSObject.Properties['IdentityReference']
    if ($null -eq $identityProperty -or $null -eq $identityProperty.Value) { return $false }
    $identity = ([string]$identityProperty.Value).Trim()
    if (-not [string]::IsNullOrEmpty($Sid) -and ($identity -ieq $Sid)) { return $true }
    if ($identity -imatch ('(^|\\)' + [regex]::Escape($Account) + '$')) { return $true }
    return $false
}

function Test-HdvReplicationAce {
    param([Parameter(Mandatory = $true)] [object] $Rule)
    $rightsProperty = $Rule.PSObject.Properties['ActiveDirectoryRights']
    if ($null -eq $rightsProperty -or $null -eq $rightsProperty.Value) { return $false }
    $rights = 0
    try { $rights = [int]$rightsProperty.Value } catch { return $false }
    if (($rights -band 256) -eq 0) { return $false }
    $typeProperty = $Rule.PSObject.Properties['ObjectType']
    if ($null -eq $typeProperty -or $null -eq $typeProperty.Value) { return $false }
    $objectType = ([string]$typeProperty.Value).Trim().ToLowerInvariant()
    if ($script:ReplicationGuids -notcontains $objectType) { return $false }
    $accessProperty = $Rule.PSObject.Properties['AccessControlType']
    if ($null -ne $accessProperty -and $null -ne $accessProperty.Value) {
        if (([string]$accessProperty.Value) -ne 'Allow') { return $false }
    }
    return $true
}

function Get-HdvReplicationAces {
    param(
        [Parameter(Mandatory = $true)] [object] $Acl,
        [Parameter(Mandatory = $true)] [string] $Account,
        [AllowNull()] [string] $Sid
    )
    $result = @()
    $accessProperty = $Acl.PSObject.Properties['Access']
    if ($null -eq $accessProperty -or $null -eq $accessProperty.Value) { return $result }
    foreach ($rule in @($accessProperty.Value)) {
        if ($null -eq $rule) { continue }
        if ((Test-HdvAceForAccount -Rule $rule -Account $Account -Sid $Sid) -and (Test-HdvReplicationAce -Rule $rule)) {
            $result += $rule
        }
    }
    return $result
}

try {
    $ReplicationAccount = Assert-HdvLabReplicationAccount -Value $ReplicationAccount
    Assert-HdvActiveDirectoryAvailable
    $domain = Get-HdvLabDomain
    $user = Get-ADUser -Identity $ReplicationAccount -Properties 'ObjectSid' -ErrorAction Stop
    if ($null -eq $user) {
        throw "REFUSED: replication account '$ReplicationAccount' was not found in the lab domain."
    }
    $sid = Get-HdvAccountSid -User $user
    $aclPath = "AD:\$($domain.DistinguishedName)"
    $acl = Get-Acl -Path $aclPath -ErrorAction Stop
    $rules = @(Get-HdvReplicationAces -Acl $acl -Account $ReplicationAccount -Sid $sid)
}
catch {
    $message = $_.Exception.Message
    if ($message -notmatch '^REFUSED:') { $message = "REFUSED: $message" }
    Write-Output $message
    exit 1
}

if ($rules.Count -eq 0) {
    Write-Output "already_clean=true; replication_account=$ReplicationAccount; domain=$($domain.DNSRoot)"
    exit 0
}

if (-not $PSCmdlet.ShouldProcess($aclPath, "Remove $($rules.Count) replication extended-right ACE(s) for $ReplicationAccount")) {
    Write-Output "WOULD remove $($rules.Count) replication ACE(s) for $ReplicationAccount from $($domain.DNSRoot); domain=$($domain.DNSRoot)"
    exit 0
}

try {
    $startedUtc = Get-HdvUtcNow
    foreach ($rule in $rules) {
        $null = $acl.RemoveAccessRuleSpecific($rule)
    }
    Set-Acl -Path $aclPath -AclObject $acl -ErrorAction Stop
    $remaining = @(Get-HdvReplicationAces -Acl (Get-Acl -Path $aclPath -ErrorAction Stop) -Account $ReplicationAccount -Sid $sid)
    if ($remaining.Count -ne 0) {
        throw "verification failed: $($remaining.Count) replication ACE(s) remain for '$ReplicationAccount'."
    }
    $finishedUtc = Get-HdvUtcNow
    Write-Output "removed=$($rules.Count); remaining=0; replication_account=$ReplicationAccount; domain=$($domain.DNSRoot); started_utc=$startedUtc; finished_utc=$finishedUtc"
    exit 0
}
catch {
    Write-Output "FAILED: $($_.Exception.Message)"
    exit 1
}
