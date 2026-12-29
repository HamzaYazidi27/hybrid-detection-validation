#Requires -Version 5.1
<#
.SYNOPSIS
    Removes the dedicated lab user from a watched lab group (SCN-AD-003 cleanup).

.DESCRIPTION
    Idempotent. Runs on the lab domain controller (DC01). If the group or the membership is
    already absent it succeeds without changes. -WhatIf prints the plan and changes nothing.
    Exit 0 when the member is verified absent or in preview, 1 on refusal or failed cleanup.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $GroupName,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $MemberSamAccountName
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-HdvUtcNow {
    return (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Assert-HdvLabGroupName {
    param([Parameter(Mandatory = $true)] [string] $Value)
    if ($Value -cnotmatch '^HDV-[A-Za-z0-9_-]{1,60}$') {
        throw "REFUSED: group '$Value' is outside the lab namespace (expected HDV-*)."
    }
    return $Value
}

function Assert-HdvLabSamAccountName {
    param([Parameter(Mandatory = $true)] [string] $Value)
    if ($Value -cnotmatch '^hdv-[A-Za-z0-9-]{1,16}$') {
        throw "REFUSED: member '$Value' is outside the lab namespace (expected hdv-*)."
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
    foreach ($name in @('Get-ADDomain', 'Get-ADForest', 'Get-ADGroup', 'Get-ADGroupMember', 'Remove-ADGroupMember')) {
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

function Get-HdvIsMember {
    param(
        [Parameter(Mandatory = $true)] [string] $Group,
        [Parameter(Mandatory = $true)] [string] $Member
    )
    $members = @(Get-ADGroupMember -Identity $Group -ErrorAction Stop)
    foreach ($entry in $members) {
        if ($null -eq $entry) { continue }
        $nameProperty = $entry.PSObject.Properties['SamAccountName']
        if ($null -ne $nameProperty -and $null -ne $nameProperty.Value -and ([string]$nameProperty.Value -ieq $Member)) {
            return $true
        }
    }
    return $false
}

try {
    $GroupName = Assert-HdvLabGroupName -Value $GroupName
    $MemberSamAccountName = Assert-HdvLabSamAccountName -Value $MemberSamAccountName
    Assert-HdvActiveDirectoryAvailable
    $domain = Get-HdvLabDomain

    $group = $null
    try {
        $group = Get-ADGroup -Identity $GroupName -ErrorAction Stop
    }
    catch {
        if ($_.Exception.Message -notmatch '(?i)cannot find|not found|does not exist') {
            throw
        }
        $group = $null
    }
    if ($null -eq $group) {
        Write-Output "already_absent=true; group=$GroupName; member=$MemberSamAccountName; reason=group_not_found"
        exit 0
    }
    $isMember = Get-HdvIsMember -Group $GroupName -Member $MemberSamAccountName
    if (-not $isMember) {
        Write-Output "already_absent=true; group=$GroupName; member=$MemberSamAccountName"
        exit 0
    }
}
catch {
    $message = $_.Exception.Message
    if ($message -notmatch '^REFUSED:') { $message = "REFUSED: $message" }
    Write-Output $message
    exit 1
}

$target = "$($domain.DNSRoot)\$GroupName"
if (-not $PSCmdlet.ShouldProcess($target, "Remove $MemberSamAccountName from the group")) {
    Write-Output "WOULD remove $MemberSamAccountName from $GroupName; domain=$($domain.DNSRoot)"
    exit 0
}

try {
    $startedUtc = Get-HdvUtcNow
    $null = Remove-ADGroupMember -Identity $GroupName -Members $MemberSamAccountName -Confirm:$false -ErrorAction Stop
    if (Get-HdvIsMember -Group $GroupName -Member $MemberSamAccountName) {
        throw "verification failed: '$MemberSamAccountName' is still a member of '$GroupName' after removal."
    }
    $finishedUtc = Get-HdvUtcNow
    Write-Output "removed=true; group=$GroupName; member=$MemberSamAccountName; domain=$($domain.DNSRoot); started_utc=$startedUtc; finished_utc=$finishedUtc"
    exit 0
}
catch {
    Write-Output "FAILED: $($_.Exception.Message)"
    exit 1
}
