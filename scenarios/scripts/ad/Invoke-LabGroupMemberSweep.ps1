#Requires -Version 5.1
<#
.SYNOPSIS
    Idempotent sweep for SCN-AD-003: removes the dedicated lab user from any HDV-* group.

.DESCRIPTION
    Enumerates every HDV-* security group in the verified lab domain, removes the dedicated
    lab user (-MemberSamAccountName, hdv-*) wherever it is still a direct member, verifies
    removal, and prints a single final JSON line: {"found": N, "removed": M}.

    -WhatIf reports what would be removed and changes nothing (removed = 0). Group enumeration
    or removal errors fail closed with exit 1.

.EXAMPLE
    .\Invoke-LabGroupMemberSweep.ps1 -MemberSamAccountName hdv-labuser -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $MemberSamAccountName
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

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

function Get-HdvMemberMatchCount {
    param(
        [Parameter(Mandatory = $true)] [string] $Group,
        [Parameter(Mandatory = $true)] [string] $Member
    )
    $members = @(Get-ADGroupMember -Identity $Group -ErrorAction Stop)
    $count = 0
    foreach ($entry in $members) {
        if ($null -eq $entry) { continue }
        $nameProperty = $entry.PSObject.Properties['SamAccountName']
        if ($null -ne $nameProperty -and $null -ne $nameProperty.Value -and ([string]$nameProperty.Value -ieq $Member)) {
            $count++
        }
    }
    return $count
}

try {
    $MemberSamAccountName = Assert-HdvLabSamAccountName -Value $MemberSamAccountName
    Assert-HdvActiveDirectoryAvailable
    $domain = Get-HdvLabDomain
    $groups = @(Get-ADGroup -Filter 'SamAccountName -like "HDV-*"' -ErrorAction Stop)
}
catch {
    $message = $_.Exception.Message
    if ($message -notmatch '^REFUSED:') { $message = "REFUSED: $message" }
    Write-Output $message
    exit 1
}

$found = 0
$removed = 0
try {
    foreach ($group in $groups) {
        if ($null -eq $group) { continue }
        $nameProperty = $group.PSObject.Properties['SamAccountName']
        if ($null -eq $nameProperty -or [string]::IsNullOrWhiteSpace([string]$nameProperty.Value)) {
            throw 'group enumeration returned a group without SamAccountName.'
        }
        $name = [string]$nameProperty.Value
        if ($name -cnotmatch '^HDV-[A-Za-z0-9_-]{1,60}$') {
            continue
        }
        $matches = Get-HdvMemberMatchCount -Group $name -Member $MemberSamAccountName
        if ($matches -le 0) { continue }
        $found += $matches
        if ($PSCmdlet.ShouldProcess("$($domain.DNSRoot)\$name", "Remove $MemberSamAccountName from the group")) {
            $null = Remove-ADGroupMember -Identity $name -Members $MemberSamAccountName -Confirm:$false -ErrorAction Stop
            $remaining = Get-HdvMemberMatchCount -Group $name -Member $MemberSamAccountName
            if ($remaining -ne 0) {
                throw "verification failed: '$MemberSamAccountName' is still present in '$name' after removal."
            }
            $removed += $matches
        }
    }
}
catch {
    Write-Output "FAILED: $($_.Exception.Message)"
    exit 1
}

Write-Output ([ordered]@{ found = $found; removed = $removed } | ConvertTo-Json -Compress)
exit 0
