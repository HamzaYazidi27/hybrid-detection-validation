#Requires -Version 5.1
<#
.SYNOPSIS
    Adds a dedicated low-privilege lab user to a watched lab group (SCN-AD-003).

.DESCRIPTION
    Runs on the lab domain controller (DC01). Adds -MemberSamAccountName (hdv-*) to the
    security group -GroupName (HDV-*). Refuses when the group is missing or not a security
    group, when the member is missing or not in the lab namespace, or when the member is
    already present (run cleanup/sweep first).

    -WhatIf prints the plan and changes nothing. Exit 0 on success or preview, 1 on refusal.

.EXAMPLE
    .\Add-LabGroupMember.ps1 -GroupName HDV-Groupe-Surveille -MemberSamAccountName hdv-labuser -WhatIf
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
    foreach ($name in @('Get-ADDomain', 'Get-ADForest', 'Get-ADGroup', 'Get-ADGroupMember', 'Get-ADUser', 'Add-ADGroupMember')) {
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

function Get-HdvGroupMemberName {
    param([Parameter(Mandatory = $true)] [AllowEmptyCollection()] [object[]] $Members)
    $names = @()
    foreach ($member in $Members) {
        if ($null -ne $member) {
            $nameProperty = $member.PSObject.Properties['SamAccountName']
            if ($null -ne $nameProperty -and $null -ne $nameProperty.Value) {
                $names += [string]$nameProperty.Value
            }
        }
    }
    return $names
}

try {
    $GroupName = Assert-HdvLabGroupName -Value $GroupName
    $MemberSamAccountName = Assert-HdvLabSamAccountName -Value $MemberSamAccountName
    Assert-HdvActiveDirectoryAvailable
    $domain = Get-HdvLabDomain

    $group = Get-ADGroup -Identity $GroupName -Properties 'GroupCategory', 'SamAccountName' -ErrorAction Stop
    if ($null -eq $group) {
        throw "REFUSED: group '$GroupName' was not found in the lab domain."
    }
    $groupCategory = $group.PSObject.Properties['GroupCategory']
    if ($null -eq $groupCategory -or [string]$groupCategory.Value -ne 'Security') {
        $value = 'unknown'
        if ($null -ne $groupCategory) { $value = [string]$groupCategory.Value }
        throw "REFUSED: group '$GroupName' is not a security group (GroupCategory: $value)."
    }
    $member = Get-ADUser -Identity $MemberSamAccountName -Properties 'Enabled' -ErrorAction Stop
    if ($null -eq $member) {
        throw "REFUSED: lab user '$MemberSamAccountName' was not found in the lab domain."
    }
    $enabledProperty = $member.PSObject.Properties['Enabled']
    if (($null -ne $enabledProperty) -and ($null -ne $enabledProperty.Value) -and (-not [bool]$enabledProperty.Value)) {
        throw "REFUSED: lab user '$MemberSamAccountName' is disabled."
    }

    $currentMembers = @(Get-ADGroupMember -Identity $GroupName -ErrorAction Stop)
    $currentNames = @(Get-HdvGroupMemberName -Members $currentMembers)
    if (@($currentNames | Where-Object { $_ -ieq $MemberSamAccountName }).Count -gt 0) {
        throw "REFUSED: '$MemberSamAccountName' is already a member of '$GroupName'; run cleanup/sweep first."
    }
}
catch {
    $message = $_.Exception.Message
    if ($message -notmatch '^REFUSED:') { $message = "REFUSED: $message" }
    Write-Output $message
    exit 1
}

$target = "$($domain.DNSRoot)\$GroupName"
if (-not $PSCmdlet.ShouldProcess($target, "Add $MemberSamAccountName as a member")) {
    Write-Output "WOULD add $MemberSamAccountName to $GroupName; domain=$($domain.DNSRoot)"
    exit 0
}

try {
    $startedUtc = Get-HdvUtcNow
    $null = Add-ADGroupMember -Identity $GroupName -Members $MemberSamAccountName -Confirm:$false -ErrorAction Stop
    $after = @(Get-ADGroupMember -Identity $GroupName -ErrorAction Stop)
    $afterNames = @(Get-HdvGroupMemberName -Members $after)
    if (@($afterNames | Where-Object { $_ -ieq $MemberSamAccountName }).Count -eq 0) {
        throw "verification failed: '$MemberSamAccountName' is not a member of '$GroupName' after Add-ADGroupMember."
    }
    $finishedUtc = Get-HdvUtcNow
    Write-Output "added=true; group=$GroupName; member=$MemberSamAccountName; domain=$($domain.DNSRoot); started_utc=$startedUtc; finished_utc=$finishedUtc"
    exit 0
}
catch {
    Write-Output "FAILED: $($_.Exception.Message)"
    exit 1
}
