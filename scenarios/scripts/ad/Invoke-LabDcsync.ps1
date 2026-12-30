#Requires -Version 5.1
<#
.SYNOPSIS
    Grants temporary replication extended rights to a dedicated lab account and performs a
    DCSync-style replication request (SCN-AD-001).

.DESCRIPTION
    Runs on WEC22 against DC01 in the isolated HDV lab domain. Steps:
      1. Pre-flight: verify the live AD domain is the single-domain lab domain (*.hdv.test),
         the account matches the dedicated lab namespace (hdv-* or svc-hdv-*), exists, is
         enabled, is not privileged, and does not already hold replication rights.
      2. Grant the three replication extended rights on the domain root to that account
         (DS-Replication-Get-Changes, Get-Changes-All, Get-Changes-In-Filtered-Set).
      3. Perform one DRS replication request authenticated as that account:
         DSInternals Get-ADReplAccount when available, otherwise Sync-ADObject. Output is
         discarded and never printed.
      4. Leave the temporary rights in place; the scenario cleanup and sweep remove them.

    The replication account credential is never accepted on the command line or stored in
    the repository. It comes from -ReplicationCredential, the process environment variable
    HDV_REPLICATION_PASSWORD, or an interactive secure prompt. -WhatIf needs no credential.

    If the DRS request fails after the rights were written, the script attempts an immediate
    rollback of the ACEs it added and fails closed with exit 1.

    -WhatIf prints the plan and changes nothing. Exit 0 on success or preview, 1 on refusal
    or failure.

.EXAMPLE
    .\Invoke-LabDcsync.ps1 -ReplicationAccount hdv-repl -WhatIf

.EXAMPLE
    .\Invoke-LabDcsync.ps1 -ReplicationAccount hdv-repl
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $ReplicationAccount,

    [System.Management.Automation.PSCredential]
    $ReplicationCredential,

    [ValidateNotNullOrEmpty()]
    [string] $DomainController = 'DC01'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ReplicationGuids = @(
    '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2',
    '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2',
    '89e95b76-444d-4c62-991a-0facbeda640c'
)

$script:PrivilegedPrimaryGroupRids = @(512, 516, 518, 519, 520, 521)

function Get-HdvUtcNow {
    return (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Write-HdvRefusal {
    param([Parameter(Mandatory = $true)] [string] $Message)
    if ($Message -notmatch '^REFUSED:') { $Message = "REFUSED: $Message" }
    Write-Output $Message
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

function Get-HdvDrsMethod {
    if (-not (Get-Command -Name Get-ADReplAccount -ErrorAction SilentlyContinue)) {
        if (Get-Module -ListAvailable -Name DSInternals) {
            try { Import-Module -Name DSInternals -ErrorAction Stop } catch { }
        }
    }
    if (Get-Command -Name Get-ADReplAccount -ErrorAction SilentlyContinue) { return 'get-adreplaccount' }
    if (Get-Command -Name Sync-ADObject -ErrorAction SilentlyContinue) { return 'sync-adobject' }
    throw 'REFUSED: no DRS request cmdlet is available (install DSInternals for Get-ADReplAccount, or enable Sync-ADObject).'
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

function Resolve-HdvReplicationCredential {
    param(
        [Parameter(Mandatory = $true)] [object] $Domain,
        [Parameter(Mandatory = $true)] [string] $Account
    )
    if ($null -ne $ReplicationCredential) { return $ReplicationCredential }
    $userName = "$Account@$($Domain.DNSRoot)"
    $plain = [Environment]::GetEnvironmentVariable('HDV_REPLICATION_PASSWORD')
    if (-not [string]::IsNullOrEmpty($plain)) {
        $secure = ConvertTo-SecureString -String $plain -AsPlainText -Force
        return [System.Management.Automation.PSCredential]::new($userName, $secure)
    }
    $interactive = $false
    try {
        $interactive = [Environment]::UserInteractive -and (-not [Console]::IsInputRedirected)
    }
    catch {
        $interactive = $false
    }
    if ($interactive) {
        $secure = Read-Host -AsSecureString "Password for $userName"
        if ($null -eq $secure -or $secure.Length -eq 0) {
            throw "REFUSED: no password supplied for '$Account'."
        }
        return [System.Management.Automation.PSCredential]::new($userName, $secure)
    }
    throw "REFUSED: no credential for '$Account'. Pass -ReplicationCredential, set HDV_REPLICATION_PASSWORD in the process environment, or run interactively."
}

function Remove-HdvReplicationAcesForAccount {
    param(
        [Parameter(Mandatory = $true)] [string] $AclPath,
        [Parameter(Mandatory = $true)] [string] $Account,
        [AllowNull()] [string] $Sid
    )
    $currentAcl = Get-Acl -Path $AclPath -ErrorAction Stop
    $leftovers = @(Get-HdvReplicationAces -Acl $currentAcl -Account $Account -Sid $Sid)
    if ($leftovers.Count -eq 0) { return 0 }
    foreach ($rule in $leftovers) {
        $null = $currentAcl.RemoveAccessRuleSpecific($rule)
    }
    Set-Acl -Path $AclPath -AclObject $currentAcl -ErrorAction Stop
    $remaining = @(Get-HdvReplicationAces -Acl (Get-Acl -Path $AclPath -ErrorAction Stop) -Account $Account -Sid $Sid)
    if ($remaining.Count -ne 0) {
        throw "verification failed: $($remaining.Count) replication ACE(s) remain for '$Account'."
    }
    return $leftovers.Count
}

try {
    $ReplicationAccount = Assert-HdvLabReplicationAccount -Value $ReplicationAccount
    Assert-HdvActiveDirectoryAvailable
    $drsMethod = Get-HdvDrsMethod
    $domain = Get-HdvLabDomain

    $dcName = $DomainController.Trim()
    $dcFqdn = $dcName
    if ($dcFqdn -notmatch '\.') { $dcFqdn = "$dcName.$(([string]$domain.DNSRoot).ToLowerInvariant())" }

    $user = Get-ADUser -Identity $ReplicationAccount -Properties 'Enabled', 'MemberOf', 'PrimaryGroupID', 'ObjectSid' -ErrorAction Stop
    if ($null -eq $user) {
        throw "REFUSED: replication account '$ReplicationAccount' was not found in the lab domain."
    }
    $enabled = Get-HdvPropertyValue -Object $user -Name 'Enabled'
    if (($null -ne $enabled) -and (-not [bool]$enabled)) {
        throw "REFUSED: replication account '$ReplicationAccount' is disabled."
    }
    $primaryGroupId = Get-HdvPropertyValue -Object $user -Name 'PrimaryGroupID'
    if ($null -ne $primaryGroupId) {
        $rid = -1
        try { $rid = [int]$primaryGroupId } catch { $rid = -1 }
        if ($script:PrivilegedPrimaryGroupRids -contains $rid) {
            throw "REFUSED: replication account '$ReplicationAccount' belongs to a privileged or domain-controller primary group (RID $rid)."
        }
    }
    $memberOf = @(Get-HdvPropertyValue -Object $user -Name 'MemberOf' | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
    foreach ($dn in $memberOf) {
        if ($dn -imatch '^CN=(Domain Admins|Enterprise Admins|Administrators|Schema Admins|Account Operators|Backup Operators|Server Operators|Group Policy Creator Owners),') {
            throw "REFUSED: replication account '$ReplicationAccount' belongs to a privileged built-in group ($dn)."
        }
    }

    $sid = Get-HdvAccountSid -User $user
    $aclPath = "AD:\$($domain.DistinguishedName)"
    $acl = Get-Acl -Path $aclPath -ErrorAction Stop
    $existing = @(Get-HdvReplicationAces -Acl $acl -Account $ReplicationAccount -Sid $sid)
    if ($existing.Count -gt 0) {
        throw "REFUSED: '$ReplicationAccount' already holds $($existing.Count) replication ACE(s) on the domain root; run cleanup/sweep first."
    }
}
catch {
    Write-HdvRefusal -Message $_.Exception.Message
    exit 1
}

$operation = "Grant the 3 replication extended rights on the lab domain root to $ReplicationAccount and perform one DRS request from $dcFqdn (rights remain until cleanup)"
if (-not $PSCmdlet.ShouldProcess($aclPath, $operation)) {
    Write-Output "WOULD grant 3 replication extended rights then perform a DRS request; replication_account=$ReplicationAccount; domain=$($domain.DNSRoot); domain_controller=$dcFqdn; method=$drsMethod"
    exit 0
}

$startedUtc = Get-HdvUtcNow
$granted = $false
try {
    $credential = Resolve-HdvReplicationCredential -Domain $domain -Account $ReplicationAccount
    $sidIdentity = New-Object System.Security.Principal.SecurityIdentifier($sid)
    foreach ($guid in $script:ReplicationGuids) {
        $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sidIdentity, [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight, [System.Security.AccessControl.AccessControlType]::Allow, [Guid]$guid, [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None)
        $acl.AddAccessRule($rule)
    }
    Set-Acl -Path $aclPath -AclObject $acl -ErrorAction Stop
    $granted = $true

    $verifyAcl = Get-Acl -Path $aclPath -ErrorAction Stop
    $grantedRules = @(Get-HdvReplicationAces -Acl $verifyAcl -Account $ReplicationAccount -Sid $sid)
    $guidsPresent = @($grantedRules | ForEach-Object {
        $objectType = $_.PSObject.Properties['ObjectType']
        if ($null -ne $objectType -and $null -ne $objectType.Value) { ([string]$objectType.Value).Trim().ToLowerInvariant() }
    } | Select-Object -Unique)
    $missing = @($script:ReplicationGuids | Where-Object { $guidsPresent -notcontains $_ })
    if ($grantedRules.Count -eq 0 -or $missing.Count -ne 0) {
        throw "verification failed: replication extended rights are not all present for '$ReplicationAccount'."
    }

    if ($drsMethod -eq 'get-adreplaccount') {
        # -Properties Secrets avoids the LAPS property set, which makes DSInternals replicate the whole schema partition (denied for a domain-only DCSync account).
        $null = Get-ADReplAccount -SamAccountName $ReplicationAccount -Server $dcFqdn -Credential $credential -Properties Secrets -ErrorAction Stop
    }
    else {
        $null = Sync-ADObject -Object $domain.DistinguishedName -Source $dcFqdn -Destination $dcFqdn -Credential $credential -ErrorAction Stop
    }

    $finishedUtc = Get-HdvUtcNow
    Write-Output "dcsync=true; replication_account=$ReplicationAccount; domain=$($domain.DNSRoot); domain_controller=$dcFqdn; method=$drsMethod; aces_granted=$($script:ReplicationGuids.Count); started_utc=$startedUtc; finished_utc=$finishedUtc"
    exit 0
}
catch {
    $message = $_.Exception.Message
    $rollback = 'not_needed'
    if ($granted) {
        try {
            $removed = Remove-HdvReplicationAcesForAccount -AclPath $aclPath -Account $ReplicationAccount -Sid $sid
            $rollback = "succeeded(removed=$removed)"
        }
        catch {
            $rollback = "failed: $($_.Exception.Message)"
        }
    }
    Write-Output "FAILED: $message; rollback=$rollback"
    exit 1
}
