<#
.SYNOPSIS
    Read-only report: answers Britt's 3 questions for every Tarbrook agent (app registration).

.DESCRIPTION
    Q1  Who is this agent and who let it in?  -> owners (sponsor), and whether that person has left
                                                 how it signs in: secret, certificate, or federated credential
    Q2  What can it access?                   -> application permissions (no user needed), delegated grants,
                                                 and directory roles (admin powers)
    Q3  Whose name is in the audit log?       -> covered later by sign-in/audit log evidence

    READ-ONLY: every call is a GET. It signs in with Read scopes only, so it cannot change anything.
    Output goes to the terminal only. It prints display names, not sign-in names or IDs,
    so a screenshot of the output shows no tenant domain.

.EXAMPLE
    ./scripts/Get-AgentPermissionReport.ps1                       # agents whose name starts with "Tarbrook"
    ./scripts/Get-AgentPermissionReport.ps1 -NameStartsWith ""    # every app registration in the tenant
#>
[CmdletBinding()]
param(
    [string]$NameStartsWith    = "Tarbrook",
    [int]   $MaxSecretDays     = 180,   # a secret that lives longer than this is flagged
    [string]$ConfigPath        = "$PSScriptRoot/../config/lab.local.psd1"
)

if (-not (Test-Path $ConfigPath)) { throw "Missing $ConfigPath. Copy config/lab.example.psd1 to it and fill in your values." }
$ExpectedAdmin = (Import-PowerShellDataFile $ConfigPath).ExpectedAdmin

# 1. Sign in with READ scopes only.
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
Connect-MgGraph -NoWelcome -ErrorAction Stop -Scopes @(
    "Application.Read.All",            # app registrations, owners, credentials, permissions
    "RoleManagement.Read.Directory",   # directory role assignments
    "User.Read.All",                   # owner account status
    "User-LifeCycleInfo.Read.All"      # owner leave date
)
$account = (Get-MgContext).Account
if ($account -ne $ExpectedAdmin) { throw "Signed in as '$account'. Expected '$ExpectedAdmin'. Stopping." }
Write-Host "Signed in as the lab admin (read-only scopes)`n" -ForegroundColor Green

# 2. Helpers.
$now = [datetime]::UtcNow
function Get-All([string]$uri) {
    # Follows @odata.nextLink so long lists are not cut off.
    $items = @()
    while ($uri) {
        $page  = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType PSObject
        $items += $page.value
        $uri   = $page.'@odata.nextLink'
    }
    $items
}
function To-Utc($value) {
    if (-not $value) { return $null }
    if ($value -is [datetime]) { return $value.ToUniversalTime() }
    [datetime]::Parse("$value", [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal,AssumeUniversal')
}
# Application permissions that let an agent change identities or grant itself more power.
$highRisk = '(ReadWrite\.All$)|(^Directory\.ReadWrite)|(^RoleManagement\.)|(^AppRoleAssignment\.)|(^Application\.ReadWrite)'
$resourceCache = @{}

# 3. Find the agents.
$filter = if ($NameStartsWith) { "?`$filter=startswith(displayName,'$NameStartsWith')" } else { "" }
$apps = Get-All "https://graph.microsoft.com/v1.0/applications$filter"
if (-not $apps) { Write-Host "No app registrations found starting with '$NameStartsWith'."; return }

$findings = @()
foreach ($app in $apps | Sort-Object displayName) {
    $name = $app.displayName
    Write-Host ("=" * 70) -ForegroundColor DarkGray
    Write-Host $name -ForegroundColor Cyan

    # ---- Q1a: Who is accountable? (owners) ----
    $owners = Get-All "https://graph.microsoft.com/v1.0/applications/$($app.id)/owners"
    if (-not $owners) {
        Write-Host "  Owner (sponsor):  NONE"
        $findings += [pscustomobject]@{ Agent = $name; Question = "Q1"; Finding = "No owner: nobody is accountable for this agent" }
    }
    foreach ($o in $owners) {
        $u = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
             -Uri "https://graph.microsoft.com/v1.0/users/$($o.id)?`$select=displayName,jobTitle,accountEnabled,employeeLeaveDateTime"
        $leave = To-Utc $u.employeeLeaveDateTime
        $status = if (-not $u.accountEnabled) { "DISABLED" } elseif ($leave -and $leave -lt $now) { "LEFT $($leave.ToString('yyyy-MM-dd')), account still ENABLED" } else { "active" }
        Write-Host "  Owner (sponsor):  $($u.displayName), $($u.jobTitle) [$status]"
        if ($status -ne "active") {
            $findings += [pscustomobject]@{ Agent = $name; Question = "Q1"; Finding = "Orphaned agent: owner $($u.displayName) $status" }
        }
    }

    # ---- Q1b: How does it sign in? (credentials) ----
    $secrets = @($app.passwordCredentials)
    $certs   = @($app.keyCredentials)
    $feds    = @(Get-All "https://graph.microsoft.com/v1.0/applications/$($app.id)/federatedIdentityCredentials")
    Write-Host "  Sign-in method:   $($secrets.Count) secret(s), $($certs.Count) certificate(s), $($feds.Count) federated credential(s)"
    foreach ($s in $secrets) {
        $end  = To-Utc $s.endDateTime
        $days = [int]($end - $now).TotalDays
        Write-Host "    secret '$($s.displayName)' expires $($end.ToString('yyyy-MM-dd')) ($days days)"
        $findings += [pscustomobject]@{ Agent = $name; Question = "Q1"; Finding = "Uses a client secret '$($s.displayName)': a password that can leak and can't do MFA" }
        if ($days -gt $MaxSecretDays) {
            $findings += [pscustomobject]@{ Agent = $name; Question = "Q1"; Finding = "Long-lived secret: $days days left (limit $MaxSecretDays)" }
        }
    }

    # ---- Q2: What can it access? ----
    $sp = (Get-All "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '$($app.appId)'") | Select-Object -First 1
    if (-not $sp) { Write-Host "  No service principal (agent identity) in this tenant yet."; continue }

    # Application permissions: the agent can use these with NO user signed in.
    $grants = Get-All "https://graph.microsoft.com/v1.0/servicePrincipals/$($sp.id)/appRoleAssignments"
    if (-not $grants) { Write-Host "  App permissions:  none" }
    foreach ($g in $grants) {
        if (-not $resourceCache[$g.resourceId]) {
            $resourceCache[$g.resourceId] = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
                -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($g.resourceId)?`$select=displayName,appRoles"
        }
        $res  = $resourceCache[$g.resourceId]
        $perm = ($res.appRoles | Where-Object id -eq $g.appRoleId).value
        Write-Host "  App permission:   $perm ($($res.displayName), no user needed)"
        if ($perm -match $highRisk) {
            $findings += [pscustomobject]@{ Agent = $name; Question = "Q2"; Finding = "High-risk app permission: $perm" }
        }
    }

    # Delegated permissions: only usable while a user is signed in, limited to what that user can do.
    $delegated = Get-All "https://graph.microsoft.com/v1.0/servicePrincipals/$($sp.id)/oauth2PermissionGrants"
    foreach ($d in $delegated) { Write-Host "  Delegated:        $($d.scope.Trim()) (only with a signed-in user)" }

    # Directory roles: admin powers held by the agent itself.
    $roles = Get-All "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?`$filter=principalId eq '$($sp.id)'&`$expand=roleDefinition"
    if (-not $roles) { Write-Host "  Directory roles:  none" }
    foreach ($r in $roles) {
        $scope = if ($r.directoryScopeId -eq '/') { "whole tenant" } else { "limited scope" }
        Write-Host "  Directory role:   $($r.roleDefinition.displayName) ($scope, standing)"
        $findings += [pscustomobject]@{ Agent = $name; Question = "Q2"; Finding = "Holds directory role $($r.roleDefinition.displayName) ($scope)" }
    }
}

# 4. Summary.
Write-Host ("=" * 70) -ForegroundColor DarkGray
Write-Host "`nFINDINGS ($($findings.Count))" -ForegroundColor Yellow
if ($findings) { $findings | Format-Table -AutoSize -Wrap } else { Write-Host "None. Every agent passed." -ForegroundColor Green }
