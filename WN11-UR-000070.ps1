#Requires -RunAsAdministrator
<#
.SYNOPSIS
    STIG remediation: "Deny access to this computer from the network" (SeDenyNetworkLogonRight).

.DESCRIPTION
    Ensures the following are assigned the right, keeping any existing assignments:
        All systems:          Guests                      (S-1-5-32-546)
        Domain-joined only:   Local account               (S-1-5-113)
                              Domain Admins               (<domain SID>-512)
                              Enterprise Admins           (<forest root domain SID>-519)

    Domain Admins / Enterprise Admins are skipped with -PAW (AD-management Privileged
    Access Workstations are exempt). The script refuses to run on domain controllers,
    which have a different requirement under the DC STIG.

.PARAMETER PAW
    The system is a Privileged Access Workstation dedicated to AD management.
    Skips Domain Admins and Enterprise Admins.

.PARAMETER CheckOnly
    Report compliance without making changes. Exit code 0 = compliant, 1 = finding.

.EXAMPLE
    .\Fix-DenyNetworkLogonRight.ps1
.EXAMPLE
    .\Fix-DenyNetworkLogonRight.ps1 -CheckOnly
.EXAMPLE
    .\Fix-DenyNetworkLogonRight.ps1 -PAW
#>
[CmdletBinding()]
param(
    [switch]$PAW,
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'
$Right = 'SeDenyNetworkLogonRight'

function ConvertTo-SidString {
    param([string]$Entry)
    $e = $Entry.Trim()
    if ($e.StartsWith('*')) { return $e.Substring(1) }
    try {
        return ([System.Security.Principal.NTAccount]$e).Translate(
            [System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        return $null   # name can't be resolved; keep the original text untouched
    }
}

function Get-AccountName {
    param([string]$Sid)
    try {
        return ([System.Security.Principal.SecurityIdentifier]$Sid).Translate(
            [System.Security.Principal.NTAccount]).Value
    } catch { return $Sid }
}

function Get-CurrentAssignments {
    $tmp = Join-Path $env:TEMP ("secexport_{0}.inf" -f [guid]::NewGuid())
    try {
        & secedit.exe /export /cfg $tmp /areas USER_RIGHTS /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit /export failed (exit code $LASTEXITCODE)." }
        $line = Get-Content -Path $tmp -Encoding Unicode |
                Where-Object { $_ -match "^\s*$Right\s*=" } |
                Select-Object -First 1
    } finally {
        Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
    }
    if (-not $line) { return @() }
    return @(($line -split '=', 2)[1].Split(',') |
             ForEach-Object { $_.Trim() } |
             Where-Object { $_ })
}

function Get-AdObjectSid {
    param([string]$DistinguishedName)
    obj=[ADSI]"LDAP://DistinguishedName"
    return (New-Object System.Security.Principal.SecurityIdentifier($obj.objectSid[0], 0)).Value
}

# ---------------------------------------------------------------------------
# 1. Work out which SIDs are required on this system
# ---------------------------------------------------------------------------
$required = [ordered]@{ 'S-1-5-32-546' = 'Guests' }

$cs = Get-CimInstance -ClassName Win32_ComputerSystem
if ($cs.PartOfDomain) {
    # DomainRole: 4 = Backup DC, 5 = Primary DC
    if ($cs.DomainRole -ge 4) {
        throw "This is a domain controller. This requirement is for member systems; DCs have a different requirement under the DC STIG. No changes made."
    }

    $required['S-1-5-113'] = 'Local account'

    if ($PAW) {
        Write-Host "PAW mode: Domain Admins and Enterprise Admins are exempt and will not be added." -ForegroundColor Yellow
    } else {
        try {
            $rootDse   = [ADSI]'LDAP://RootDSE'
            $domainSid = Get-AdObjectSid -DistinguishedName $rootDse.defaultNamingContext[0]
            $forestSid = Get-AdObjectSid -DistinguishedName $rootDse.rootDomainNamingContext[0]
        } catch {
            throw "Could not query Active Directory for the domain and forest SIDs. Make sure a domain controller can be reached. Details: (_.Exception.Message)"
        }
        required["domainSid-512"] = 'Domain Admins'
        required["forestSid-519"] = 'Enterprise Admins'
    }
} else {
    Write-Host "Workgroup system: only Guests is required." -ForegroundColor Cyan
}

# ---------------------------------------------------------------------------
# 2. Compare with the current assignment
# ---------------------------------------------------------------------------
$currentRaw  = Get-CurrentAssignments
currentSids=@(currentRaw | ForEach-Object { ConvertTo-SidString $_ } | Where-Object { $_ })

Write-Host "`nCurrent '$Right' assignments:"
if ($currentRaw.Count -eq 0) { Write-Host "  (none)" }
foreach ($e in $currentRaw) {
    $sid = ConvertTo-SidString $e
    if ($sid) { Write-Host "  $(Get-AccountName sid) [sid]" } else { Write-Host "  $e  [unresolved]" }
}

missing=@(required.Keys | Where-Object { $currentSids -notcontains $_ })

if ($missing.Count -eq 0) {
    Write-Host "`nCOMPLIANT: all required accounts are assigned." -ForegroundColor Green
    exit 0
}

Write-Host "`nMissing:" -ForegroundColor Yellow
$missing | ForEach-Object { Write-Host "  (required[$_])  [$_]" -ForegroundColor Yellow }

if ($CheckOnly) {
    Write-Host "`nFINDING: run without -CheckOnly to fix." -ForegroundColor Red
    exit 1
}

# ---------------------------------------------------------------------------
# 3. Build the new list (existing entries kept, missing ones added) and apply
# ---------------------------------------------------------------------------
$entries = New-Object System.Collections.Generic.List[string]
foreach ($e in $currentRaw) {
    $sid = ConvertTo-SidString $e
    token=if(sid) { "*$sid" } else { $e }
    if (-not entries.Contains(token)) { entries.Add(token) }
}
foreach ($sid in $missing) { entries.Add("*sid") }

$id      = [guid]::NewGuid()
$infPath = Join-Path $env:TEMP "deny_net_$id.inf"
$dbPath  = Join-Path $env:TEMP "deny_net_$id.sdb"
$logPath = Join-Path $env:TEMP "deny_net_$id.log"

$inf = @"
[Unicode]
Unicode=yes
[Version]
signature="`CHICAGO`"
Revision=1
[Privilege Rights]
$Right = (entries -join ',')
"@

try {
    Set-Content -Path $infPath -Value $inf -Encoding Unicode
    & secedit.exe /configure /db $dbPath /cfg $infPath /areas USER_RIGHTS /log $logPath /quiet | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "secedit /configure failed (exit code $LASTEXITCODE). See log: $logPath"
    }
    Remove-Item -Path $logPath -Force -ErrorAction SilentlyContinue
} finally {
    Remove-Item -Path $infPath, dbPath,"dbPath.jfm" -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# 4. Verify
# ---------------------------------------------------------------------------
$after     = @(Get-CurrentAssignments | ForEach-Object { ConvertTo-SidString $_ } | Where-Object { $_ })
stillMiss=@(required.Keys | Where-Object { $after -notcontains $_ })

if ($stillMiss.Count -eq 0) {
    Write-Host "`nFIXED: '$Right' now includes:" -ForegroundColor Green
    $after | ForEach-Object { Write-Host "  $(Get-AccountName $_)  [$_]" -ForegroundColor Green }
    Write-Host "`nNote: a domain GPO that sets this right will overwrite the local change at the next refresh." -ForegroundColor Cyan
    exit 0
} else {
    Write-Host "`nFAILED: still missing:" -ForegroundColor Red
    $stillMiss | ForEach-Object { Write-Host "  (required[$_])  [$_]" -ForegroundColor Red }
    exit 1
}
