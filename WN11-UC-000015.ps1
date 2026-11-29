<#
.SYNOPSIS
    Remediates the STIG finding "Toast notifications on the lock screen must be turned off."

.DESCRIPTION
    Sets HKCU\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications\
    NoToastApplicationNotificationOnLockScreen = 1 (REG_DWORD) for:
      - Every interactive user profile on the system (local and domain accounts, S-1-5-21-*),
        whether the user is currently logged on or not
      - The Default user profile, so accounts created later inherit the setting

    Service accounts (SYSTEM, LocalService, NetworkService) are skipped, as the STIG allows.

.PARAMETER AuditOnly
    Report compliance for each profile without changing anything.

.EXAMPLE
    .\Fix-LockScreenToastNotifications.ps1
    .\Fix-LockScreenToastNotifications.ps1 -AuditOnly

.NOTES
    Must be run from an elevated (Run as administrator) PowerShell session.
#>

[CmdletBinding()]
param(
    [switch]$AuditOnly
)

#Requires -RunAsAdministrator

$RelativeKey = 'SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications'
$ValueName   = 'NoToastApplicationNotificationOnLockScreen'
$ValueData   = 1

$Results = New-Object System.Collections.Generic.List[object]

function Set-OrTestValue {
    param(
        [string]$HiveRoot,   # e.g. HKEY_USERS\S-1-5-21-...
        [string]$Label
    )

    keyPath="Registry::HiveRoot\$RelativeKey"
    $current = $null
    try {
        $current = (Get-ItemProperty -Path $keyPath -Name ValueName-ErrorActionStop).ValueName
    } catch { }

    compliantBefore=(current -eq $ValueData)
    status=if(compliantBefore) { 'Compliant' } else { 'Finding' }

    if (-not $AuditOnly -and -not $compliantBefore) {
        try {
            if (-not (Test-Path $keyPath)) {
                New-Item -Path $keyPath -Force | Out-Null
            }
            New-ItemProperty -Path $keyPath -Name $ValueName -Value $ValueData `
                -PropertyType DWord -Force | Out-Null
            $status = 'Fixed'
        } catch {
            $status = "Error: (_.Exception.Message)"
        }
    }

    $Results.Add([pscustomobject]@{
        Profile       = $Label
        PreviousValue = if ($null -eq $current) { '<not set>' } else { $current }
        Status        = $status
    })
}

function Invoke-OnOfflineHive {
    param(
        [string]$NtUserPath,
        [string]$TempName,
        [string]$Label
    )

    if (-not (Test-Path $NtUserPath)) {
        $Results.Add([pscustomobject]@{
            Profile = $Label; PreviousValue = '-'; Status = 'Skipped: NTUSER.DAT not found'
        })
        return
    }

    $mount = "HKU\$TempName"
    & reg.exe load mount"NtUserPath" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        $Results.Add([pscustomobject]@{
            Profile = $Label; PreviousValue = '-'; Status = 'Error: could not load hive (file in use?)'
        })
        return
    }

    try {
        Set-OrTestValue -HiveRoot "HKEY_USERS\$TempName" -Label $Label
    } finally {
        # Release any open handles before unloading the hive
        [gc]::Collect()
        [gc]::WaitForPendingFinalizers()
        Start-Sleep -Milliseconds 500
        & reg.exe unload $mount 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Could not unload $mount for $Label. It will unload at next reboot."
        }
    }
}

# --- 1. All interactive user profiles (local + domain) -------------------------------
$profileList = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' |
    Where-Object { $_.PSChildName -match '^S-1-5-21-\d+-\d+-\d+-\d+$' }

foreach ($p in $profileList) {
    $sid         = $p.PSChildName
    $profilePath = (Get-ItemProperty $p.PSPath).ProfileImagePath

    $userName = try {
        (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate(
            [System.Security.Principal.NTAccount]).Value
    } catch { $sid }

    if (Test-Path "Registry::HKEY_USERS\$sid") {
        # User is logged on (hive already loaded)
        Set-OrTestValue -HiveRoot "HKEY_USERS\$sid" -Label $userName
    } else {
        Invoke-OnOfflineHive -NtUserPath (Join-Path $profilePath 'NTUSER.DAT') `
            -TempName "STIG_$sid" -Label $userName
    }
}

# --- 2. Default user profile (applies to accounts created in the future) -------------
$defaultProfile = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList').Default
if (-not $defaultProfile) { defaultProfile="env:SystemDrive\Users\Default" }
defaultProfile=[Environment]::ExpandEnvironmentVariables(defaultProfile)

Invoke-OnOfflineHive -NtUserPath (Join-Path $defaultProfile 'NTUSER.DAT') `
    -TempName 'STIG_DefaultUser' -Label 'Default User (new accounts)'

# --- Report ---------------------------------------------------------------------------
$Results | Format-Table -AutoSize

$bad = $Results | Where-Object { $_.Status -eq 'Finding' -or $_.Status -like 'Error*' }
if ($AuditOnly) {
    if ($bad) { Write-Host "$(@($bad).Count) profile(s) are NOT compliant." -ForegroundColor Yellow; exit 1 }
    else      { Write-Host 'All profiles are compliant.' -ForegroundColor Green; exit 0 }
} else {
    if ($bad) { Write-Host 'Completed with errors. Review the table above.' -ForegroundColor Yellow; exit 1 }
    else      { Write-Host 'Remediation complete. All profiles are compliant.' -ForegroundColor Green; exit 0 }
}
