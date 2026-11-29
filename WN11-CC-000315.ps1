<#
.SYNOPSIS
    Remediates STIG WN11-CC-000315 (V-253411) - Disables "Always install with elevated privileges".

.DESCRIPTION
    Sets HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated = 0 (REG_DWORD),
    then verifies the result. Must be run as Administrator.

.NOTES
    STIG ID : WN11-CC-000315
    Vuln ID : V-253411
    Severity: High (CAT I)
#>

#Requires -RunAsAdministrator

$RegPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'
$ValueName = 'AlwaysInstallElevated'
$Desired   = 0

try {
    # Create the key if it doesn't exist
    if (-not (Test-Path -Path $RegPath)) {
        New-Item -Path $RegPath -Force | Out-Null
        Write-Host "Created registry key: $RegPath"
    }

    # Set (or overwrite) the value as REG_DWORD
    New-ItemProperty -Path $RegPath -Name $ValueName -Value $Desired -PropertyType DWord -Force | Out-Null

    # Verify
    $Current = (Get-ItemProperty -Path $RegPath -Name $ValueName -ErrorAction Stop).$ValueName
    $Kind    = (Get-Item -Path $RegPath).GetValueKind($ValueName)

    if ($Current -eq $Desired -and $Kind -eq 'DWord') {
        Write-Host "COMPLIANT: $ValueName = $Current (REG_DWORD)" -ForegroundColor Green
        exit 0
    }
    else {
        Write-Host "NOT COMPLIANT: $ValueName = $Current ($Kind)" -ForegroundColor Red
        exit 1
    }
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
