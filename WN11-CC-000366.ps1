#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Remediates STIG check: "Let Windows apps activate with voice" = Enabled, Default for all apps = Force Deny.
    (Windows 10 STIG WN10-CC-000365)

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy\LetAppsActivateWithVoice = 2 (REG_DWORD),
    then verifies the value. Exit code 0 = compliant, 1 = failed.
#>

$RegPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy'
$ValueName = 'LetAppsActivateWithVoice'
$Expected  = 2   # 2 = Force Deny

try {
    # Create the key if it doesn't exist
    if (-not (Test-Path $RegPath)) {
        New-Item -Path $RegPath -Force | Out-Null
        Write-Host "Created registry key: $RegPath"
    }

    # Show the current state
    $current = (Get-ItemProperty -Path $RegPath -Name $ValueName -ErrorAction SilentlyContinue).$ValueName
    if ($null -eq $current) {
        Write-Host "Current value: <not set>"
    } else {
        Write-Host "Current value: $current"
    }

    # Set the value as REG_DWORD
    New-ItemProperty -Path $RegPath -Name $ValueName -Value $Expected -PropertyType DWord -Force | Out-Null

    # Verify
    $item  = Get-Item -Path $RegPath
    $value = $item.GetValue($ValueName)
    $kind  = $item.GetValueKind($ValueName)

    if ($value -eq $Expected -and $kind -eq 'DWord') {
        Write-Host "COMPLIANT: $ValueName = $value (REG_DWORD)" -ForegroundColor Green
        exit 0
    } else {
        Write-Host "NOT COMPLIANT: $ValueName = $value ($kind)" -ForegroundColor Red
        exit 1
    }
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
