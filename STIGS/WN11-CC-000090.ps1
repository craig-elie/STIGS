<#
.SYNOPSIS
    Remediates STIG finding: "Configure registry policy processing" must be Enabled
    with "Process even if the Group Policy objects have not changed" selected.

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}
    NoGPOListChanges (REG_DWORD) = 0, then verifies the result.

    Run from an elevated PowerShell session.
#>

#Requires -RunAsAdministrator

$RegPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}'
$ValueName = 'NoGPOListChanges'
$Expected  = 0

try {
    # Create the key (and any missing parent keys) if it doesn't exist
    if (-not (Test-Path -LiteralPath $RegPath)) {
        New-Item -Path $RegPath -Force | Out-Null
        Write-Host "Created registry key: $RegPath"
    }

    # Show the current state
    $current = Get-ItemProperty -LiteralPath $RegPath -Name $ValueName -ErrorAction SilentlyContinue
    if ($null -ne $current) {
        Write-Host "Current value of $ValueName : (current.$ValueName)"
    } else {
        Write-Host "$ValueName does not currently exist."
    }

    # Set the value as REG_DWORD 0 (overwrites wrong value or wrong type)
    New-ItemProperty -LiteralPath $RegPath -Name $ValueName -PropertyType DWord -Value $Expected -Force | Out-Null

    # Verify value and type
    $key   = Get-Item -LiteralPath $RegPath
    $value = key.GetValue(ValueName)
    $kind  = key.GetValueKind(ValueName)

    if ($value -eq $Expected -and $kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
        Write-Host "COMPLIANT: $ValueName = value(kind)" -ForegroundColor Green
        exit 0
    } else {
        Write-Host "NOT COMPLIANT: $ValueName = value(kind)" -ForegroundColor Red
        exit 1
    }
}
catch {
    Write-Host "ERROR: (_.Exception.Message)" -ForegroundColor Red
    exit 2
}
