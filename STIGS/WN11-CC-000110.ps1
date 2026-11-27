#Requires -RunAsAdministrator
# STIG fix: Turn off printing over HTTP
# Sets HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\DisableHTTPPrinting = 1 (REG_DWORD)

$RegPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers'
$ValueName = 'DisableHTTPPrinting'
$ValueData = 1

try {
    # Create the key if it doesn't exist
    if (-not (Test-Path -Path $RegPath)) {
        New-Item -Path $RegPath -Force | Out-Null
        Write-Host "Created registry key: $RegPath"
    }

    # Create or overwrite the value as REG_DWORD
    New-ItemProperty -Path $RegPath -Name $ValueName -Value $ValueData `
        -PropertyType DWord -Force | Out-Null

    # Verify
    $current = Get-ItemPropertyValue -Path $RegPath -Name $ValueName
    if ($current -eq $ValueData) {
        Write-Host "COMPLIANT: $ValueName is set to $current" -ForegroundColor Green
        exit 0
    } else {
        Write-Host "NOT COMPLIANT: $ValueName is $current (expected $ValueData)" -ForegroundColor Red
        exit 1
    }
}
catch {
    Write-Error "Failed to apply setting: $_"
    exit 1
}
