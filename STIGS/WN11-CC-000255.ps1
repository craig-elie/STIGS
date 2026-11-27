<#
.SYNOPSIS
    Remediates STIG finding: Windows Hello for Business must use a hardware security device (TPM).
    (Windows 10/11 STIG WN10-CC-000255 / WN11-CC-000255)

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\PassportForWork\RequireSecurityDevice = 1 (REG_DWORD).
    This corresponds to the GPO setting:
    Computer Configuration > Administrative Templates > Windows Components >
    Windows Hello for Business > "Use a hardware security device" = Enabled

.NOTES
    Run as Administrator. Use -WhatIf to preview changes.
    If a domain GPO manages this setting, fix it in the GPO, or it may be overwritten at the next policy refresh.
#>

[CmdletBinding(SupportsShouldProcess)]
param()

$RegPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\PassportForWork'
$ValueName = 'RequireSecurityDevice'
$Expected  = 1

# Require elevation
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'This script must be run as Administrator.'
    exit 1
}

# Warn if no ready TPM is present (setting still applies, but WHfB provisioning will fail without a TPM)
try {
    $tpm = Get-Tpm -ErrorAction Stop
    if (-not ($tpm.TpmPresent -and $tpm.TpmReady)) {
        Write-Warning 'TPM is not present or not ready. Windows Hello for Business provisioning will fail until a TPM is available.'
    }
} catch {
    Write-Warning "Could not query TPM status: (_.Exception.Message)"
}

# Check current state
$current = (Get-ItemProperty -Path $RegPath -Name ValueName-ErrorActionSilentlyContinue).ValueName
if ($current -eq $Expected) {
    Write-Host "COMPLIANT: $ValueName is already set to $Expected." -ForegroundColor Green
    exit 0
}

Write-Host "NON-COMPLIANT: ValueNameis'(if ($null -eq $current) { 'not set' } else { $current })'. Remediating..." -ForegroundColor Yellow

try {
    if (PSCmdlet.ShouldProcess("RegPath\$ValueName", "Set REG_DWORD to $Expected")) {
        if (-not (Test-Path $RegPath)) {
            New-Item -Path $RegPath -Force | Out-Null
        }
        New-ItemProperty -Path $RegPath -Name $ValueName -PropertyType DWord -Value $Expected -Force | Out-Null

        # Verify
        $verify = (Get-ItemProperty -Path $RegPath -Name ValueName).ValueName
        if ($verify -eq $Expected) {
            Write-Host "FIXED: $ValueName is now set to $Expected." -ForegroundColor Green
            exit 0
        } else {
            Write-Error "Verification failed: ValueNameis'verify'."
            exit 1
        }
    }
} catch {
    Write-Error "Failed to set registry value: (_.Exception.Message)"
    exit 1
}
