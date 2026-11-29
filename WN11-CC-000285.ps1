<#
.SYNOPSIS
    Remediates STIG finding: "Require secure RPC communication" (Remote Desktop Session Host).

.DESCRIPTION
    Sets HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\fEncryptRPCTraffic = 1 (REG_DWORD).
    This is equivalent to the Group Policy setting:
      Computer Configuration > Administrative Templates > Windows Components >
      Remote Desktop Services > Remote Desktop Session Host > Security >
      "Require secure RPC communication" = Enabled

.NOTES
    Run as Administrator. Use -WhatIf to preview changes.
    Domain GPOs override local registry changes at the next policy refresh; if this
    setting keeps reverting, set it in the GPO that applies to this machine instead.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param()

$ErrorActionPreference = 'Stop'

# --- Require elevation ---
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "This script must be run as Administrator."
    exit 1
}

$RegPath   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$ValueName = 'fEncryptRPCTraffic'
$Expected  = 1

function Get-CurrentValue {
    try {
        (Get-ItemProperty -Path $RegPath -Name ValueName-ErrorActionStop).ValueName
    } catch {
        $null
    }
}

# --- Check current state ---
$current = Get-CurrentValue
if ($current -eq $Expected) {
    Write-Host "[COMPLIANT] $ValueName is already set to $Expected." -ForegroundColor Green
    exit 0
}

Write-Host "[FINDING] $ValueName is currently: (if(null -eq $current) { 'not present' } else { $current })" -ForegroundColor Yellow

# --- Remediate ---
try {
    if (-not (Test-Path $RegPath)) {
        if (PSCmdlet.ShouldProcess(RegPath, 'Create registry key')) {
            New-Item -Path $RegPath -Force | Out-Null
        }
    }

    if (PSCmdlet.ShouldProcess("RegPath\$ValueName", "Set REG_DWORD to $Expected")) {
        New-ItemProperty -Path $RegPath -Name $ValueName -Value $Expected -PropertyType DWord -Force | Out-Null
    }
} catch {
    Write-Error "Failed to set registry value: $_"
    exit 1
}

if ($WhatIfPreference) { exit 0 }

# --- Verify ---
$verify = Get-CurrentValue
if ($verify -eq $Expected) {
    Write-Host "[FIXED] $ValueName set to $Expected. Verified." -ForegroundColor Green
    exit 0
} else {
    Write-Error "[FAILED] Verification failed. Current value: $verify"
    exit 1
}
