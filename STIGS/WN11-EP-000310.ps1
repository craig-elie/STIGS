<#
.SYNOPSIS
    Remediates STIG finding: Kernel DMA Protection - Enumeration policy for external
    devices incompatible with Kernel DMA Protection must be set to "Block All".

.DESCRIPTION
    Sets HKLM\Software\Policies\Microsoft\Windows\Kernel DMA Protection\DeviceEnumerationPolicy
    to REG_DWORD 0 (Block All). This is the same value set by the GPO:
      Computer Configuration > Administrative Templates > System > Kernel DMA Protection >
      "Enumeration policy for external devices incompatible with Kernel DMA Protection"
      = Enabled, Enumeration Policy = "Block All"

    Policy values: 0 = Block All, 1 = Only after log in / screen unlock, 2 = Allow All

.PARAMETER CheckOnly
    Report compliance status without making changes.

.EXAMPLE
    .\Fix-KernelDMAProtection.ps1
    .\Fix-KernelDMAProtection.ps1 -CheckOnly
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'

$RegPath   = 'HKLM:\Software\Policies\Microsoft\Windows\Kernel DMA Protection'
$ValueName = 'DeviceEnumerationPolicy'
$Expected  = 0

function Test-Compliance {
    try {
        $current = Get-ItemProperty -Path $RegPath -Name $ValueName -ErrorAction Stop |
                   Select-Object -ExpandProperty $ValueName
        $kind = (Get-Item -Path RegPath).GetValueKind(ValueName)
        return [pscustomobject]@{
            Exists    = $true
            Value     = $current
            Type      = $kind
            Compliant = ($current -eq $Expected -and $kind -eq 'DWord')
        }
    }
    catch {
        return [pscustomobject]@{ Exists = $false; Value = $null; Type = $null; Compliant = $false }
    }
}

# --- Require elevation ---
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'This script must be run from an elevated (Run as Administrator) PowerShell session.'
    exit 1
}

# --- Pre-check ---
$before = Test-Compliance
if ($before.Exists) {
    Write-Host "Current value: $ValueName = (before.Value) ((before.Type))"
} else {
    Write-Host "Current value: $ValueName does not exist."
}

if ($before.Compliant) {
    Write-Host 'COMPLIANT - no changes needed.' -ForegroundColor Green
    exit 0
}

if ($CheckOnly) {
    Write-Host 'NOT COMPLIANT (finding). Run without -CheckOnly to remediate.' -ForegroundColor Yellow
    exit 2
}

# --- Remediate ---
try {
    if (-not (Test-Path -Path $RegPath)) {
        New-Item -Path $RegPath -Force | Out-Null
        Write-Host "Created key: $RegPath"
    }

    # Remove first in case it exists with the wrong type (e.g. REG_SZ)
    if ($before.Exists -and $before.Type -ne 'DWord') {
        Remove-ItemProperty -Path $RegPath -Name $ValueName -Force
    }

    New-ItemProperty -Path $RegPath -Name $ValueName -PropertyType DWord -Value $Expected -Force | Out-Null
    Write-Host "Set $ValueName = $Expected (REG_DWORD)"
}
catch {
    Write-Error "Failed to set registry value: $_"
    exit 1
}

# --- Verify ---
$after = Test-Compliance
if ($after.Compliant) {
    Write-Host 'REMEDIATED - system is now compliant.' -ForegroundColor Green
    Write-Host 'A restart is recommended for the policy to take full effect.'
    exit 0
} else {
    Write-Error 'Verification failed - value is still not compliant.'
    exit 1
}
