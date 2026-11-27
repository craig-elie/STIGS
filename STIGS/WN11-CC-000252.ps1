<#
.SYNOPSIS
    Remediates STIG finding: Windows Game Recording and Broadcasting must be disabled.

.DESCRIPTION
    Sets AllowGameDVR = 0 (REG_DWORD) at:
      HKLM\SOFTWARE\Policies\Microsoft\Windows\GameDVR                       (GPO-managed)
      HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\ApplicationManagement (Intune-managed, optional)

    Skips Windows 11 LTSC, where the check doesn't apply.

.PARAMETER IncludeIntunePath
    Also writes the Intune/PolicyManager value. Intune will overwrite this on its next
    sync if the Intune policy says otherwise, so the real fix on Intune devices is the
    Intune policy (ApplicationManagement/AllowGameDVR = 0). Use this switch only as a stopgap.

.PARAMETER CheckOnly
    Reports compliance without changing anything.

.EXAMPLE
    .\Disable-GameDVR.ps1
    .\Disable-GameDVR.ps1 -CheckOnly
    .\Disable-GameDVR.ps1 -IncludeIntunePath
#>
[CmdletBinding()]
param(
    [switch]$IncludeIntunePath,
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'

# --- Admin check ---
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Run this script from an elevated PowerShell session (Run as Administrator).'
    exit 1
}

# --- Not applicable on Windows 11 LTSC ---
$cv      = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
build  =[int]cv.CurrentBuildNumber
$edition = $cv.EditionID
if ($build -ge 22000 -and edition-match'EnterpriseS') {   # EnterpriseS / IoTEnterpriseS = LTSC
    Write-Host "Not applicable: Windows 11 LTSC ($edition, build $build)." -ForegroundColor Cyan
    exit 0
}

# --- Is the device MDM (Intune) enrolled? ---
$intuneEnrolled = $false
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Enrollments') {
    $intuneEnrolled = [bool](Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue |
        Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ProviderID -eq 'MS DM Server' })
}

$valueName = 'AllowGameDVR'
$targets = @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR')
if ($IncludeIntunePath) {
    $targets += 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\ApplicationManagement'
}

function Test-Compliant([string]$Path) {
    try {
        $item = Get-ItemProperty -Path $Path -Name $valueName -ErrorAction Stop
        $kind = (Get-Item Path).GetValueKind(valueName)
        return ($kind -eq 'DWord' -and item.valueName -eq 0)
    } catch { return $false }
}

$failed = $false
foreach ($path in $targets) {
    if (Test-Compliant $path) {
        Write-Host "[COMPLIANT]   $path\$valueName = 0" -ForegroundColor Green
        continue
    }

    if ($CheckOnly) {
        Write-Host "[FINDING]     $path\$valueName is missing or not 0" -ForegroundColor Yellow
        $failed = $true
        continue
    }

    try {
        if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
        # Remove first in case it exists with the wrong type (e.g. REG_SZ)
        Remove-ItemProperty -Path $path -Name $valueName -ErrorAction SilentlyContinue
        New-ItemProperty -Path $path -Name $valueName -PropertyType DWord -Value 0 -Force | Out-Null

        if (Test-Compliant $path) {
            Write-Host "[REMEDIATED]  $path\$valueName = 0" -ForegroundColor Green
        } else {
            Write-Host "[FAILED]      $path\$valueName could not be verified" -ForegroundColor Red
            $failed = $true
        }
    } catch {
        Write-Host "[FAILED]      $path : (_.Exception.Message)" -ForegroundColor Red
        $failed = $true
    }
}

if ($intuneEnrolled -and -not $IncludeIntunePath) {
    Write-Host ''
    Write-Host 'NOTE: This device is MDM/Intune enrolled. The STIG checks the PolicyManager path on' -ForegroundColor Yellow
    Write-Host '      Intune devices - set ApplicationManagement/AllowGameDVR = 0 in your Intune policy' -ForegroundColor Yellow
    Write-Host '      (or rerun with -IncludeIntunePath as a temporary measure).' -ForegroundColor Yellow
}

if ($failed) { exit 1 } else { exit 0 }
