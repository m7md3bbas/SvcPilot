<#
.SYNOPSIS
    Stops and removes the SvcPilot Automation Windows Service (preserves data directory by default).
.PARAMETER InstanceName
    Optional instance suffix matching Install-SvcPilotService.ps1 -InstanceName (e.g., "AD2").
#>
[CmdletBinding()]
param(
    [string]$InstanceName = "",
    [switch]$PurgeData,
    [string]$DataDirectory = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run this script in an elevated Administrator PowerShell window."
}

$cleanInstance = $InstanceName.Trim()
$serviceName = if ($cleanInstance) { "SvcPilotService-$cleanInstance" } else { "SvcPilotService" }
if ([string]::IsNullOrWhiteSpace($DataDirectory)) {
    $DataDirectory = if ($cleanInstance) { "C:\ProgramData\SvcPilot-$cleanInstance" } else { "C:\ProgramData\SvcPilot" }
}

$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne 'Stopped') {
        Write-Host "Stopping $serviceName..." -ForegroundColor Yellow
        Stop-Service -Name $serviceName -Force
        $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(25))
    }

    sc.exe delete $serviceName | Out-Null
    Write-Host "Service '$serviceName' removed." -ForegroundColor Green
}
else {
    Write-Host "Service '$serviceName' is not installed." -ForegroundColor Yellow
}

if ($PurgeData -and (Test-Path $DataDirectory)) {
    Remove-Item -Recurse -Force $DataDirectory
    Write-Host "Purged data directory '$DataDirectory'." -ForegroundColor Yellow
}
