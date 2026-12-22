<#
.SYNOPSIS
    Stops and removes the SvcPilot Automation Windows Service (preserves C:\ProgramData\SvcPilot data by default).
#>
[CmdletBinding()]
param(
    [switch]$PurgeData,
    [string]$DataDirectory = "C:\ProgramData\SvcPilot"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run this script in an elevated Administrator PowerShell window."
}

$serviceName = "SvcPilotService"
$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne 'Stopped') {
        Write-Host "Stopping $serviceName..." -ForegroundColor Yellow
        Stop-Service -Name $serviceName -Force
        $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
    }

    sc.exe delete $serviceName | Out-Host
    Write-Host "Service '$serviceName' removed." -ForegroundColor Green
}
else {
    Write-Host "Service '$serviceName' is not installed." -ForegroundColor Yellow
}

if ($PurgeData -and (Test-Path $DataDirectory)) {
    Remove-Item -Recurse -Force $DataDirectory
    Write-Host "Purged data directory '$DataDirectory'." -ForegroundColor Yellow
}
