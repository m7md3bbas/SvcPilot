<#
.SYNOPSIS
    Installs SvcPilot.Service.exe as a self-healing Windows Service that starts automatically on VM boot
    (even with no user logged in) and automatically restarts in 5 seconds if killed or crashed.
.PARAMETER BinaryPath
    Full path to SvcPilot.Service.exe. Defaults to .\SvcPilot.Service.exe next to this script.
.PARAMETER DataDirectory
    Shared machine configuration & encrypted vault directory. Defaults to C:\ProgramData\SvcPilot.
#>
[CmdletBinding()]
param(
    [string]$BinaryPath = (Join-Path $PSScriptRoot "SvcPilot.Service.exe"),
    [string]$DataDirectory = "C:\ProgramData\SvcPilot"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Require Administrator
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run this script in an elevated Administrator PowerShell window."
}

$resolvedExe = (Resolve-Path $BinaryPath).Path
if (-not (Test-Path $resolvedExe)) {
    throw "SvcPilot.Service.exe not found at '$BinaryPath'."
}

$serviceName = "SvcPilotService"
$displayName = "SvcPilot Automation Service"
$description = "Unattended scheduled Windows & SQL Server service-account rotation, wave orchestration, post-rotation verification, and IT alerting."

# 1. Prepare and lock down C:\ProgramData\SvcPilot strictly to SYSTEM + Administrators
if (-not (Test-Path $DataDirectory)) {
    New-Item -ItemType Directory -Path $DataDirectory -Force | Out-Null
}

Write-Host "Hardening NTFS ACLs on $DataDirectory (SYSTEM + Administrators only)..." -ForegroundColor Cyan
icacls $DataDirectory /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null

# 2. Initialize starter config if missing
& $resolvedExe --init-config | Out-Host

# 3. Stop & remove existing service registration if upgrading
$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne 'Stopped') {
        Write-Host "Stopping existing $serviceName..." -ForegroundColor Yellow
        Stop-Service -Name $serviceName -Force
        $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
    }
    sc.exe delete $serviceName | Out-Null
    Start-Sleep -Seconds 2
}

# 4. Register service as Automatic (Delayed Start) under LocalSystem
Write-Host "Installing Windows Service '$serviceName'..." -ForegroundColor Cyan
sc.exe create $serviceName binPath= "`"$resolvedExe`"" DisplayName= "`"$displayName`"" start= delayed-auto obj= LocalSystem | Out-Host
if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed with exit code $LASTEXITCODE." }

sc.exe description $serviceName "`"$description`"" | Out-Null

# 5. Configure self-healing SCM Auto-Recovery (restart in 5s -> 15s -> 60s if killed or crashed)
Write-Host "Configuring 5-second SCM auto-recovery if process is killed or crashes..." -ForegroundColor Cyan
sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Host
sc.exe failureflag $serviceName 1 | Out-Host

# 6. Start service
Write-Host "Starting $serviceName..." -ForegroundColor Cyan
Start-Service -Name $serviceName
Get-Service -Name $serviceName | Format-Table Name, DisplayName, Status, StartType -AutoSize

Write-Host "Done! Configure $DataDirectory\automation.json and run:" -ForegroundColor Green
Write-Host "  `"$resolvedExe`" --set-ad-password"
Write-Host "  `"$resolvedExe`" --set-smtp-password"
Write-Host "  `"$resolvedExe`" --test-email"
