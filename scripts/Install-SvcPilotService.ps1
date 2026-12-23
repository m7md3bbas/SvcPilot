<#
.SYNOPSIS
    Installs or upgrades SvcPilot.Service.exe as a self-healing Windows Service that starts automatically
    on VM boot (even with no user logged in) and automatically restarts in 5 seconds if killed or crashed.
    Supports isolated multi-AD / multi-account deployments via -InstanceName and -DataDirectory.
.PARAMETER BinaryPath
    Full path to SvcPilot.Service.exe. Defaults to .\SvcPilot.Service.exe next to this script.
.PARAMETER InstanceName
    Optional instance suffix for running separate isolated services per Active Directory domain/account
    (e.g., -InstanceName "AD2" installs 'SvcPilotService-AD2' using 'C:\ProgramData\SvcPilot-AD2').
.PARAMETER DataDirectory
    Shared machine configuration & encrypted vault directory. Defaults to C:\ProgramData\SvcPilot
    (or C:\ProgramData\SvcPilot-<InstanceName> when -InstanceName is provided).
#>
[CmdletBinding()]
param(
    [string]$BinaryPath = (Join-Path $PSScriptRoot "SvcPilot.Service.exe"),
    [string]$InstanceName = "",
    [string]$DataDirectory = ""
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

$cleanInstance = $InstanceName.Trim()
if ($cleanInstance -and $cleanInstance -notmatch '^[A-Za-z0-9_-]+$') {
    throw "InstanceName '$cleanInstance' may only contain letters, digits, hyphens, and underscores."
}

$serviceName = if ($cleanInstance) { "SvcPilotService-$cleanInstance" } else { "SvcPilotService" }
$displayName = if ($cleanInstance) { "SvcPilot Automation Service ($cleanInstance)" } else { "SvcPilot Automation Service" }
$description = "Unattended scheduled Windows & SQL Server service-account rotation, crash-safe reconciliation, wave orchestration, post-rotation verification, and IT alerting."

if ([string]::IsNullOrWhiteSpace($DataDirectory)) {
    $DataDirectory = if ($cleanInstance) { "C:\ProgramData\SvcPilot-$cleanInstance" } else { "C:\ProgramData\SvcPilot" }
}
$configFilePath = Join-Path $DataDirectory "automation.json"

# 1. Prepare and lock down DataDirectory strictly to SYSTEM + Administrators
if (-not (Test-Path $DataDirectory)) {
    New-Item -ItemType Directory -Path $DataDirectory -Force | Out-Null
}

Write-Host "Hardening NTFS ACLs on $DataDirectory (SYSTEM + Administrators only)..." -ForegroundColor Cyan
icacls $DataDirectory /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null

# 2. Backup existing data config & vault before upgrading (supports fast rollback)
$backupRoot = Join-Path $DataDirectory "Backups"
$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing -and (Test-Path $configFilePath)) {
    $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $snapDir = Join-Path $backupRoot "upgrade_$stamp"
    New-Item -ItemType Directory -Path $snapDir -Force | Out-Null
    foreach ($f in @("automation.json", "servers.json", "vault.dpapi", "last-run.json", "active-job.json")) {
        $src = Join-Path $DataDirectory $f
        if (Test-Path $src) {
            Copy-Item $src (Join-Path $snapDir $f) -Force
        }
    }
    Write-Host "Upgrade snapshot saved to $snapDir" -ForegroundColor DarkGray
}

# 3. Initialize starter config inside $DataDirectory if missing
& $resolvedExe --init-config --config $configFilePath --service-name $serviceName | Out-Host

# 4. Stop & remove existing service registration if upgrading
if ($existing) {
    if ($existing.Status -ne 'Stopped') {
        Write-Host "Stopping existing $serviceName..." -ForegroundColor Yellow
        Stop-Service -Name $serviceName -Force
        $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(25))
    }
    sc.exe delete $serviceName | Out-Null

    # Wait for SCM to finish removing the deleted service entry before re-registering
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 500
    }
}

# 5. Register service as Automatic (Delayed Start) under LocalSystem with explicit --config & --service-name
# Use New-Service (Win32 CreateServiceW directly) so paths containing spaces (e.g., C:\Program Files\SvcPilot\)
# are never corrupted by PowerShell 5.1 native-command quote stripping on sc.exe.
Write-Host "Installing Windows Service '$serviceName'..." -ForegroundColor Cyan
$binPathArg = "`"$resolvedExe`" --config `"$configFilePath`" --service-name `"$serviceName`""
New-Service -Name $serviceName `
    -BinaryPathName $binPathArg `
    -DisplayName $displayName `
    -Description $description `
    -StartupType Automatic | Out-Null

sc.exe config $serviceName start= delayed-auto | Out-Host
if ($LASTEXITCODE -ne 0) { throw "sc.exe config delayed-auto failed with exit code $LASTEXITCODE." }

# 6. Configure self-healing SCM Auto-Recovery (restart in 5s -> 15s -> 60s if killed or crashed)
Write-Host "Configuring 5-second SCM auto-recovery if process is killed or crashes..." -ForegroundColor Cyan
sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Host
sc.exe failureflag $serviceName 1 | Out-Host

# 7. Start service
Write-Host "Starting $serviceName..." -ForegroundColor Cyan
Start-Service -Name $serviceName
Get-Service -Name $serviceName | Format-Table Name, DisplayName, Status, StartType -AutoSize

Write-Host "Done! Configure $configFilePath and run:" -ForegroundColor Green
Write-Host "  `"$resolvedExe`" --set-ad-password --config `"$configFilePath`""
Write-Host "  `"$resolvedExe`" --set-smtp-password --config `"$configFilePath`""
Write-Host "  `"$resolvedExe`" --preflight-check --config `"$configFilePath`""
Write-Host "  `"$resolvedExe`" --test-email --config `"$configFilePath`""
Write-Host "  `"$resolvedExe`" --health --config `"$configFilePath`""
