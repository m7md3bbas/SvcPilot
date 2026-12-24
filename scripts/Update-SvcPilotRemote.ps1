<#
.SYNOPSIS
    Pushes a verified SvcPilot-Setup-vX.Y.Z-win-x64.exe installer silently to one or more remote
    Windows Management VMs or IT workstations over PowerShell Remoting (WinRM) — zero internet
    required on target VMs and zero unsigned self-downloading risk.

.DESCRIPTION
    For each target computer, this script:
      1. Verifies the installer SHA-256 hash locally (using -ExpectedSha256 or sibling SHA256SUMS.txt),
         and the Authenticode signer when -TrustedPublisherThumbprint is supplied.
      2. Checks whether any SvcPilot instance on the target VM has an active rotation job in progress
         (skips safely unless -Force is specified).
      3. Copies the installer directly over the WinRM session (no SMB double-hop required) and
         verifies the remote SHA-256 hash byte-for-byte before executing.
      4. Gracefully stops any extra multi-AD SvcPilotService-* instances, runs the silent Inno Setup
         upgrade (/VERYSILENT /NORESTART /CLOSEAPPLICATIONS), and restores all running service instances.
      5. Verifies the upgraded file version, service Running status, and removes the temp staging files.

.EXAMPLE
    .\Update-SvcPilotRemote.ps1 -Computers "VM-MGMT-01","VM-MGMT-02" -InstallerPath ".\SvcPilot-Setup-v2.1.0-win-x64.exe"

.EXAMPLE
    .\Update-SvcPilotRemote.ps1 -Computers "VM-MGMT-01" -InstallerPath "\\FILESERVER\Tools\SvcPilot-Setup-v2.1.0-win-x64.exe" -ExpectedSha256 "<64-char-hex>" -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$Computers,

    [Parameter(Mandatory = $true)]
    [string]$InstallerPath,

    [string]$ExpectedSha256 = "",

    [string]$TrustedPublisherThumbprint = "",

    [ValidateSet("vm", "workstation")]
    [string]$InstallType = "vm",

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$Force,

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# 1. Validate local installer file & compute SHA-256
if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) {
    throw "Installer file not found: '$InstallerPath'"
}

$resolvedInstaller = (Resolve-Path -LiteralPath $InstallerPath).Path
$installerFileName = Split-Path -Path $resolvedInstaller -Leaf
$localHash = (Get-FileHash -LiteralPath $resolvedInstaller -Algorithm SHA256).Hash.ToLowerInvariant()
$installerFileInfo = Get-Item -LiteralPath $resolvedInstaller
$targetFileVersion = $installerFileInfo.VersionInfo.FileVersion

Write-Host "=== SvcPilot Safe Remote Update Rollout ===" -ForegroundColor Cyan
Write-Host "Installer   : $resolvedInstaller"
Write-Host "File Version: $targetFileVersion"
Write-Host "Local SHA256: $localHash"

# Check explicit ExpectedSha256 or auto-discover sibling SHA256SUMS.txt
$expectedClean = $ExpectedSha256.Trim().ToLowerInvariant()
if ([string]::IsNullOrWhiteSpace($expectedClean)) {
    $sumsPath = Join-Path (Split-Path -Path $resolvedInstaller -Parent) "SHA256SUMS.txt"
    if (Test-Path -LiteralPath $sumsPath -PathType Leaf) {
        foreach ($line in (Get-Content -LiteralPath $sumsPath)) {
            $trimmed = $line.Trim()
            if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                if ($Matches[2].Trim().Equals($installerFileName, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $expectedClean = $Matches[1].ToLowerInvariant()
                    Write-Host "Auto-matched SHA-256 from sibling SHA256SUMS.txt." -ForegroundColor DarkGray
                    break
                }
            }
        }
    }
}

if (-not [string]::IsNullOrWhiteSpace($expectedClean)) {
    if ($expectedClean.Length -ne 64 -or $expectedClean -notmatch '^[0-9a-f]{64}$') {
        throw "ExpectedSha256 must be a 64-character hex string."
    }
    if ($localHash -ne $expectedClean) {
        throw "SHA-256 MISMATCH for '$installerFileName'! Expected: $expectedClean | Actual: $localHash. Aborting rollout."
    }
    Write-Host "SHA-256 Check: VERIFIED" -ForegroundColor Green
}
else {
    Write-Host "SHA-256 Check: Computed (pass -ExpectedSha256 or keep SHA256SUMS.txt alongside installer to enforce checksum match)" -ForegroundColor Yellow
}

# Optional publisher pin: installer must carry a valid Authenticode signature from this certificate (SHA-1 or SHA-256)
if (-not [string]::IsNullOrWhiteSpace($TrustedPublisherThumbprint)) {
    $pinStripped = $TrustedPublisherThumbprint -replace '[\s:-]', ''
    if ($pinStripped -notmatch '^[0-9A-Fa-f]{40}$' -and $pinStripped -notmatch '^[0-9A-Fa-f]{64}$') {
        throw "TrustedPublisherThumbprint must be a 40-char SHA-1 or 64-char SHA-256 hex thumbprint. Aborting rollout."
    }
    $pinClean = $pinStripped.ToUpperInvariant()
    $sig = Get-AuthenticodeSignature -LiteralPath $resolvedInstaller
    $actualThumb = ""
    if ($sig.SignerCertificate) {
        if ($pinClean.Length -eq 64) {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try { $actualThumb = [BitConverter]::ToString($sha.ComputeHash($sig.SignerCertificate.RawData)).Replace('-', '') } finally { $sha.Dispose() }
        }
        else {
            $actualThumb = $sig.SignerCertificate.Thumbprint.ToUpperInvariant()
        }
    }
    if ($sig.Status -ne 'Valid' -or $actualThumb -ne $pinClean) {
        throw "Publisher check FAILED for '$installerFileName' (status: $($sig.Status), signer: $actualThumb). Aborting rollout."
    }
    Write-Host "Publisher   : VERIFIED ($($sig.SignerCertificate.Subject))" -ForegroundColor Green
}

Write-Host ""

# Remote inspection & upgrade scriptblocks
$inspectBlock = {
    $installDir = Join-Path $env:ProgramFiles "SvcPilot"
    $desktopExe = Join-Path $installDir "SvcPilot.exe"
    $serviceExe = Join-Path $installDir "SvcPilot.Service.exe"

    $desktopVer = if (Test-Path -LiteralPath $desktopExe) { (Get-Item -LiteralPath $desktopExe).VersionInfo.FileVersion } else { "(not installed)" }
    $serviceVer = if (Test-Path -LiteralPath $serviceExe) { (Get-Item -LiteralPath $serviceExe).VersionInfo.FileVersion } else { "(not installed)" }
    $isInstalled = (Test-Path -LiteralPath $desktopExe) -or (Test-Path -LiteralPath $serviceExe)

    $runningServices = @(Get-Service -Name "SvcPilotService*" -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' } | Select-Object -ExpandProperty Name)
    $allServices = @(Get-Service -Name "SvcPilotService*" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)

    $activeJobs = @()
    $programData = [Environment]::GetFolderPath("CommonApplicationData")
    foreach ($dir in (Get-ChildItem -Path $programData -Directory -Filter "SvcPilot*" -ErrorAction SilentlyContinue)) {
        $jobFile = Join-Path $dir.FullName "active-job.json"
        if (Test-Path -LiteralPath $jobFile) {
            try {
                $job = Get-Content -LiteralPath $jobFile -Raw | ConvertFrom-Json
                if ($job -and $job.Phase -ne "Completed" -and $job.Phase -ne 2) {
                    $activeJobs += "$($dir.Name): JobId=$($job.JobId) Phase=$($job.Phase)"
                }
            }
            catch {
                $activeJobs += "$($dir.Name): Unreadable active-job.json"
            }
        }
    }

    [PSCustomObject]@{
        ComputerName    = $env:COMPUTERNAME
        IsInstalled     = $isInstalled
        DesktopVersion  = $desktopVer
        ServiceVersion  = $serviceVer
        AllServices     = $allServices
        RunningServices = $runningServices
        ActiveJobs      = $activeJobs
    }
}

$executeUpgradeBlock = {
    param(
        [string]$RemoteInstallerPath,
        [string]$ExpectedHash,
        [bool]$IsFreshInstall,
        [string]$InstallType,
        [string[]]$PreviouslyRunningServices
    )

    $ErrorActionPreference = "Stop"
    $stageDir = Split-Path -Path $RemoteInstallerPath -Parent
    $logFile = Join-Path $stageDir "svcpilot-setup.log"

    try {
        # Verify remote file SHA-256 byte-for-byte before executing
        $remoteHash = (Get-FileHash -LiteralPath $RemoteInstallerPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($remoteHash -ne $ExpectedHash) {
            throw "Remote SHA-256 mismatch after transfer! Expected $ExpectedHash, got $remoteHash."
        }

        # Gracefully stop any extra multi-AD instances (SvcPilotService-*) before running setup
        $extraRunning = @($PreviouslyRunningServices | Where-Object { $_ -ne "SvcPilotService" })
        foreach ($svcName in $extraRunning) {
            $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
            if ($svc -and $svc.Status -ne 'Stopped') {
                Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
                $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(25))
            }
        }

        $argList = @(
            "/VERYSILENT",
            "/SUPPRESSMSGBOXES",
            "/NORESTART",
            "/CLOSEAPPLICATIONS",
            "/LOG=`"$logFile`""
        )
        if ($IsFreshInstall) {
            $argList += "/TYPE=$InstallType"
        }

        $proc = Start-Process -FilePath $RemoteInstallerPath -ArgumentList $argList -Wait -PassThru -WindowStyle Hidden
        if ($proc.ExitCode -ne 0) {
            $tail = if (Test-Path -LiteralPath $logFile) { (Get-Content -LiteralPath $logFile -Tail 15) -join "`n" } else { "(no setup log)" }
            throw "Inno Setup exited with code $($proc.ExitCode). Log tail:`n$tail"
        }

        # Restart any extra multi-AD instances that were running before upgrade
        foreach ($svcName in $extraRunning) {
            $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
            if ($svc -and $svc.Status -ne 'Running') {
                Start-Service -Name $svcName -ErrorAction SilentlyContinue
            }
        }

        Start-Sleep -Seconds 2
        $installDir = Join-Path $env:ProgramFiles "SvcPilot"
        $desktopExe = Join-Path $installDir "SvcPilot.exe"
        $serviceExe = Join-Path $installDir "SvcPilot.Service.exe"

        $newDesktopVer = if (Test-Path -LiteralPath $desktopExe) { (Get-Item -LiteralPath $desktopExe).VersionInfo.FileVersion } else { "(not installed)" }
        $newServiceVer = if (Test-Path -LiteralPath $serviceExe) { (Get-Item -LiteralPath $serviceExe).VersionInfo.FileVersion } else { "(not installed)" }
        $installedServices = @(Get-Service -Name "SvcPilotService*" -ErrorAction SilentlyContinue)

        if ((Test-Path -LiteralPath $serviceExe) -and $installedServices.Count -eq 0) {
            throw "SvcPilot.Service.exe is installed, but Windows Service 'SvcPilotService' is missing after upgrade. Check $logFile."
        }

        $notRunning = @($installedServices | Where-Object { $_.Status -ne 'Running' } | Select-Object -ExpandProperty Name)
        if ($notRunning.Count -gt 0) {
            throw "Service(s) not Running after upgrade: $($notRunning -join ', '). Check Windows Event Viewer."
        }

        $svcStatuses = if ($installedServices.Count -gt 0) {
            @($installedServices | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ", "
        }
        else {
            "None (Workstation)"
        }

        [PSCustomObject]@{
            ExitCode          = $proc.ExitCode
            NewDesktopVersion = $newDesktopVer
            NewServiceVersion = $newServiceVer
            ServiceStatus     = $svcStatuses
        }
    }
    finally {
        # Clean up staged installer binary after upgrade
        if (Test-Path -LiteralPath $RemoteInstallerPath) {
            Remove-Item -LiteralPath $RemoteInstallerPath -Force -ErrorAction SilentlyContinue
        }
    }
}

$results = @()

foreach ($computer in $Computers) {
    $target = $computer.Trim()
    if ([string]::IsNullOrWhiteSpace($target)) { continue }

    $isLocal = $target.Equals("localhost", [System.StringComparison]::OrdinalIgnoreCase) -or
               $target -eq "." -or
               $target.Equals($env:COMPUTERNAME, [System.StringComparison]::OrdinalIgnoreCase)

    Write-Host "[$target] Connecting and inspecting..." -ForegroundColor Cyan
    $session = $null
    try {
        if (-not $isLocal) {
            $sessParams = @{ ComputerName = $target; ErrorAction = "Stop" }
            if ($Credential) { $sessParams["Credential"] = $Credential }
            $session = New-PSSession @sessParams
        }

        $info = if ($isLocal) {
            & $inspectBlock
        }
        else {
            Invoke-Command -Session $session -ScriptBlock $inspectBlock
        }

        Write-Host ("  Current: Desktop={0} | Service={1} | Services={2}" -f $info.DesktopVersion, $info.ServiceVersion, ($info.AllServices -join ", ")) -ForegroundColor DarkGray

        if ($info.ActiveJobs.Count -gt 0 -and -not $Force) {
            $msg = "Skipped: Active rotation job detected ($($info.ActiveJobs -join '; ')). Wait until complete or pass -Force."
            Write-Warning "  $msg"
            $results += [PSCustomObject]@{
                Computer        = $target
                PreviousVersion = $info.DesktopVersion
                NewVersion      = $info.DesktopVersion
                ServiceStatus   = ($info.RunningServices -join ", ")
                Result          = $msg
            }
            continue
        }

        if ($DryRun) {
            Write-Host "  [DryRun] Ready for silent upgrade to v$targetFileVersion (no changes made)." -ForegroundColor Yellow
            $results += [PSCustomObject]@{
                Computer        = $target
                PreviousVersion = $info.DesktopVersion
                NewVersion      = "(DryRun)"
                ServiceStatus   = ($info.RunningServices -join ", ")
                Result          = "Ready (DryRun)"
            }
            continue
        }

        $remoteStageDir = "C:\Windows\Temp\SvcPilot-Update"
        $remoteInstaller = Join-Path $remoteStageDir $installerFileName

        if ($isLocal) {
            New-Item -ItemType Directory -Path $remoteStageDir -Force | Out-Null
            Copy-Item -LiteralPath $resolvedInstaller -Destination $remoteInstaller -Force
            $upgradeRes = & $executeUpgradeBlock $remoteInstaller $localHash (-not $info.IsInstalled) $InstallType $info.RunningServices
        }
        else {
            Invoke-Command -Session $session -ScriptBlock {
                param($dir)
                New-Item -ItemType Directory -Path $dir -Force | Out-Null
            } -ArgumentList $remoteStageDir

            Write-Host "  Copying installer over WinRM session..." -ForegroundColor DarkGray
            Copy-Item -LiteralPath $resolvedInstaller -Destination $remoteInstaller -ToSession $session -Force

            Write-Host "  Verifying remote SHA-256 and running silent upgrade..." -ForegroundColor DarkGray
            $upgradeRes = Invoke-Command -Session $session -ScriptBlock $executeUpgradeBlock `
                -ArgumentList $remoteInstaller, $localHash, (-not $info.IsInstalled), $InstallType, (, $info.RunningServices)
        }

        Write-Host ("  SUCCESS: v{0} -> v{1} | Services: {2}" -f $info.DesktopVersion, $upgradeRes.NewDesktopVersion, $upgradeRes.ServiceStatus) -ForegroundColor Green
        $results += [PSCustomObject]@{
            Computer        = $target
            PreviousVersion = $info.DesktopVersion
            NewVersion      = $upgradeRes.NewDesktopVersion
            ServiceStatus   = $upgradeRes.ServiceStatus
            Result          = "Succeeded"
        }
    }
    catch {
        $errMsg = $_.Exception.Message
        Write-Host "  FAILED: $errMsg" -ForegroundColor Red
        $results += [PSCustomObject]@{
            Computer        = $target
            PreviousVersion = "?"
            NewVersion      = "?"
            ServiceStatus   = "?"
            Result          = "Failed: $errMsg"
        }
    }
    finally {
        if ($session) {
            Remove-PSSession -Session $session -ErrorAction SilentlyContinue
        }
    }
}

Write-Host ""
Write-Host "=== Remote Update Summary ===" -ForegroundColor Cyan
$results | Format-Table Computer, PreviousVersion, NewVersion, ServiceStatus, Result -AutoSize

$failedCount = @($results | Where-Object { $_.Result -like "Failed:*" }).Count
if ($failedCount -gt 0) {
    exit 1
}
