using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Purely local (100% offline) manager for staged SvcPilot updates downloaded by <c>SvcPilot.Service.exe</c>.
/// Reads <c>staged-update.json</c>, verifies SHA-256 digests, enforces active-rotation safety locks,
/// and launches a detached silent upgrade + automatic Desktop UI relaunch without locking any files
/// under <c>C:\Program Files\SvcPilot\</c>.
/// </summary>
public static class StagedUpdateManager
{
    public const string StagedManifestFileName = "staged-update.json";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public static string DefaultUpdatesDirectory =>
        Path.Combine(AutomationConfig.DefaultBaseDirectory, "Updates");

    public static string ResolveUpdatesDirectory(string? configPath = null)
    {
        var baseDir = string.IsNullOrWhiteSpace(configPath)
            ? AutomationConfig.DefaultBaseDirectory
            : (Path.GetDirectoryName(configPath) ?? AutomationConfig.DefaultBaseDirectory);
        return Path.Combine(baseDir, "Updates");
    }

    public static string GetStagedManifestPath(string? updatesDirectory = null) =>
        Path.Combine(
            string.IsNullOrWhiteSpace(updatesDirectory) ? DefaultUpdatesDirectory : updatesDirectory,
            StagedManifestFileName);

    public static void SaveStagedUpdate(StagedUpdateRecord record, string? updatesDirectory = null)
    {
        var dir = string.IsNullOrWhiteSpace(updatesDirectory) ? DefaultUpdatesDirectory : updatesDirectory;
        Directory.CreateDirectory(dir);
        AtomicFileWriter.WriteAllText(
            GetStagedManifestPath(dir),
            JsonSerializer.Serialize(record, JsonOptions));
    }

    /// <summary>
    /// Returns the staged update record if a valid, newer installer is ready on disk.
    /// Automatically cleans up stale metadata once the installed version catches up or surpasses the staged version.
    /// </summary>
    public static StagedUpdateRecord? TryGetReadyStagedUpdate(
        string installedVersion,
        string? updatesDirectory = null)
    {
        var dir = string.IsNullOrWhiteSpace(updatesDirectory) ? DefaultUpdatesDirectory : updatesDirectory;
        var manifestPath = GetStagedManifestPath(dir);
        if (!File.Exists(manifestPath))
        {
            return null;
        }

        try
        {
            var record = JsonSerializer.Deserialize<StagedUpdateRecord>(
                File.ReadAllText(manifestPath),
                JsonOptions);

            if (record is null ||
                string.IsNullOrWhiteSpace(record.Version) ||
                string.IsNullOrWhiteSpace(record.InstallerPath) ||
                string.IsNullOrWhiteSpace(record.Sha256))
            {
                return null;
            }

            if (!ReleaseManifestParser.TryParseSemanticVersion(record.Version, out var stagedVer) ||
                stagedVer is null)
            {
                return null;
            }

            ReleaseManifestParser.TryParseSemanticVersion(installedVersion, out var currentVer);
            currentVer ??= new Version(0, 0, 0);

            if (stagedVer <= currentVer)
            {
                // Already upgraded to or past this version — best-effort cleanup of old staged files
                TryClearStagedUpdate(dir);
                return null;
            }

            if (!File.Exists(record.InstallerPath))
            {
                return null;
            }

            return record;
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(StagedUpdateManager), $"Could not inspect staged update manifest '{manifestPath}'", ex);
            return null;
        }
    }

    public static void TryClearStagedUpdate(string? updatesDirectory = null)
    {
        var dir = string.IsNullOrWhiteSpace(updatesDirectory) ? DefaultUpdatesDirectory : updatesDirectory;
        var manifestPath = GetStagedManifestPath(dir);
        try
        {
            if (File.Exists(manifestPath))
            {
                try
                {
                    var rec = JsonSerializer.Deserialize<StagedUpdateRecord>(File.ReadAllText(manifestPath), JsonOptions);
                    if (rec is not null && !string.IsNullOrWhiteSpace(rec.InstallerPath) && File.Exists(rec.InstallerPath))
                    {
                        File.Delete(rec.InstallerPath);
                    }
                }
                catch
                {
                    // Best-effort cleanup
                }

                File.Delete(manifestPath);
            }
        }
        catch
        {
            // Non-admin desktop user may not have write access to ProgramData\SvcPilot\Updates; service cleans it up next tick.
        }
    }

    public static string ComputeFileSha256(string filePath)
    {
        using var stream = File.OpenRead(filePath);
        var hash = SHA256.HashData(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static bool VerifyFileSha256(string filePath, string expectedSha256)
    {
        if (string.IsNullOrWhiteSpace(filePath) ||
            string.IsNullOrWhiteSpace(expectedSha256) ||
            !File.Exists(filePath))
        {
            return false;
        }

        var expected = expectedSha256.Trim().ToLowerInvariant();
        if (expected.Length != 64)
        {
            return false;
        }

        var actual = ComputeFileSha256(filePath);
        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(actual),
            Encoding.ASCII.GetBytes(expected));
    }

    /// <summary>
    /// Verifies that no SvcPilot instance under <paramref name="programDataRoot"/> currently has an
    /// active in-progress rotation job so applying an update can never interrupt a live AD rotation.
    /// </summary>
    public static (bool Safe, string Reason) CheckNoActiveRotationJob(string? programDataRoot = null)
    {
        var root = string.IsNullOrWhiteSpace(programDataRoot)
            ? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
            : programDataRoot;

        if (!Directory.Exists(root))
        {
            return (true, string.Empty);
        }

        foreach (var dir in Directory.GetDirectories(root, "SvcPilot*"))
        {
            var jobPath = Path.Combine(dir, "active-job.json");
            if (!File.Exists(jobPath))
            {
                continue;
            }

            try
            {
                var job = RotationJobStore.LoadActiveJob(jobPath);
                if (job is not null && job.Phase is RotationJobPhase.PendingAdChange or RotationJobPhase.PropagatingServices)
                {
                    return (false, $"Cannot apply update while rotation job '{job.JobId}' ({job.Phase}) is active in {dir}. Wait until it finishes.");
                }
            }
            catch
            {
                // Ignore unreadable lock/job file from non-admin read
            }
        }

        return (true, string.Empty);
    }

    /// <summary>
    /// Validates the staged installer SHA-256, checks active-rotation safety, writes a self-cleaning
    /// detached apply script in %TEMP%, and launches it (elevating via UAC if needed) so the caller
    /// can immediately shut down <c>SvcPilot.exe</c> and let Inno Setup silently upgrade and relaunch.
    /// </summary>
    public static (bool Launched, string Message) LaunchStagedUpdate(
        StagedUpdateRecord staged,
        int waitForPid,
        bool relaunchUi,
        string? relaunchExePath = null,
        string? updatesDirectory = null,
        UpdateCheckConfig? signingPolicy = null)
    {
        if (!File.Exists(staged.InstallerPath))
        {
            return (false, $"Staged installer file is missing: {staged.InstallerPath}");
        }

        var (safe, reason) = CheckNoActiveRotationJob();
        if (!safe)
        {
            return (false, reason);
        }

        if (!VerifyFileSha256(staged.InstallerPath, staged.Sha256))
        {
            return (false, "Staged installer failed SHA-256 verification. Update aborted for safety.");
        }

        var updatesDir = string.IsNullOrWhiteSpace(updatesDirectory)
            ? (Path.GetDirectoryName(staged.InstallerPath) ?? DefaultUpdatesDirectory)
            : updatesDirectory;

        var effectivePolicy = signingPolicy ?? TryLoadSigningPolicyForUpdatesDir(updatesDir);
        var (signerOk, signerMessage, verifiedSignerThumbprint) = VerifyStagedSigner(
            staged,
            InstallerSignatureVerifier.Inspect,
            effectivePolicy);
        if (!signerOk)
        {
            return (false, signerMessage);
        }

        var manifestPath = GetStagedManifestPath(updatesDir);
        var targetUiExe = string.IsNullOrWhiteSpace(relaunchExePath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SvcPilot", "SvcPilot.exe")
            : relaunchExePath;

        var scriptPath = Path.Combine(
            Path.GetTempPath(),
            $"svcpilot-apply-update-{Guid.NewGuid():N}.ps1");

        var scriptContent = BuildApplyScript(
            staged.InstallerPath,
            staged.Sha256,
            manifestPath,
            waitForPid,
            relaunchUi,
            targetUiExe,
            string.IsNullOrEmpty(verifiedSignerThumbprint) ? staged.SignerThumbprint : verifiedSignerThumbprint);

        File.WriteAllText(scriptPath, scriptContent, Encoding.UTF8);

        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = $"-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{scriptPath}\"",
            UseShellExecute = true,
            WindowStyle = ProcessWindowStyle.Hidden
        };

        if (!IsElevated())
        {
            psi.Verb = "runas";
        }

        try
        {
            Process.Start(psi);
            return (true, $"Applying SvcPilot v{staged.Version}...");
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            TryDeleteQuietly(scriptPath);
            return (false, "Update cancelled at UAC prompt.");
        }
        catch (Exception ex)
        {
            TryDeleteQuietly(scriptPath);
            return (false, $"Could not start update installer: {ex.Message}");
        }
    }

    internal static string BuildApplyScript(
        string installerPath,
        string expectedSha256,
        string manifestPath,
        int waitForPid,
        bool relaunchUi,
        string targetUiExe,
        string? expectedSignerThumbprint = null)
    {
        static string Esc(string s) => s.Replace("'", "''");
        var signer = InstallerSignatureVerifier.NormalizeThumbprint(expectedSignerThumbprint);
        var relaunchFlag = relaunchUi ? "$true" : "$false";

        return $$"""
            $ErrorActionPreference = 'Stop'
            $installer = '{{Esc(installerPath)}}'
            $expectedHash = '{{Esc(expectedSha256.Trim().ToLowerInvariant())}}'
            $manifest = '{{Esc(manifestPath)}}'
            $waitPid = {{waitForPid}}
            $relaunch = {{relaunchFlag}}
            $uiExe = '{{Esc(targetUiExe)}}'
            $expectedSigner = '{{signer}}'
            $logPath = Join-Path $env:TEMP 'svcpilot-staged-upgrade.log'

            try {
                if ($waitPid -gt 0) {
                    $deadline = (Get-Date).AddSeconds(15)
                    while ((Get-Process -Id $waitPid -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
                        Start-Sleep -Milliseconds 250
                    }
                }

                if (-not (Test-Path -LiteralPath $installer)) { exit 2 }
                $actual = (Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($actual -ne $expectedHash) { exit 3 }

                if ($expectedSigner) {
                    $sig = Get-AuthenticodeSignature -LiteralPath $installer
                    $actualThumb = ''
                    if ($sig.SignerCertificate) {
                        if ($expectedSigner.Length -eq 64) {
                            $sha = [System.Security.Cryptography.SHA256]::Create()
                            try { $actualThumb = [BitConverter]::ToString($sha.ComputeHash($sig.SignerCertificate.RawData)).Replace('-', '') } finally { $sha.Dispose() }
                        } else {
                            $actualThumb = $sig.SignerCertificate.Thumbprint.ToUpperInvariant()
                        }
                    }
                    if ($sig.Status -ne 'Valid' -or $actualThumb -ne $expectedSigner) { exit 4 }
                }

                # Stop primary and extra multi-AD service instances cleanly and wait for full shutdown before overwriting binaries
                $allRunning = @(Get-Service -Name 'SvcPilotService','SvcPilotService-*' -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Stopped' } | Select-Object -ExpandProperty Name)
                $extraRunning = @($allRunning | Where-Object { $_ -like 'SvcPilotService-*' })
                foreach ($svcName in $allRunning) {
                    Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
                }
                $stopDeadline = (Get-Date).AddSeconds(20)
                while ((Get-Date) -lt $stopDeadline) {
                    $stillUp = @(Get-Service -Name 'SvcPilotService','SvcPilotService-*' -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Stopped' })
                    if ($stillUp.Count -eq 0 -and -not (Get-Process -Name 'SvcPilot.Service' -ErrorAction SilentlyContinue)) { break }
                    Start-Sleep -Milliseconds 300
                }

                $proc = Start-Process -FilePath $installer -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/CLOSEAPPLICATIONS', "/LOG=`"$logPath`"") -Wait -PassThru -WindowStyle Hidden
                if ($proc.ExitCode -ne 0) { exit $proc.ExitCode }

                foreach ($svcName in $extraRunning) {
                    Start-Service -Name $svcName -ErrorAction SilentlyContinue
                }

                Remove-Item -LiteralPath $manifest -Force -ErrorAction SilentlyContinue
                Remove-Item -LiteralPath $installer -Force -ErrorAction SilentlyContinue

                if ($relaunch -and (Test-Path -LiteralPath $uiExe)) {
                    Start-Sleep -Milliseconds 600
                    # Launch via explorer.exe so SvcPilot reopens cleanly in the user's normal desktop session
                    Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$uiExe`""
                }
            }
            finally {
                Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
            }
            """;
    }

    /// <summary>
    /// Re-checks the signer recorded at staging time and (when supplied) the active update signing policy.
    /// Records staged without signing enforcement and with no active signing policy are accepted on SHA-256 alone.
    /// </summary>
    public static (bool Ok, string Message, string VerifiedThumbprint) VerifyStagedSigner(
        StagedUpdateRecord staged,
        Func<string, InstallerSignatureResult> inspector,
        UpdateCheckConfig? signingPolicy = null)
    {
        var expected = InstallerSignatureVerifier.NormalizeThumbprint(staged.SignerThumbprint);
        var policyEnforces = signingPolicy is not null &&
            (signingPolicy.RequireSignedInstaller ||
             signingPolicy.TrustedPublisherThumbprints.Any(p => !string.IsNullOrWhiteSpace(p)));

        if (expected.Length == 0 && !policyEnforces)
        {
            return (true, string.Empty, string.Empty);
        }

        var sig = inspector(staged.InstallerPath);

        if (policyEnforces)
        {
            var (allowed, policyMessage) = InstallerSignatureVerifier.EvaluatePolicy(sig, signingPolicy);
            if (!allowed)
            {
                return (false, policyMessage, string.Empty);
            }
        }

        if (expected.Length > 0)
        {
            var matchesExpected = expected.Length == 64
                ? sig.ThumbprintSha256 == expected
                : sig.ThumbprintSha1 == expected;

            if (!sig.IsSigned || !sig.IsTrusted || !matchesExpected)
            {
                return (false, "Staged installer signature no longer matches the trusted publisher. Update aborted for safety.", string.Empty);
            }
        }

        return (true, sig.Message, sig.IsTrusted ? sig.ThumbprintSha1 : string.Empty);
    }

    private static UpdateCheckConfig? TryLoadSigningPolicyForUpdatesDir(string updatesDir)
    {
        try
        {
            var parentDir = Directory.GetParent(updatesDir)?.FullName;
            if (string.IsNullOrWhiteSpace(parentDir))
            {
                return null;
            }

            var cfgPath = Path.Combine(parentDir, "automation.json");
            if (!File.Exists(cfgPath))
            {
                return null;
            }

            var store = new AutomationConfigStore(cfgPath);
            return store.TryLoad(out var cfg, out _) ? cfg.UpdateCheck : null;
        }
        catch
        {
            // Non-admin desktop user may not have read access to ProgramData\SvcPilot\automation.json
            return null;
        }
    }

    private static bool IsElevated()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static void TryDeleteQuietly(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }
}
