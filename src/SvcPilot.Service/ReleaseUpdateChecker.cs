using System.Net.Http.Headers;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Service;

/// <summary>
/// Background release checker and SHA-256-verified installer stager living exclusively inside
/// <c>SvcPilot.Service.exe</c>. Keeps desktop <c>SvcPilot.exe</c> 100% offline while giving users
/// a seamless "Update Ready — Restart to Update" experience with zero email spam.
/// Supports HTTPS GitHub Releases API or internal IT UNC/local <c>latest.json</c> manifests.
/// </summary>
public sealed class ReleaseUpdateChecker
{
    private const int MaxManifestBytes = 256 * 1024;
    private const int MaxChecksumsBytes = 64 * 1024;
    private const long MaxInstallerBytes = 250L * 1024 * 1024;

    private static readonly HttpClient SharedMetadataClient = CreateHttpClient(TimeSpan.FromSeconds(15));
    private static readonly HttpClient SharedDownloadClient = CreateHttpClient(TimeSpan.FromMinutes(5));

    private readonly Func<string, int, CancellationToken, Task<string>> _fetchTextAsync;
    private readonly Func<string, string, long, CancellationToken, Task> _downloadFileAsync;
    private readonly Func<string, InstallerSignatureResult> _inspectSignature;

    public ReleaseUpdateChecker(
        Func<string, int, CancellationToken, Task<string>>? customFetcher = null,
        Func<string, string, long, CancellationToken, Task>? customDownloader = null,
        Func<string, InstallerSignatureResult>? customSignatureInspector = null)
    {
        _fetchTextAsync = customFetcher ?? FetchTextAsync;
        _downloadFileAsync = customDownloader ?? DownloadFileAsync;
        _inspectSignature = customSignatureInspector ?? InstallerSignatureVerifier.Inspect;
    }

    public static string GetCurrentServiceVersion()
    {
        var ver = typeof(ReleaseUpdateChecker).Assembly.GetName().Version;
        return ver is null ? "0.0.0" : $"{ver.Major}.{Math.Max(0, ver.Minor)}.{Math.Max(0, ver.Build)}";
    }

    public async Task<ReleaseUpdateInfo> CheckLatestAsync(
        string? sourceUrlOrPath,
        string? currentVersionOverride = null,
        bool includePrereleases = false,
        CancellationToken cancellationToken = default)
    {
        var currentVer = string.IsNullOrWhiteSpace(currentVersionOverride)
            ? GetCurrentServiceVersion()
            : ReleaseManifestParser.NormalizeVersionString(currentVersionOverride);

        var source = string.IsNullOrWhiteSpace(sourceUrlOrPath)
            ? UpdateCheckConfig.DefaultGitHubLatestUrl
            : sourceUrlOrPath.Trim();

        try
        {
            var payload = await _fetchTextAsync(source, MaxManifestBytes, cancellationToken);
            var info = ReleaseManifestParser.ParseReleaseJson(payload, currentVer, source, includePrereleases);

            if (info.Succeeded &&
                string.IsNullOrWhiteSpace(info.InstallerSha256) &&
                !string.IsNullOrWhiteSpace(info.ChecksumsUrl) &&
                !string.IsNullOrWhiteSpace(info.InstallerFileName))
            {
                try
                {
                    var sumsText = await _fetchTextAsync(info.ChecksumsUrl, MaxChecksumsBytes, cancellationToken);
                    var hash = ReleaseManifestParser.ExtractSha256ForAsset(sumsText, info.InstallerFileName);
                    if (!string.IsNullOrWhiteSpace(hash))
                    {
                        info.InstallerSha256 = hash;
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    AppDiagnostics.Warn(nameof(ReleaseUpdateChecker), $"Could not fetch SHA256SUMS.txt from '{info.ChecksumsUrl}'", ex);
                }
            }

            return info;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new ReleaseUpdateInfo
            {
                CurrentVersion = currentVer,
                Source = source,
                CheckedAtUtc = DateTime.UtcNow,
                ErrorMessage = ex.Message
            };
        }
    }

    /// <summary>
    /// Downloads and strictly SHA-256-verifies the installer described by <paramref name="info"/>
    /// into <paramref name="updatesDirectory"/> and writes <c>staged-update.json</c>.
    /// Refuses to stage any installer without a valid 64-char SHA-256 checksum match.
    /// </summary>
    public async Task<(bool Staged, StagedUpdateRecord? Record, string Message)> DownloadAndStageAsync(
        ReleaseUpdateInfo info,
        string updatesDirectory,
        CancellationToken cancellationToken = default,
        UpdateCheckConfig? signingPolicy = null)
    {
        if (!info.Succeeded || !info.IsUpdateAvailable)
        {
            return (false, null, "No newer update available to stage.");
        }

        if (string.IsNullOrWhiteSpace(info.InstallerDownloadUrl))
        {
            return (false, null, $"Release v{info.LatestVersion} has no SvcPilot-Setup installer asset to download.");
        }

        var expectedSha = info.InstallerSha256?.Trim().ToLowerInvariant() ?? string.Empty;
        if (expectedSha.Length != 64)
        {
            return (false, null, $"Refusing to stage v{info.LatestVersion}: valid SHA-256 checksum is required (not found in SHA256SUMS.txt or manifest).");
        }

        var fileName = string.IsNullOrWhiteSpace(info.InstallerFileName)
            ? $"SvcPilot-Setup-v{info.LatestVersion}-win-x64.exe"
            : Path.GetFileName(info.InstallerFileName);

        // If this exact version is already staged and SHA-256 valid, reuse it immediately
        var existing = StagedUpdateManager.TryGetReadyStagedUpdate(info.CurrentVersion, updatesDirectory);
        if (existing is not null &&
            existing.Version.Equals(info.LatestVersion, StringComparison.OrdinalIgnoreCase) &&
            StagedUpdateManager.VerifyFileSha256(existing.InstallerPath, expectedSha) &&
            InstallerSignatureVerifier.EvaluatePolicy(_inspectSignature(existing.InstallerPath), signingPolicy).Allowed)
        {
            return (true, existing, $"Update v{info.LatestVersion} is already downloaded and SHA-256 verified.");
        }

        Directory.CreateDirectory(updatesDirectory);
        TryApplyUpdatesDirectoryAcls(updatesDirectory);

        var finalPath = Path.Combine(updatesDirectory, fileName);
        var tempPath = finalPath + ".downloading";

        try
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }

            await _downloadFileAsync(info.InstallerDownloadUrl, tempPath, MaxInstallerBytes, cancellationToken);

            var actualSha = StagedUpdateManager.ComputeFileSha256(tempPath);
            if (!actualSha.Equals(expectedSha, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(tempPath);
                return (false, null, $"SHA-256 verification FAILED for {fileName}! Expected {expectedSha}, got {actualSha}. File deleted.");
            }

            var signature = _inspectSignature(tempPath);
            var (signatureAllowed, signatureMessage) = InstallerSignatureVerifier.EvaluatePolicy(signature, signingPolicy);
            if (!signatureAllowed)
            {
                File.Delete(tempPath);
                return (false, null, $"{fileName}: {signatureMessage} File deleted.");
            }

            if (!signature.IsTrusted)
            {
                AppDiagnostics.Warn(nameof(ReleaseUpdateChecker), $"{fileName}: {signatureMessage}");
            }

            // Clean up any older staged .exe files so Updates\ stays tidy
            foreach (var oldExe in Directory.GetFiles(updatesDirectory, "SvcPilot-Setup-*.exe"))
            {
                if (!oldExe.Equals(finalPath, StringComparison.OrdinalIgnoreCase))
                {
                    try { File.Delete(oldExe); } catch { }
                }
            }

            File.Move(tempPath, finalPath, overwrite: true);

            var record = new StagedUpdateRecord
            {
                Version = info.LatestVersion,
                CurrentVersionWhenStaged = info.CurrentVersion,
                InstallerPath = finalPath,
                InstallerFileName = fileName,
                Sha256 = expectedSha,
                SignerThumbprint = signature.IsTrusted ? signature.ThumbprintSha1 : string.Empty,
                ReleaseName = info.ReleaseName,
                ReleaseUrl = info.ReleaseUrl,
                ReleaseNotesSummary = info.ReleaseNotesSummary,
                StagedAtUtc = DateTime.UtcNow
            };

            StagedUpdateManager.SaveStagedUpdate(record, updatesDirectory);
            WindowsEventAudit.WriteUpdateStaged(record);
            return (true, record, $"Downloaded & SHA-256 verified SvcPilot v{info.LatestVersion}. Open SvcPilot and click 'Restart to Update'.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
            return (false, null, $"Failed to download/stage v{info.LatestVersion}: {ex.Message}");
        }
    }

    public async Task<(bool Checked, ReleaseUpdateInfo? Info, bool Staged, bool EmailSent, string Message)> CheckAndStageAsync(
        AutomationConfig config,
        SmtpEmailNotifier? notifier,
        bool forceCheckNow,
        bool? stageOverride = null,
        bool allowEmailNotification = false,
        string? sourceOverride = null,
        string? currentVersionOverride = null,
        CancellationToken cancellationToken = default)
    {
        var updateCfg = config.UpdateCheck ?? new UpdateCheckConfig();
        var statePath = AutomationCycleRunner.ResolveCompanionPath(
            config.UpdateStateFilePath,
            "update-state.json",
            config.StateFilePath);
        var updatesDir = Path.Combine(
            Path.GetDirectoryName(statePath) ?? AutomationConfig.DefaultBaseDirectory,
            "Updates");

        // Automatically clean up stale staged update if we are already running the new version
        var currentVer = string.IsNullOrWhiteSpace(currentVersionOverride)
            ? GetCurrentServiceVersion()
            : ReleaseManifestParser.NormalizeVersionString(currentVersionOverride);
        _ = StagedUpdateManager.TryGetReadyStagedUpdate(currentVer, updatesDir);

        var state = ReleaseManifestParser.LoadState(statePath);
        var nowUtc = DateTime.UtcNow;

        if (!forceCheckNow && !ReleaseManifestParser.ShouldCheckNow(state, updateCfg, nowUtc))
        {
            return (false, null, false, false, "Update check not due yet.");
        }

        var source = string.IsNullOrWhiteSpace(sourceOverride) ? updateCfg.SourceUrlOrPath : sourceOverride.Trim();
        var info = await CheckLatestAsync(
            source,
            currentVersionOverride: currentVer,
            includePrereleases: updateCfg.IncludePrereleases,
            cancellationToken: cancellationToken);

        state.LastCheckUtc = nowUtc;
        if (!info.Succeeded)
        {
            state.LastError = info.ErrorMessage;
            ReleaseManifestParser.SaveState(statePath, state);
            return (true, info, false, false, $"Update check failed ({info.Source}): {info.ErrorMessage}");
        }

        state.LastError = string.Empty;
        state.LastSeenLatestVersion = info.LatestVersion;

        var staged = false;
        var emailSent = false;
        var note = info.IsUpdateAvailable
            ? $"New SvcPilot release v{info.LatestVersion} is available (installed: v{info.CurrentVersion})."
            : $"SvcPilot is up to date (installed: v{info.CurrentVersion}, latest: v{info.LatestVersion}).";

        if (info.IsUpdateAvailable)
        {
            WindowsEventAudit.WriteUpdateAvailable(info);

            var shouldStage = stageOverride ?? updateCfg.AutoDownloadInBackground;
            if (shouldStage)
            {
                var (didStage, _, stageMsg) = await DownloadAndStageAsync(info, updatesDir, cancellationToken, updateCfg);
                staged = didStage;
                note = $"{note} {stageMsg}";
            }

            // Emails are disabled by default (NotifyByEmail = false); only sent if explicitly opted in
            if (allowEmailNotification &&
                notifier is not null &&
                config.Email.Enabled &&
                ReleaseManifestParser.ShouldNotifyForVersion(state, info, updateCfg))
            {
                var (sent, mailStatus) = await notifier.SendUpdateAvailableEmailAsync(config, info, cancellationToken);
                emailSent = sent;
                if (sent)
                {
                    state.LastNotifiedVersion = info.LatestVersion;
                }

                note = $"{note} {mailStatus}";
            }
        }

        ReleaseManifestParser.SaveState(statePath, state);
        return (true, info, staged, emailSent, note);
    }

    private static async Task<string> FetchTextAsync(string source, int maxBytes, CancellationToken cancellationToken)
    {
        if (Uri.TryCreate(source, UriKind.Absolute, out var uri) && !uri.IsFile && !uri.IsUnc)
        {
            if (!uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"Blocked insecure update source '{source}'. Remote update URLs must use HTTPS (or a local/UNC file path).");
            }

            using var req = new HttpRequestMessage(HttpMethod.Get, uri);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var resp = await SharedMetadataClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            resp.EnsureSuccessStatusCode();

            if (resp.Content.Headers.ContentLength is long declaredLen && declaredLen > maxBytes)
            {
                throw new InvalidOperationException($"Update source response exceeds {maxBytes} bytes limit.");
            }

            await using var stream = await resp.Content.ReadAsStreamAsync(cancellationToken);
            using var ms = new MemoryStream();
            var buffer = new byte[8192];
            int read;
            while ((read = await stream.ReadAsync(buffer, cancellationToken)) > 0)
            {
                if (ms.Length + read > maxBytes)
                {
                    throw new InvalidOperationException($"Update source response exceeds {maxBytes} bytes limit.");
                }

                ms.Write(buffer, 0, read);
            }

            return System.Text.Encoding.UTF8.GetString(ms.ToArray());
        }

        if (!File.Exists(source))
        {
            throw new FileNotFoundException($"Update manifest file not found: '{source}'.", source);
        }

        var fileInfo = new FileInfo(source);
        if (fileInfo.Length > maxBytes)
        {
            throw new InvalidOperationException($"Update manifest file exceeds {maxBytes} bytes limit.");
        }

        return await File.ReadAllTextAsync(source, cancellationToken);
    }

    private static async Task DownloadFileAsync(
        string sourceUrlOrPath,
        string destinationPath,
        long maxBytes,
        CancellationToken cancellationToken)
    {
        if (Uri.TryCreate(sourceUrlOrPath, UriKind.Absolute, out var uri) && !uri.IsFile && !uri.IsUnc)
        {
            if (!uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"Blocked insecure installer URL '{sourceUrlOrPath}'. Installer downloads must use HTTPS (or a local/UNC file path).");
            }

            using var resp = await SharedDownloadClient.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            resp.EnsureSuccessStatusCode();

            if (resp.Content.Headers.ContentLength is long declaredLen && declaredLen > maxBytes)
            {
                throw new InvalidOperationException($"Installer exceeds maximum allowed size ({maxBytes / (1024 * 1024)} MB).");
            }

            await using var input = await resp.Content.ReadAsStreamAsync(cancellationToken);
            await using var output = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
            var buffer = new byte[81920];
            long totalRead = 0;
            int read;
            while ((read = await input.ReadAsync(buffer, cancellationToken)) > 0)
            {
                totalRead += read;
                if (totalRead > maxBytes)
                {
                    throw new InvalidOperationException($"Installer download exceeded maximum allowed size ({maxBytes / (1024 * 1024)} MB).");
                }

                await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
            }

            await output.FlushAsync(cancellationToken);
            return;
        }

        // Local or internal IT UNC share installer copy
        if (!File.Exists(sourceUrlOrPath))
        {
            throw new FileNotFoundException($"Installer file not found: '{sourceUrlOrPath}'.", sourceUrlOrPath);
        }

        var fi = new FileInfo(sourceUrlOrPath);
        if (fi.Length > maxBytes)
        {
            throw new InvalidOperationException($"Installer exceeds maximum allowed size ({maxBytes / (1024 * 1024)} MB).");
        }

        await using var src = new FileStream(sourceUrlOrPath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        await using var dst = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
        await src.CopyToAsync(dst, cancellationToken);
        await dst.FlushAsync(cancellationToken);
    }

    /// <summary>
    /// Locks <c>Updates\</c> so only SYSTEM and Administrators can write/modify installers,
    /// while granting <c>BUILTIN\Users</c> read-only access so non-elevated Desktop <c>SvcPilot.exe</c>
    /// can detect staged updates and verify SHA-256 digests without exposing <c>vault.dpapi</c>.
    /// </summary>
    private static void TryApplyUpdatesDirectoryAcls(string updatesDir)
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(id);
            if (!id.IsSystem && !principal.IsInRole(WindowsBuiltInRole.Administrator))
            {
                return;
            }

            var di = new DirectoryInfo(updatesDir);
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            const InheritanceFlags inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, inh, PropagationFlags.None, AccessControlType.Allow));
            di.SetAccessControl(sec);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(ReleaseUpdateChecker), $"Could not harden ACLs on '{updatesDir}'", ex);
        }
    }

    private static HttpClient CreateHttpClient(TimeSpan timeout)
    {
        var client = new HttpClient { Timeout = timeout };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"SvcPilot-Service/{GetCurrentServiceVersion()}");
        return client;
    }
}
