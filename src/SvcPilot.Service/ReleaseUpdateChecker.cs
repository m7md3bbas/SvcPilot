using System.Net.Http.Headers;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Service;

/// <summary>
/// Strictly read-only release update checker living exclusively inside <c>SvcPilot.Service.exe</c>.
/// Supports HTTPS GitHub Releases API or internal UNC/local <c>latest.json</c> manifests.
/// Never downloads or executes installer binaries; optionally emails IT once per new version.
/// </summary>
public sealed class ReleaseUpdateChecker
{
    private const int MaxManifestBytes = 256 * 1024;
    private const int MaxChecksumsBytes = 64 * 1024;

    private static readonly HttpClient SharedHttpClient = CreateHttpClient();

    private readonly Func<string, int, CancellationToken, Task<string>> _fetchTextAsync;

    public ReleaseUpdateChecker(Func<string, int, CancellationToken, Task<string>>? customFetcher = null)
    {
        _fetchTextAsync = customFetcher ?? FetchTextAsync;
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
                    // Checksum enrichment is best-effort; never fail the update check if SHA256SUMS.txt is absent.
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

    public async Task<(bool Checked, ReleaseUpdateInfo? Info, bool EmailSent, string Message)> CheckAndMaybeNotifyAsync(
        AutomationConfig config,
        SmtpEmailNotifier? notifier,
        bool forceCheckNow,
        bool allowEmailNotification,
        string? sourceOverride = null,
        CancellationToken cancellationToken = default)
    {
        var updateCfg = config.UpdateCheck ?? new UpdateCheckConfig();
        var statePath = AutomationCycleRunner.ResolveCompanionPath(
            config.UpdateStateFilePath,
            "update-state.json",
            config.StateFilePath);

        var state = ReleaseManifestParser.LoadState(statePath);
        var nowUtc = DateTime.UtcNow;

        if (!forceCheckNow && !ReleaseManifestParser.ShouldCheckNow(state, updateCfg, nowUtc))
        {
            return (false, null, false, "Update check not due yet.");
        }

        var source = string.IsNullOrWhiteSpace(sourceOverride) ? updateCfg.SourceUrlOrPath : sourceOverride.Trim();
        var info = await CheckLatestAsync(
            source,
            includePrereleases: updateCfg.IncludePrereleases,
            cancellationToken: cancellationToken);

        state.LastCheckUtc = nowUtc;
        if (!info.Succeeded)
        {
            state.LastError = info.ErrorMessage;
            ReleaseManifestParser.SaveState(statePath, state);
            return (true, info, false, $"Update check failed ({info.Source}): {info.ErrorMessage}");
        }

        state.LastError = string.Empty;
        state.LastSeenLatestVersion = info.LatestVersion;

        var emailSent = false;
        var note = info.IsUpdateAvailable
            ? $"New SvcPilot release v{info.LatestVersion} is available (installed: v{info.CurrentVersion})."
            : $"SvcPilot is up to date (installed: v{info.CurrentVersion}, latest: v{info.LatestVersion}).";

        if (info.IsUpdateAvailable)
        {
            WindowsEventAudit.WriteUpdateAvailable(info);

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
        return (true, info, emailSent, note);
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

            using var resp = await SharedHttpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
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

        // Local or internal IT UNC share manifest (e.g., \\FILESERVER\SvcPilotUpdates\latest.json)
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

    private static HttpClient CreateHttpClient()
    {
        var client = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(15)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"SvcPilot-Service/{GetCurrentServiceVersion()}");
        return client;
    }
}
