using System.Text.Json;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Pure, offline parser and version comparator for SvcPilot release manifests.
/// Supports both the official GitHub Releases API JSON format and a simple internal IT
/// <c>latest.json</c> manifest hosted on a UNC share or HTTPS server.
/// Never performs network I/O so <c>SvcPilot.Core</c> and <c>SvcPilot.exe</c> remain 100% offline.
/// </summary>
public static class ReleaseManifestParser
{
    private static readonly JsonSerializerOptions StateJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public static ReleaseUpdateInfo ParseReleaseJson(
        string json,
        string currentVersion,
        string source,
        bool includePrereleases = false)
    {
        var normalizedCurrent = NormalizeVersionString(currentVersion);
        if (string.IsNullOrWhiteSpace(json))
        {
            return BuildError(normalizedCurrent, source, "Empty release manifest payload.");
        }

        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                AllowTrailingCommas = true,
                CommentHandling = JsonCommentHandling.Skip
            });

            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return BuildError(normalizedCurrent, source, "Release manifest root must be a JSON object.");
            }

            // Detect GitHub Releases API shape ("tag_name") vs. simple internal IT manifest ("version")
            var rawTag = ReadString(root, "tag_name") ?? ReadString(root, "version") ?? string.Empty;
            if (string.IsNullOrWhiteSpace(rawTag))
            {
                return BuildError(normalizedCurrent, source, "Release manifest is missing 'tag_name' or 'version'.");
            }

            var isPrerelease = ReadBool(root, "prerelease") || rawTag.Contains('-', StringComparison.Ordinal);
            var latestNormalized = NormalizeVersionString(rawTag);

            if (!TryParseSemanticVersion(latestNormalized, out var latestVer))
            {
                return BuildError(normalizedCurrent, source, $"Could not parse release version '{rawTag}'.");
            }

            TryParseSemanticVersion(normalizedCurrent, out var currentVer);
            currentVer ??= new Version(0, 0, 0);

            var isNewer = latestVer > currentVer && (includePrereleases || !isPrerelease);

            var releaseName = ReadString(root, "name") ?? ReadString(root, "releaseName") ?? $"SvcPilot v{latestNormalized}";
            var releaseUrl = ReadString(root, "html_url") ?? ReadString(root, "releaseUrl") ?? string.Empty;
            var notes = ReadString(root, "body") ?? ReadString(root, "notes") ?? string.Empty;
            var sha256 = ReadString(root, "sha256") ?? ReadString(root, "installerSha256") ?? string.Empty;
            var installerUrl = ReadString(root, "installerUrl") ?? ReadString(root, "installerPath") ?? string.Empty;
            var installerFileName = string.IsNullOrWhiteSpace(installerUrl)
                ? string.Empty
                : Path.GetFileName(installerUrl.Split('?')[0]);
            var checksumsUrl = ReadString(root, "checksumsUrl") ?? string.Empty;

            DateTime? publishedAtUtc = null;
            var pubStr = ReadString(root, "published_at") ?? ReadString(root, "publishedAtUtc");
            if (!string.IsNullOrWhiteSpace(pubStr) && DateTimeOffset.TryParse(pubStr, out var dto))
            {
                publishedAtUtc = dto.UtcDateTime;
            }

            // GitHub Releases assets[] inspection (prefer SvcPilot-Setup-*.exe + SHA256SUMS.txt)
            if (root.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assets.EnumerateArray())
                {
                    if (asset.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    var assetName = ReadString(asset, "name") ?? string.Empty;
                    var assetUrl = ReadString(asset, "browser_download_url") ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(assetName) || string.IsNullOrWhiteSpace(assetUrl))
                    {
                        continue;
                    }

                    if (string.IsNullOrWhiteSpace(installerUrl) &&
                        assetName.StartsWith("SvcPilot-Setup-", StringComparison.OrdinalIgnoreCase) &&
                        assetName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        installerFileName = assetName;
                        installerUrl = assetUrl;
                    }
                    else if (string.IsNullOrWhiteSpace(checksumsUrl) &&
                             assetName.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                    {
                        checksumsUrl = assetUrl;
                    }
                }
            }

            return new ReleaseUpdateInfo
            {
                CurrentVersion = normalizedCurrent,
                LatestVersion = latestNormalized,
                IsUpdateAvailable = isNewer,
                IsPrerelease = isPrerelease,
                ReleaseName = releaseName.Trim(),
                ReleaseUrl = releaseUrl.Trim(),
                InstallerFileName = installerFileName.Trim(),
                InstallerDownloadUrl = installerUrl.Trim(),
                ChecksumsUrl = checksumsUrl.Trim(),
                InstallerSha256 = sha256.Trim().ToLowerInvariant(),
                ReleaseNotesSummary = SummarizeNotes(notes, maxChars: 900),
                PublishedAtUtc = publishedAtUtc,
                CheckedAtUtc = DateTime.UtcNow,
                Source = source
            };
        }
        catch (Exception ex)
        {
            return BuildError(normalizedCurrent, source, $"Failed to parse release manifest JSON: {ex.Message}");
        }
    }

    /// <summary>
    /// Extracts the lowercase 64-char SHA-256 hex digest matching <paramref name="targetFileName"/>
    /// from a standard <c>SHA256SUMS.txt</c> file (<c>&lt;hex&gt;  &lt;filename&gt;</c>).
    /// </summary>
    public static string ExtractSha256ForAsset(string sha256SumsText, string targetFileName)
    {
        if (string.IsNullOrWhiteSpace(sha256SumsText) || string.IsNullOrWhiteSpace(targetFileName))
        {
            return string.Empty;
        }

        foreach (var rawLine in sha256SumsText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.Length < 66)
            {
                continue;
            }

            var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
            {
                continue;
            }

            var hash = parts[0].Trim().ToLowerInvariant();
            var name = parts[^1].Trim().TrimStart('*');
            if (hash.Length == 64 &&
                IsHex(hash) &&
                name.Equals(targetFileName, StringComparison.OrdinalIgnoreCase))
            {
                return hash;
            }
        }

        return string.Empty;
    }

    public static bool TryParseSemanticVersion(string? raw, out Version? version)
    {
        version = null;
        var clean = NormalizeVersionString(raw);
        if (string.IsNullOrWhiteSpace(clean))
        {
            return false;
        }

        if (!Version.TryParse(clean, out var parsed))
        {
            return false;
        }

        // Normalize to 3-part Major.Minor.Patch so 2.1.0 and 2.1.0.0 compare identically
        var minor = Math.Max(0, parsed.Minor);
        var build = Math.Max(0, parsed.Build);
        version = new Version(parsed.Major, minor, build);
        return true;
    }

    public static string NormalizeVersionString(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return "0.0.0";
        }

        var trimmed = raw.Trim().TrimStart('v', 'V');
        var suffixIdx = trimmed.IndexOfAny(['-', '+']);
        if (suffixIdx >= 0)
        {
            trimmed = trimmed[..suffixIdx];
        }

        if (Version.TryParse(trimmed, out var parsed))
        {
            return $"{parsed.Major}.{Math.Max(0, parsed.Minor)}.{Math.Max(0, parsed.Build)}";
        }

        return trimmed;
    }

    public static bool ShouldCheckNow(UpdateCheckState state, UpdateCheckConfig config, DateTime utcNow)
    {
        if (!config.Enabled)
        {
            return false;
        }

        if (state.LastCheckUtc is null)
        {
            return true;
        }

        var intervalHours = Math.Clamp(config.CheckIntervalHours, 1, 168);
        return (utcNow - state.LastCheckUtc.Value) >= TimeSpan.FromHours(intervalHours);
    }

    public static bool ShouldNotifyForVersion(UpdateCheckState state, ReleaseUpdateInfo info, UpdateCheckConfig config)
    {
        if (!config.NotifyByEmail || !info.Succeeded || !info.IsUpdateAvailable)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(info.LatestVersion))
        {
            return false;
        }

        return !info.LatestVersion.Equals(
            NormalizeVersionString(state.LastNotifiedVersion),
            StringComparison.OrdinalIgnoreCase);
    }

    public static UpdateCheckState LoadState(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                return JsonSerializer.Deserialize<UpdateCheckState>(File.ReadAllText(path), StateJsonOptions)
                    ?? new UpdateCheckState();
            }
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(ReleaseManifestParser), $"Could not read update state '{path}'", ex);
        }

        return new UpdateCheckState();
    }

    public static void SaveState(string path, UpdateCheckState state)
    {
        try
        {
            AtomicFileWriter.WriteAllText(path, JsonSerializer.Serialize(state, StateJsonOptions));
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(ReleaseManifestParser), $"Could not save update state '{path}'", ex);
        }
    }

    private static ReleaseUpdateInfo BuildError(string currentVersion, string source, string error) => new()
    {
        CurrentVersion = currentVersion,
        Source = source,
        CheckedAtUtc = DateTime.UtcNow,
        ErrorMessage = error
    };

    private static string? ReadString(JsonElement obj, string propertyName)
    {
        foreach (var prop in obj.EnumerateObject())
        {
            if (prop.Name.Equals(propertyName, StringComparison.OrdinalIgnoreCase) &&
                prop.Value.ValueKind == JsonValueKind.String)
            {
                return prop.Value.GetString();
            }
        }

        return null;
    }

    private static bool ReadBool(JsonElement obj, string propertyName)
    {
        foreach (var prop in obj.EnumerateObject())
        {
            if (prop.Name.Equals(propertyName, StringComparison.OrdinalIgnoreCase) &&
                prop.Value.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                return prop.Value.GetBoolean();
            }
        }

        return false;
    }

    private static bool IsHex(string s)
    {
        foreach (var c in s)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    private static string SummarizeNotes(string raw, int maxChars)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        var normalized = raw.Replace("\r\n", "\n").Trim();
        return normalized.Length <= maxChars
            ? normalized
            : normalized[..maxChars].TrimEnd() + "\n...";
    }
}
