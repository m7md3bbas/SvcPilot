using System.Text;
using System.Text.Json;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Persists named connection profiles (Office LAN, VPN Site, etc.) and resolves isolated
/// per-profile paths for server inventories and Windows DPAPI credentials.
/// The built-in "default" profile maps directly to the legacy root servers.json and
/// connectas.dpapi paths for 100% backward compatibility.
/// </summary>
public sealed class ProfileStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public string BaseDirectory { get; }
    public string CatalogFilePath { get; }

    public ProfileStore(string? baseDirectory = null)
    {
        BaseDirectory = baseDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SvcPilot");
        CatalogFilePath = Path.Combine(BaseDirectory, "profiles.json");
    }

    public ProfileCatalog Load(AppSettings? seedSettingsForDefault = null)
    {
        ProfileCatalog? loaded = null;

        if (File.Exists(CatalogFilePath))
        {
            try
            {
                var json = File.ReadAllText(CatalogFilePath);
                loaded = JsonSerializer.Deserialize<ProfileCatalog>(json, JsonOptions);
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(ProfileStore), $"Could not load '{CatalogFilePath}'; rebuilding default profile catalog", ex);
            }
        }

        loaded ??= new ProfileCatalog();
        loaded.Profiles ??= new List<ConnectionProfile>();

        // Deduplicate & sanitize profile IDs
        var cleanProfiles = new List<ConnectionProfile>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var p in loaded.Profiles)
        {
            if (p is null || string.IsNullOrWhiteSpace(p.Id))
            {
                continue;
            }

            var safeId = SanitizeProfileId(p.Id);
            if (!seen.Add(safeId))
            {
                continue;
            }

            p.Id = safeId;
            p.Name = string.IsNullOrWhiteSpace(p.Name)
                ? (safeId == ConnectionProfile.DefaultProfileId ? "Default" : safeId)
                : p.Name.Trim();
            p.Description = p.Description?.Trim() ?? string.Empty;
            p.TargetAccount = p.TargetAccount?.Trim() ?? string.Empty;
            cleanProfiles.Add(p);
        }

        if (!seen.Contains(ConnectionProfile.DefaultProfileId))
        {
            cleanProfiles.Insert(0, new ConnectionProfile
            {
                Id = ConnectionProfile.DefaultProfileId,
                Name = "Default",
                Description = "Primary local / office network",
                TargetAccount = seedSettingsForDefault?.TargetAccount?.Trim() ?? string.Empty,
                ScanAllCustomDomainAccounts = seedSettingsForDefault?.ScanAllCustomDomainAccounts ?? true
            });
        }

        loaded.Profiles = cleanProfiles;

        if (string.IsNullOrWhiteSpace(loaded.ActiveProfileId) ||
            !cleanProfiles.Any(p => p.Id.Equals(loaded.ActiveProfileId, StringComparison.OrdinalIgnoreCase)))
        {
            loaded.ActiveProfileId = ConnectionProfile.DefaultProfileId;
        }

        return loaded;
    }

    public void Save(ProfileCatalog catalog)
    {
        var json = JsonSerializer.Serialize(catalog, JsonOptions);
        AtomicFileWriter.WriteAllText(CatalogFilePath, json);
    }

    public ConnectionProfile CreateProfile(string name, string? description = null)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("Profile name is required.", nameof(name));
        }

        var trimmedName = name.Trim();
        var slug = BuildSlug(trimmedName);
        var suffix = Guid.NewGuid().ToString("N")[..6];
        var id = $"{slug}_{suffix}";

        return new ConnectionProfile
        {
            Id = id,
            Name = trimmedName,
            Description = description?.Trim() ?? string.Empty,
            TargetAccount = string.Empty,
            ScanAllCustomDomainAccounts = true
        };
    }

    public string GetServerInventoryPath(string profileId)
    {
        var safeId = SanitizeProfileId(profileId);
        return safeId.Equals(ConnectionProfile.DefaultProfileId, StringComparison.OrdinalIgnoreCase)
            ? Path.Combine(BaseDirectory, "servers.json")
            : Path.Combine(BaseDirectory, "Profiles", safeId, "servers.json");
    }

    public string GetCredentialStorePath(string profileId)
    {
        var safeId = SanitizeProfileId(profileId);
        return safeId.Equals(ConnectionProfile.DefaultProfileId, StringComparison.OrdinalIgnoreCase)
            ? Path.Combine(BaseDirectory, "connectas.dpapi")
            : Path.Combine(BaseDirectory, "Profiles", safeId, "connectas.dpapi");
    }

    public string GetPerServerCredentialStorePath(string profileId)
    {
        var safeId = SanitizeProfileId(profileId);
        return safeId.Equals(ConnectionProfile.DefaultProfileId, StringComparison.OrdinalIgnoreCase)
            ? Path.Combine(BaseDirectory, "server-creds.dpapi")
            : Path.Combine(BaseDirectory, "Profiles", safeId, "server-creds.dpapi");
    }

    public void DeleteProfileData(string profileId)
    {
        var safeId = SanitizeProfileId(profileId);
        if (safeId.Equals(ConnectionProfile.DefaultProfileId, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("The default profile cannot be deleted.");
        }

        var profileDir = Path.Combine(BaseDirectory, "Profiles", safeId);
        try
        {
            if (Directory.Exists(profileDir))
            {
                Directory.Delete(profileDir, recursive: true);
            }
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(ProfileStore), $"Could not delete profile folder '{profileDir}'", ex);
        }
    }

    public static string SanitizeProfileId(string? rawId)
    {
        if (string.IsNullOrWhiteSpace(rawId))
        {
            return ConnectionProfile.DefaultProfileId;
        }

        var trimmed = rawId.Trim().ToLowerInvariant();
        if (trimmed == ConnectionProfile.DefaultProfileId)
        {
            return ConnectionProfile.DefaultProfileId;
        }

        var sb = new StringBuilder(trimmed.Length);
        foreach (var ch in trimmed)
        {
            if (char.IsLetterOrDigit(ch) || ch is '-' or '_')
            {
                sb.Append(ch);
            }
            else
            {
                sb.Append('_');
            }
        }

        var result = sb.ToString().Trim('_');
        return string.IsNullOrEmpty(result) ? ConnectionProfile.DefaultProfileId : result;
    }

    private static string BuildSlug(string name)
    {
        var sb = new StringBuilder(20);
        foreach (var ch in name.ToLowerInvariant())
        {
            if (sb.Length >= 20)
            {
                break;
            }

            if (char.IsLetterOrDigit(ch))
            {
                sb.Append(ch);
            }
            else if (sb.Length > 0 && sb[^1] != '_')
            {
                sb.Append('_');
            }
        }

        var slug = sb.ToString().Trim('_');
        return string.IsNullOrEmpty(slug) || slug == ConnectionProfile.DefaultProfileId ? "site" : slug;
    }
}
