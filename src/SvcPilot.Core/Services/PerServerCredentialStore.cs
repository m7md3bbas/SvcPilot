using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SvcPilot.Core.Services;

public interface IPerServerCredentialStore
{
    Dictionary<string, (string Username, char[] PasswordChars)> LoadAll();
    bool HasSavedServer(string hostname);
    void SaveServer(string hostname, string username, ReadOnlySpan<char> passwordChars);
    void RemoveServer(string hostname);
    void ClearAll();
}

/// <summary>
/// Persists optional per-server "Remember me" Connect As overrides encrypted with Windows DPAPI
/// (DataProtectionScope.CurrentUser), isolated per Network Profile.
/// Ciphertext can only be decrypted by the same Windows user on the same PC.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PerServerCredentialStore : IPerServerCredentialStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("SvcPilot.PerServerAuth.v1");

    public string FilePath { get; }

    public PerServerCredentialStore(string? customFilePath = null)
    {
        FilePath = customFilePath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SvcPilot",
            "server-creds.dpapi");
    }

    public Dictionary<string, (string Username, char[] PasswordChars)> LoadAll()
    {
        var result = new Dictionary<string, (string Username, char[] PasswordChars)>(StringComparer.OrdinalIgnoreCase);
        var rawMap = ReadRawMap();
        foreach (var (host, entry) in rawMap)
        {
            if (string.IsNullOrWhiteSpace(host) ||
                string.IsNullOrWhiteSpace(entry.Username) ||
                string.IsNullOrEmpty(entry.Password))
            {
                continue;
            }

            result[host.Trim()] = (entry.Username.Trim(), entry.Password.ToCharArray());
        }

        return result;
    }

    public bool HasSavedServer(string hostname)
    {
        if (string.IsNullOrWhiteSpace(hostname) || !File.Exists(FilePath))
        {
            return false;
        }

        var rawMap = ReadRawMap();
        return rawMap.ContainsKey(hostname.Trim());
    }

    public void SaveServer(string hostname, string username, ReadOnlySpan<char> passwordChars)
    {
        if (string.IsNullOrWhiteSpace(hostname) ||
            string.IsNullOrWhiteSpace(username) ||
            passwordChars.IsEmpty)
        {
            throw new ArgumentException("Hostname, username, and password are required.");
        }

        var rawMap = ReadRawMap();
        rawMap[hostname.Trim()] = new StoredServerEntry
        {
            Username = username.Trim(),
            Password = new string(passwordChars)
        };
        WriteRawMap(rawMap);
    }

    public void RemoveServer(string hostname)
    {
        if (string.IsNullOrWhiteSpace(hostname) || !File.Exists(FilePath))
        {
            return;
        }

        var rawMap = ReadRawMap();
        if (!rawMap.Remove(hostname.Trim()))
        {
            return;
        }

        if (rawMap.Count == 0)
        {
            ClearAll();
        }
        else
        {
            WriteRawMap(rawMap);
        }
    }

    public void ClearAll()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                File.Delete(FilePath);
            }
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(PerServerCredentialStore), "Could not delete per-server DPAPI credential file", ex);
        }
    }

    private Dictionary<string, StoredServerEntry> ReadRawMap()
    {
        var empty = new Dictionary<string, StoredServerEntry>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(FilePath))
        {
            return empty;
        }

        byte[]? decrypted = null;
        try
        {
            var encrypted = File.ReadAllBytes(FilePath);
            decrypted = ProtectedData.Unprotect(encrypted, Entropy, DataProtectionScope.CurrentUser);
            var loaded = JsonSerializer.Deserialize<Dictionary<string, StoredServerEntry>>(decrypted);
            if (loaded is null)
            {
                return empty;
            }

            return new Dictionary<string, StoredServerEntry>(loaded, StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(PerServerCredentialStore), "Could not decrypt per-server DPAPI credentials", ex);
            return empty;
        }
        finally
        {
            if (decrypted is not null)
            {
                Array.Clear(decrypted, 0, decrypted.Length);
            }
        }
    }

    private void WriteRawMap(Dictionary<string, StoredServerEntry> map)
    {
        byte[]? plainBytes = null;
        try
        {
            plainBytes = JsonSerializer.SerializeToUtf8Bytes(map);
            var encrypted = ProtectedData.Protect(plainBytes, Entropy, DataProtectionScope.CurrentUser);
            AtomicFileWriter.WriteAllBytes(FilePath, encrypted);
        }
        finally
        {
            if (plainBytes is not null)
            {
                Array.Clear(plainBytes, 0, plainBytes.Length);
            }
        }
    }

    private sealed class StoredServerEntry
    {
        public string Username { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty;
    }
}
