using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ServiceAccountGuard.Core.Services;

public interface IProtectedCredentialStore
{
    bool HasSavedCredentials();
    bool TryLoad(out string username, out char[] passwordChars);
    void Save(string username, ReadOnlySpan<char> passwordChars);
    void Clear();
}

/// <summary>
/// Persists optional "Remember me" Connect As credentials encrypted with Windows DPAPI
/// (DataProtectionScope.CurrentUser). Ciphertext can only be decrypted by the same
/// Windows user on the same machine — never stored in plaintext.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ProtectedCredentialStore : IProtectedCredentialStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("ServiceAccountGuard.ConnectAs.v1");

    public string FilePath { get; }

    public ProtectedCredentialStore(string? customFilePath = null)
    {
        FilePath = customFilePath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ServiceAccountGuard",
            "connectas.dpapi");
    }

    public bool HasSavedCredentials() => File.Exists(FilePath);

    public bool TryLoad(out string username, out char[] passwordChars)
    {
        username = string.Empty;
        passwordChars = Array.Empty<char>();

        if (!File.Exists(FilePath))
        {
            return false;
        }

        byte[]? decrypted = null;
        try
        {
            var encrypted = File.ReadAllBytes(FilePath);
            decrypted = ProtectedData.Unprotect(encrypted, Entropy, DataProtectionScope.CurrentUser);
            var payload = JsonSerializer.Deserialize<StoredCredentialPayload>(decrypted);
            if (payload is null ||
                string.IsNullOrWhiteSpace(payload.Username) ||
                string.IsNullOrEmpty(payload.Password))
            {
                return false;
            }

            username = payload.Username.Trim();
            passwordChars = payload.Password.ToCharArray();
            return true;
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(ProtectedCredentialStore), "Could not decrypt saved Connect As credentials", ex);
            return false;
        }
        finally
        {
            if (decrypted is not null)
            {
                Array.Clear(decrypted, 0, decrypted.Length);
            }
        }
    }

    public void Save(string username, ReadOnlySpan<char> passwordChars)
    {
        if (string.IsNullOrWhiteSpace(username) || passwordChars.IsEmpty)
        {
            throw new ArgumentException("Username and password are required to save credentials.");
        }

        byte[]? plainBytes = null;
        try
        {
            var payload = new StoredCredentialPayload
            {
                Username = username.Trim(),
                Password = new string(passwordChars)
            };

            plainBytes = JsonSerializer.SerializeToUtf8Bytes(payload);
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

    public void Clear()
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
            AppDiagnostics.Warn(nameof(ProtectedCredentialStore), "Could not delete saved Connect As credential file", ex);
        }
    }

    private sealed class StoredCredentialPayload
    {
        public string Username { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty;
    }
}
