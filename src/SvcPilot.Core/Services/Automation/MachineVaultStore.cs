using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace SvcPilot.Core.Services;

public interface IMachineVaultStore
{
    bool TryGetSecret(string slotName, out string username, out char[] passwordChars);
    void SetSecret(string slotName, string username, ReadOnlySpan<char> passwordChars);
    void RemoveSecret(string slotName);
    bool HasSecret(string slotName);
}

/// <summary>
/// Machine-level encrypted credential vault for unattended VM automation (SvcPilot.Service).
/// Uses Windows DPAPI (DataProtectionScope.LocalMachine) hardened with strict Windows NTFS ACLs
/// granting access ONLY to LocalSystem and BUILTIN\Administrators (inheritance disabled).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class MachineVaultStore : IMachineVaultStore
{
    public const string SlotAdAccount = "ad_account";
    public const string SlotConnectAs = "connect_as";
    public const string SlotSmtpAuth = "smtp_auth";

    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("SvcPilot.MachineVault.v1");

    public string FilePath { get; }
    private readonly bool _applyStrictAdminAcls;

    public MachineVaultStore(string? customFilePath = null, bool applyStrictAdminAcls = true)
    {
        FilePath = customFilePath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "SvcPilot",
            "vault.dpapi");
        _applyStrictAdminAcls = applyStrictAdminAcls;
    }

    public bool HasSecret(string slotName)
    {
        if (string.IsNullOrWhiteSpace(slotName) || !File.Exists(FilePath))
        {
            return false;
        }

        var map = ReadMap();
        return map.TryGetValue(slotName.Trim(), out var entry) && !string.IsNullOrEmpty(entry.Password);
    }

    public bool TryGetSecret(string slotName, out string username, out char[] passwordChars)
    {
        username = string.Empty;
        passwordChars = Array.Empty<char>();

        if (string.IsNullOrWhiteSpace(slotName) || !File.Exists(FilePath))
        {
            return false;
        }

        var map = ReadMap();
        if (!map.TryGetValue(slotName.Trim(), out var entry) || string.IsNullOrEmpty(entry.Password))
        {
            return false;
        }

        username = entry.Username?.Trim() ?? string.Empty;
        passwordChars = entry.Password.ToCharArray();
        return true;
    }

    public void SetSecret(string slotName, string username, ReadOnlySpan<char> passwordChars)
    {
        if (string.IsNullOrWhiteSpace(slotName) || passwordChars.IsEmpty)
        {
            throw new ArgumentException("Slot name and non-empty password are required.");
        }

        var map = ReadMap();
        map[slotName.Trim()] = new VaultEntry
        {
            Username = username?.Trim() ?? string.Empty,
            Password = new string(passwordChars),
            UpdatedUtc = DateTime.UtcNow
        };

        WriteMap(map);
    }

    public void RemoveSecret(string slotName)
    {
        if (string.IsNullOrWhiteSpace(slotName) || !File.Exists(FilePath))
        {
            return;
        }

        var map = ReadMap();
        if (!map.Remove(slotName.Trim()))
        {
            return;
        }

        if (map.Count == 0)
        {
            File.Delete(FilePath);
        }
        else
        {
            WriteMap(map);
        }
    }

    private Dictionary<string, VaultEntry> ReadMap()
    {
        var empty = new Dictionary<string, VaultEntry>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(FilePath))
        {
            return empty;
        }

        byte[]? plain = null;
        try
        {
            var encrypted = File.ReadAllBytes(FilePath);
            plain = ProtectedData.Unprotect(encrypted, Entropy, DataProtectionScope.LocalMachine);
            var loaded = JsonSerializer.Deserialize<Dictionary<string, VaultEntry>>(plain);
            return loaded is null
                ? empty
                : new Dictionary<string, VaultEntry>(loaded, StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(MachineVaultStore), $"Could not decrypt machine vault at '{FilePath}'", ex);
            return empty;
        }
        finally
        {
            if (plain is not null)
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
    }

    private void WriteMap(Dictionary<string, VaultEntry> map)
    {
        byte[]? plain = null;
        try
        {
            plain = JsonSerializer.SerializeToUtf8Bytes(map);
            var encrypted = ProtectedData.Protect(plain, Entropy, DataProtectionScope.LocalMachine);
            AtomicFileWriter.WriteAllBytes(FilePath, encrypted);

            if (_applyStrictAdminAcls)
            {
                TryApplyStrictAdminFileAcl(FilePath);
            }
        }
        finally
        {
            if (plain is not null)
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
    }

    /// <summary>
    /// Restricts the vault file ACL strictly to NT AUTHORITY\SYSTEM and BUILTIN\Administrators
    /// (removes inherited read permissions for regular Users). Best-effort when non-elevated in dev/tests.
    /// </summary>
    private static void TryApplyStrictAdminFileAcl(string path)
    {
        try
        {
            var fileInfo = new FileInfo(path);
            var security = fileInfo.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            var existingRules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
            foreach (FileSystemAccessRule rule in existingRules)
            {
                security.RemoveAccessRuleSpecific(rule);
            }

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            security.AddAccessRule(new FileSystemAccessRule(
                systemSid,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                adminsSid,
                FileSystemRights.FullControl,
                AccessControlType.Allow));

            fileInfo.SetAccessControl(security);
        }
        catch (UnauthorizedAccessException)
        {
            // Expected when running non-elevated during unit tests; production Windows Service runs as SYSTEM/Admin
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(MachineVaultStore), "Could not harden NTFS ACLs on machine vault file", ex);
        }
    }

    private sealed class VaultEntry
    {
        public string Username { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty;
        public DateTime UpdatedUtc { get; set; }
    }
}
