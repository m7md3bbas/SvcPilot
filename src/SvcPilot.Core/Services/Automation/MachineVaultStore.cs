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
    public const string SlotAdAccountPending = "ad_account_pending";
    public const string SlotConnectAs = "connect_as";
    public const string SlotSmtpAuth = "smtp_auth";

    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("SvcPilot.MachineVault.v1");

    public string FilePath { get; }
    public string BackupFilePath => FilePath + ".bak";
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
        if (string.IsNullOrWhiteSpace(slotName) || (!File.Exists(FilePath) && !File.Exists(BackupFilePath)))
        {
            return false;
        }

        var map = ReadMap(throwOnCorruptExisting: false);
        return map.TryGetValue(slotName.Trim(), out var entry) && !string.IsNullOrEmpty(entry.Password);
    }

    public bool TryGetSecret(string slotName, out string username, out char[] passwordChars)
    {
        username = string.Empty;
        passwordChars = Array.Empty<char>();

        if (string.IsNullOrWhiteSpace(slotName) || (!File.Exists(FilePath) && !File.Exists(BackupFilePath)))
        {
            return false;
        }

        var map = ReadMap(throwOnCorruptExisting: false);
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

        // Fail-closed: if an existing vault file is unreadable/corrupt and its backup is also unreadable,
        // NEVER treat it as empty and silently wipe other saved secrets!
        var map = ReadMap(throwOnCorruptExisting: true);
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
        if (string.IsNullOrWhiteSpace(slotName) || (!File.Exists(FilePath) && !File.Exists(BackupFilePath)))
        {
            return;
        }

        var map = ReadMap(throwOnCorruptExisting: true);
        if (!map.Remove(slotName.Trim()))
        {
            return;
        }

        if (map.Count == 0)
        {
            if (File.Exists(FilePath)) File.Delete(FilePath);
            if (File.Exists(BackupFilePath)) File.Delete(BackupFilePath);
        }
        else
        {
            WriteMap(map);
        }
    }

    private Dictionary<string, VaultEntry> ReadMap(bool throwOnCorruptExisting)
    {
        var empty = new Dictionary<string, VaultEntry>(StringComparer.OrdinalIgnoreCase);
        var hasPrimary = File.Exists(FilePath);
        var hasBackup = File.Exists(BackupFilePath);

        if (!hasPrimary && !hasBackup)
        {
            return empty;
        }

        Exception? primaryError = null;
        if (hasPrimary)
        {
            if (TryDecryptFile(FilePath, out var loaded, out primaryError))
            {
                return loaded;
            }

            AppDiagnostics.Warn(nameof(MachineVaultStore), $"Could not decrypt primary machine vault at '{FilePath}'; attempting backup recovery", primaryError);
        }

        if (hasBackup)
        {
            if (TryDecryptFile(BackupFilePath, out var backupLoaded, out var backupError))
            {
                AppDiagnostics.Warn(nameof(MachineVaultStore), $"Recovered machine vault cleanly from backup '{BackupFilePath}'.");
                return backupLoaded;
            }

            AppDiagnostics.Error(nameof(MachineVaultStore), $"Could not decrypt backup machine vault at '{BackupFilePath}'", backupError);
            if (throwOnCorruptExisting)
            {
                throw new InvalidOperationException(
                    $"Existing machine vault '{FilePath}' and its backup could not be decrypted. Refusing to overwrite to protect stored credentials.",
                    primaryError ?? backupError);
            }

            return empty;
        }

        if (throwOnCorruptExisting)
        {
            throw new InvalidOperationException(
                $"Existing machine vault '{FilePath}' could not be decrypted. Refusing to overwrite to protect stored credentials.",
                primaryError);
        }

        return empty;
    }

    private static bool TryDecryptFile(
        string path,
        out Dictionary<string, VaultEntry> map,
        out Exception? error)
    {
        map = new Dictionary<string, VaultEntry>(StringComparer.OrdinalIgnoreCase);
        error = null;
        byte[]? plain = null;

        try
        {
            var encrypted = File.ReadAllBytes(path);
            if (encrypted.Length == 0)
            {
                error = new InvalidDataException($"Vault file '{path}' is empty (0 bytes).");
                return false;
            }

            plain = ProtectedData.Unprotect(encrypted, Entropy, DataProtectionScope.LocalMachine);
            var loaded = JsonSerializer.Deserialize<Dictionary<string, VaultEntry>>(plain);
            if (loaded is null)
            {
                error = new InvalidDataException($"Vault file '{path}' contained null JSON payload.");
                return false;
            }

            map = new Dictionary<string, VaultEntry>(loaded, StringComparer.OrdinalIgnoreCase);
            return true;
        }
        catch (Exception ex)
        {
            error = ex;
            return false;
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
            AtomicFileWriter.WriteAllBytes(FilePath, encrypted, keepBackup: true);

            if (_applyStrictAdminAcls)
            {
                TryApplyStrictAdminFileAcl(FilePath);
                if (File.Exists(BackupFilePath))
                {
                    TryApplyStrictAdminFileAcl(BackupFilePath);
                }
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
    /// (removes inherited read permissions for regular Users). Skipped safely when running
    /// under a non-elevated UAC split token so the current process cannot lock itself out.
    /// </summary>
    private static void TryApplyStrictAdminFileAcl(string path)
    {
        if (!IsElevatedOrSystem())
        {
            return;
        }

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

    private static bool IsElevatedOrSystem()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (identity.IsSystem)
            {
                return true;
            }

            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private sealed class VaultEntry
    {
        public string Username { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty;
        public DateTime UpdatedUtc { get; set; }
    }
}
