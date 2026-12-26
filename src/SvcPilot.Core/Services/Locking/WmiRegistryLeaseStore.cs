using System.Management;
using System.Runtime.Versioning;

namespace SvcPilot.Core.Services;

/// <summary>
/// Stores and reads short-lived SvcPilot lease metadata via Windows' native WMI StdRegProv
/// (HKLM\SOFTWARE\SvcPilot\Locks) over the exact same WMI/RPC + Connect As channel already used
/// for service scanning and updates — requiring zero file shares, zero SMB ports, and zero agents.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WmiRegistryLeaseStore : IRemoteRegistryLeaseStore
{
    public const uint HkeyLocalMachine = 0x80000002;
    public const string LocksRegistrySubKey = @"SOFTWARE\SvcPilot\Locks";
    private const int RegSzType = 1;

    public Task<string?> ReadLeaseJsonAsync(
        string host,
        string valueName,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var reg = ConnectStdRegProv(host, remoteAuthAccount, remoteAuthPassword);
            using var inParams = reg.GetMethodParameters("GetStringValue");
            inParams["hDefKey"] = HkeyLocalMachine;
            inParams["sSubKeyName"] = LocksRegistrySubKey;
            inParams["sValueName"] = valueName;

            using var outParams = reg.InvokeMethod("GetStringValue", inParams, null);
            var code = Convert.ToUInt32(outParams?["ReturnValue"] ?? 1u);
            if (code == 5)
            {
                throw CreateAccessDenied(host);
            }

            if (code != 0)
            {
                return null;
            }

            return outParams?["sValue"] as string;
        }, cancellationToken);
    }

    public Task WriteLeaseJsonAsync(
        string host,
        string valueName,
        string json,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var reg = ConnectStdRegProv(host, remoteAuthAccount, remoteAuthPassword);

            using (var createIn = reg.GetMethodParameters("CreateKey"))
            {
                createIn["hDefKey"] = HkeyLocalMachine;
                createIn["sSubKeyName"] = LocksRegistrySubKey;
                using var createOut = reg.InvokeMethod("CreateKey", createIn, null);
                var createCode = Convert.ToUInt32(createOut?["ReturnValue"] ?? 1u);
                if (createCode == 5)
                {
                    throw CreateAccessDenied(host);
                }

                if (createCode != 0)
                {
                    throw new InvalidOperationException($"Failed creating lock registry key on '{host}' (Win32 code {createCode}).");
                }
            }

            using var setIn = reg.GetMethodParameters("SetStringValue");
            setIn["hDefKey"] = HkeyLocalMachine;
            setIn["sSubKeyName"] = LocksRegistrySubKey;
            setIn["sValueName"] = valueName;
            setIn["sValue"] = json;

            using var setOut = reg.InvokeMethod("SetStringValue", setIn, null);
            var setCode = Convert.ToUInt32(setOut?["ReturnValue"] ?? 1u);
            if (setCode == 5)
            {
                throw CreateAccessDenied(host);
            }

            if (setCode != 0)
            {
                throw new InvalidOperationException($"Failed writing lock value '{valueName}' on '{host}' (Win32 code {setCode}).");
            }
        }, cancellationToken);
    }

    public Task DeleteLeaseValueAsync(
        string host,
        string valueName,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var reg = ConnectStdRegProv(host, remoteAuthAccount, remoteAuthPassword);
            using var delIn = reg.GetMethodParameters("DeleteValue");
            delIn["hDefKey"] = HkeyLocalMachine;
            delIn["sSubKeyName"] = LocksRegistrySubKey;
            delIn["sValueName"] = valueName;

            using var delOut = reg.InvokeMethod("DeleteValue", delIn, null);
            var code = Convert.ToUInt32(delOut?["ReturnValue"] ?? 1u);
            if (code == 5)
            {
                throw CreateAccessDenied(host);
            }

            // 0 = deleted, 2 = already deleted / key absent (idempotent success)
            if (code != 0 && code != 2)
            {
                throw new InvalidOperationException($"Failed deleting lock value '{valueName}' on '{host}' (Win32 code {code}).");
            }
        }, cancellationToken);
    }

    public Task<IReadOnlyDictionary<string, string>> ListAllLeaseValuesAsync(
        string host,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default)
    {
        return Task.Run<IReadOnlyDictionary<string, string>>(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            using var reg = ConnectStdRegProv(host, remoteAuthAccount, remoteAuthPassword);
            using var enumIn = reg.GetMethodParameters("EnumValues");
            enumIn["hDefKey"] = HkeyLocalMachine;
            enumIn["sSubKeyName"] = LocksRegistrySubKey;

            using var enumOut = reg.InvokeMethod("EnumValues", enumIn, null);
            var code = Convert.ToUInt32(enumOut?["ReturnValue"] ?? 1u);
            if (code == 5)
            {
                throw CreateAccessDenied(host);
            }

            if (code != 0)
            {
                return result;
            }

            var names = enumOut?["sNames"] as string[];
            var types = enumOut?["Types"] as int[];
            if (names is null || names.Length == 0)
            {
                return result;
            }

            for (var i = 0; i < names.Length; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (types is not null && i < types.Length && types[i] != RegSzType)
                {
                    continue;
                }

                var valName = names[i];
                if (string.IsNullOrWhiteSpace(valName))
                {
                    continue;
                }

                using var getIn = reg.GetMethodParameters("GetStringValue");
                getIn["hDefKey"] = HkeyLocalMachine;
                getIn["sSubKeyName"] = LocksRegistrySubKey;
                getIn["sValueName"] = valName;

                using var getOut = reg.InvokeMethod("GetStringValue", getIn, null);
                var getCode = Convert.ToUInt32(getOut?["ReturnValue"] ?? 1u);
                if (getCode == 0 && getOut?["sValue"] is string val && !string.IsNullOrWhiteSpace(val))
                {
                    result[valName] = val;
                }
            }

            return result;
        }, cancellationToken);
    }

    public Task<(bool Written, string? BlockingJson)> TryAcquireLeaseSingleSessionAsync(
        string host,
        string valueName,
        DateTime utcNow,
        string candidateJson,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default)
    {
        return Task.Run<(bool Written, string? BlockingJson)>(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var reg = ConnectStdRegProv(host, remoteAuthAccount, remoteAuthPassword);

            var existingJson = ReadStringValueOnConnection(reg, host, valueName);
            var existing = LockKeyHelper.TryDeserializeLease(existingJson);
            if (existing is not null && !existing.IsExpired(utcNow))
            {
                return (false, existingJson);
            }

            WriteStringValueOnConnection(reg, host, valueName, candidateJson);
            return (true, null);
        }, cancellationToken);
    }

    public Task<bool> TryRenewLeaseIfOwnedAsync(
        string host,
        string valueName,
        string expectedLockId,
        string updatedJson,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var reg = ConnectStdRegProv(host, remoteAuthAccount, remoteAuthPassword);

            var currentJson = ReadStringValueOnConnection(reg, host, valueName);
            var current = LockKeyHelper.TryDeserializeLease(currentJson);
            if (current is null || !current.LockId.Equals(expectedLockId, StringComparison.Ordinal))
            {
                return false;
            }

            WriteStringValueOnConnection(reg, host, valueName, updatedJson);
            return true;
        }, cancellationToken);
    }

    public Task ReleaseLeaseIfOwnedAsync(
        string host,
        string valueName,
        string expectedLockId,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var reg = ConnectStdRegProv(host, remoteAuthAccount, remoteAuthPassword);

            var currentJson = ReadStringValueOnConnection(reg, host, valueName);
            var current = LockKeyHelper.TryDeserializeLease(currentJson);
            if (current is null || !current.LockId.Equals(expectedLockId, StringComparison.Ordinal))
            {
                return;
            }

            DeleteValueOnConnection(reg, host, valueName);
        }, cancellationToken);
    }

    private static string? ReadStringValueOnConnection(ManagementClass reg, string host, string valueName)
    {
        using var inParams = reg.GetMethodParameters("GetStringValue");
        inParams["hDefKey"] = HkeyLocalMachine;
        inParams["sSubKeyName"] = LocksRegistrySubKey;
        inParams["sValueName"] = valueName;

        using var outParams = reg.InvokeMethod("GetStringValue", inParams, null);
        var code = Convert.ToUInt32(outParams?["ReturnValue"] ?? 1u);
        if (code == 5)
        {
            throw CreateAccessDenied(host);
        }

        return code == 0 ? outParams?["sValue"] as string : null;
    }

    private static void WriteStringValueOnConnection(ManagementClass reg, string host, string valueName, string json)
    {
        using (var createIn = reg.GetMethodParameters("CreateKey"))
        {
            createIn["hDefKey"] = HkeyLocalMachine;
            createIn["sSubKeyName"] = LocksRegistrySubKey;
            using var createOut = reg.InvokeMethod("CreateKey", createIn, null);
            var createCode = Convert.ToUInt32(createOut?["ReturnValue"] ?? 1u);
            if (createCode == 5)
            {
                throw CreateAccessDenied(host);
            }

            if (createCode != 0)
            {
                throw new InvalidOperationException($"Failed creating lock registry key on '{host}' (Win32 code {createCode}).");
            }
        }

        using var setIn = reg.GetMethodParameters("SetStringValue");
        setIn["hDefKey"] = HkeyLocalMachine;
        setIn["sSubKeyName"] = LocksRegistrySubKey;
        setIn["sValueName"] = valueName;
        setIn["sValue"] = json;

        using var setOut = reg.InvokeMethod("SetStringValue", setIn, null);
        var setCode = Convert.ToUInt32(setOut?["ReturnValue"] ?? 1u);
        if (setCode == 5)
        {
            throw CreateAccessDenied(host);
        }

        if (setCode != 0)
        {
            throw new InvalidOperationException($"Failed writing lock value '{valueName}' on '{host}' (Win32 code {setCode}).");
        }
    }

    private static void DeleteValueOnConnection(ManagementClass reg, string host, string valueName)
    {
        using var delIn = reg.GetMethodParameters("DeleteValue");
        delIn["hDefKey"] = HkeyLocalMachine;
        delIn["sSubKeyName"] = LocksRegistrySubKey;
        delIn["sValueName"] = valueName;

        using var delOut = reg.InvokeMethod("DeleteValue", delIn, null);
        var code = Convert.ToUInt32(delOut?["ReturnValue"] ?? 1u);
        if (code == 5)
        {
            throw CreateAccessDenied(host);
        }

        if (code != 0 && code != 2)
        {
            throw new InvalidOperationException($"Failed deleting lock value '{valueName}' on '{host}' (Win32 code {code}).");
        }
    }

    private static ManagementClass ConnectStdRegProv(
        string host,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword)
    {
        var pwd = remoteAuthPassword.IsEmpty ? null : new string(remoteAuthPassword.Span);
        var scope = WmiConnectionFactory.CreateScope(host, @"root\default", remoteAuthAccount, pwd);
        scope.Connect();
        return new ManagementClass(scope, new ManagementPath("StdRegProv"), new ObjectGetOptions());
    }

    private static UnauthorizedAccessException CreateAccessDenied(string host)
    {
        var hint = WmiConnectionFactory.IsLocalHost(host)
            ? "Run SvcPilot as Administrator to write HKLM locks on the local machine."
            : "Verify Connect As credentials have local Administrator rights on this server.";
        return new UnauthorizedAccessException($"Access Denied accessing WMI lock registry on '{host}'. {hint}");
    }
}
