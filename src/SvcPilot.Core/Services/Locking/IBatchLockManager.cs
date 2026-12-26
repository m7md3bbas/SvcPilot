using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Coordinates exclusive locking across local and remote SvcPilot instances so multiple
/// administrators cannot collide on the same server or Active Directory account.
/// </summary>
public interface IBatchLockManager
{
    string ProviderName { get; }

    Task<LockAcquireResult> AcquireAsync(
        BatchLockScope scope,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default);

    Task<LockInspectionResult> InspectLocksAsync(
        IReadOnlyList<string> servers,
        IReadOnlyList<string> accounts,
        RemoteCredentialSession? remoteSession = null,
        CancellationToken cancellationToken = default);

    Task<(bool Success, string Message)> ForceUnlockAsync(
        LockLease lease,
        RemoteCredentialSession? remoteSession = null,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Low-level abstraction over remote WMI registry lease storage (HKLM\SOFTWARE\SvcPilot\Locks)
/// so WmiTargetServerLockManager is fully unit-testable without live remote servers.
/// </summary>
public interface IRemoteRegistryLeaseStore
{
    Task<string?> ReadLeaseJsonAsync(
        string host,
        string valueName,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default);

    Task WriteLeaseJsonAsync(
        string host,
        string valueName,
        string json,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default);

    Task DeleteLeaseValueAsync(
        string host,
        string valueName,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyDictionary<string, string>> ListAllLeaseValuesAsync(
        string host,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Reads any existing lease and writes <paramref name="candidateJson"/> in a single WMI/RPC
    /// session when unoccupied or expired, cutting per-server DCOM handshakes in half.
    /// Defaults to Read + Write for in-memory/mock test stores.
    /// </summary>
    async Task<(bool Written, string? BlockingJson)> TryAcquireLeaseSingleSessionAsync(
        string host,
        string valueName,
        DateTime utcNow,
        string candidateJson,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default)
    {
        var existingJson = await ReadLeaseJsonAsync(host, valueName, remoteAuthAccount, remoteAuthPassword, cancellationToken)
            .ConfigureAwait(false);
        var existing = LockKeyHelper.TryDeserializeLease(existingJson);
        if (existing is not null && !existing.IsExpired(utcNow))
        {
            return (false, existingJson);
        }

        await WriteLeaseJsonAsync(host, valueName, candidateJson, remoteAuthAccount, remoteAuthPassword, cancellationToken)
            .ConfigureAwait(false);
        return (true, null);
    }

    /// <summary>
    /// Verifies current ownership and writes <paramref name="updatedJson"/> in a single session.
    /// </summary>
    async Task<bool> TryRenewLeaseIfOwnedAsync(
        string host,
        string valueName,
        string expectedLockId,
        string updatedJson,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default)
    {
        var currentJson = await ReadLeaseJsonAsync(host, valueName, remoteAuthAccount, remoteAuthPassword, cancellationToken)
            .ConfigureAwait(false);
        var current = LockKeyHelper.TryDeserializeLease(currentJson);
        if (current is null || !current.LockId.Equals(expectedLockId, StringComparison.Ordinal))
        {
            return false;
        }

        await WriteLeaseJsonAsync(host, valueName, updatedJson, remoteAuthAccount, remoteAuthPassword, cancellationToken)
            .ConfigureAwait(false);
        return true;
    }

    /// <summary>
    /// Verifies current ownership and deletes the lease value in a single session.
    /// </summary>
    async Task ReleaseLeaseIfOwnedAsync(
        string host,
        string valueName,
        string expectedLockId,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken = default)
    {
        var currentJson = await ReadLeaseJsonAsync(host, valueName, remoteAuthAccount, remoteAuthPassword, cancellationToken)
            .ConfigureAwait(false);
        var current = LockKeyHelper.TryDeserializeLease(currentJson);
        if (current is null || !current.LockId.Equals(expectedLockId, StringComparison.Ordinal))
        {
            return;
        }

        await DeleteLeaseValueAsync(host, valueName, remoteAuthAccount, remoteAuthPassword, cancellationToken)
            .ConfigureAwait(false);
    }
}

/// <summary>
/// Shared deterministic key sanitization, hashing, and JSON serialization for lock leases.
/// </summary>
public static class LockKeyHelper
{
    public const string WmiServerLockValueName = "server_lock";
    public const string WmiAccountValuePrefix = "account_";

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true
    };

    public static string BuildWmiAccountValueName(string accountName) =>
        $"{WmiAccountValuePrefix}{BuildSlugAndHash(NormalizeAccountKey(accountName))}";

    public static string BuildFileServerLockName(string serverName) =>
        $"srv_{BuildSlugAndHash(serverName.Trim().ToLowerInvariant())}.lock";

    public static string BuildFileAccountLockName(string accountName) =>
        $"acct_{BuildSlugAndHash(NormalizeAccountKey(accountName))}.lock";

    public static string NormalizeAccountKey(string accountName)
    {
        var (domain, user) = AccountMatcher.ParseAccount(accountName);
        if (!string.IsNullOrWhiteSpace(domain) && !string.IsNullOrWhiteSpace(user))
        {
            return $"{domain.Trim().ToLowerInvariant()}\\{user.Trim().ToLowerInvariant()}";
        }

        return accountName.Trim().ToLowerInvariant();
    }

    public static string SerializeLease(LockLease lease) =>
        JsonSerializer.Serialize(lease, JsonOptions);

    public static LockLease? TryDeserializeLease(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            var lease = JsonSerializer.Deserialize<LockLease>(json, JsonOptions);
            return lease is not null && !string.IsNullOrWhiteSpace(lease.LockId) ? lease : null;
        }
        catch
        {
            return null;
        }
    }

    public static List<string> NormalizeAndSortDistinct(IEnumerable<string> items) =>
        items
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToList();

    private static string BuildSlugAndHash(string normalizedValue)
    {
        var sb = new StringBuilder(24);
        foreach (var ch in normalizedValue)
        {
            if (sb.Length >= 24)
            {
                break;
            }

            sb.Append(char.IsLetterOrDigit(ch) ? ch : '_');
        }

        var slug = sb.ToString().Trim('_');
        if (string.IsNullOrEmpty(slug))
        {
            slug = "res";
        }

        var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(normalizedValue));
        var hashHex = Convert.ToHexString(hashBytes.AsSpan(0, 6)).ToLowerInvariant();
        return $"{slug}_{hashHex}";
    }
}
