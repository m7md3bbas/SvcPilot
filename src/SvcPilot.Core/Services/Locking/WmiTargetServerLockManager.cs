using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Zero-share distributed lock manager for teams using native Windows WMI Registry leases
/// (HKLM\SOFTWARE\SvcPilot\Locks) directly on each target server plus an optional Coordinator Server
/// for Active Directory account-wide locking.
/// Uses deterministic sorted acquisition, write-then-fencing read-back verification,
/// background heartbeat renewal, and owner-LockId-verified release.
/// </summary>
public sealed class WmiTargetServerLockManager : IBatchLockManager
{
    private const int MaxInspectParallelism = 6;

    private readonly IRemoteRegistryLeaseStore _store;
    private readonly string _coordinatorServer;
    private readonly TimeSpan _leaseTtl;
    private readonly string _localMutexName;
    private readonly int _fencingDelayMs;
    private readonly Func<DateTime> _utcNow;

    public WmiTargetServerLockManager(
        IRemoteRegistryLeaseStore store,
        string? coordinatorServer = null,
        TimeSpan? leaseTtl = null,
        string localMutexName = LocalMutexLockManager.DefaultMutexBaseName,
        int fencingDelayMs = 150,
        Func<DateTime>? utcNowProvider = null)
    {
        _store = store;
        _coordinatorServer = coordinatorServer?.Trim() ?? string.Empty;
        _leaseTtl = ClampTtl(leaseTtl ?? TimeSpan.FromMinutes(10));
        _localMutexName = string.IsNullOrWhiteSpace(localMutexName)
            ? LocalMutexLockManager.DefaultMutexBaseName
            : localMutexName.Trim();
        _fencingDelayMs = Math.Clamp(fencingDelayMs, 0, 2000);
        _utcNow = utcNowProvider ?? (() => DateTime.UtcNow);
    }

    public string ProviderName => string.IsNullOrWhiteSpace(_coordinatorServer)
        ? "Server WMI Locks"
        : $"Server WMI Locks (Coordinator: {_coordinatorServer})";

    public async Task<LockAcquireResult> AcquireAsync(
        BatchLockScope scope,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        // Layer 1: Always-on local workstation lock first
        if (!LocalMutexLockManager.TryAcquireLocalMutex(_localMutexName, out var localHandle, out var localErr))
        {
            return LockAcquireResult.Blocked(
                localErr ?? "Another SvcPilot batch update is already running on this workstation.");
        }

        var acquiredLeases = new List<LockLease>();
        var targetAccounts = LockKeyHelper.NormalizeAndSortDistinct(scope.Accounts);
        var targetServers = LockKeyHelper.NormalizeAndSortDistinct(scope.Servers);

        try
        {
            var targets = new List<(string Host, string ValueName, string ResourceType, string ResourceKey)>();

            // Acquire AD Account lock(s) first on Coordinator Server (if configured)
            if (!string.IsNullOrWhiteSpace(_coordinatorServer))
            {
                foreach (var account in targetAccounts)
                {
                    targets.Add((
                        _coordinatorServer,
                        LockKeyHelper.BuildWmiAccountValueName(account),
                        "Account",
                        account));
                }
            }

            // Acquire Per-Server lock on each target server in deterministic sorted order (deadlock-free)
            foreach (var server in targetServers)
            {
                targets.Add((
                    server,
                    LockKeyHelper.WmiServerLockValueName,
                    "Server",
                    server));
            }

            progress?.Report($"Acquiring team WMI lease lock(s) for {targetServers.Count} server(s)...");

            // Phase 1: Check and write leases in deterministic sorted order (deadlock-free, fail-fast on contention)
            foreach (var target in targets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var (user, pwd) = ResolveCredentials(scope, target.Host);

                var (ok, candidateLease, blockingLease, errorMessage) = await TryWriteSingleLeaseAsync(
                    target.Host,
                    target.ValueName,
                    target.ResourceType,
                    target.ResourceKey,
                    scope.InitiatedBy,
                    user,
                    pwd,
                    cancellationToken).ConfigureAwait(false);

                if (!ok)
                {
                    await RollbackAcquiredAsync(acquiredLeases, scope, CancellationToken.None).ConfigureAwait(false);
                    await localHandle!.DisposeAsync().ConfigureAwait(false);

                    var blockers = blockingLease is not null
                        ? new[] { blockingLease }
                        : Array.Empty<LockLease>();

                    return LockAcquireResult.Blocked(
                        errorMessage ?? "Batch blocked: could not acquire team WMI lock.",
                        blockers);
                }

                acquiredLeases.Add(candidateLease!);
            }

            // Phase 2: One shared fencing delay + bounded parallel read-back verification across all acquired locks
            if (_fencingDelayMs > 0 && acquiredLeases.Count > 0)
            {
                var jitter = Random.Shared.Next(0, Math.Min(50, Math.Max(1, _fencingDelayMs / 3)));
                await Task.Delay(_fencingDelayMs + jitter, cancellationToken).ConfigureAwait(false);
            }

            var (allVerified, failedBlocker, verifyErr) = await VerifyAllLeasesOwnedAsync(
                acquiredLeases,
                scope,
                cancellationToken).ConfigureAwait(false);

            if (!allVerified)
            {
                await RollbackAcquiredAsync(acquiredLeases, scope, CancellationToken.None).ConfigureAwait(false);
                await localHandle!.DisposeAsync().ConfigureAwait(false);

                var blockers = failedBlocker is not null
                    ? new[] { failedBlocker }
                    : Array.Empty<LockLease>();

                return LockAcquireResult.Blocked(
                    verifyErr ?? "Batch blocked: concurrent team lock race detected during verification.",
                    blockers);
            }

            var handle = new DistributedLeaseHandle(
                localHandle!,
                acquiredLeases,
                _leaseTtl,
                (lease, newExpiry, ct) => TryRenewSingleLeaseAsync(lease, newExpiry, scope, ct),
                (lease, ct) => ReleaseSingleLeaseIfOwnedAsync(lease, scope, ct),
                _utcNow);

            var msg = string.IsNullOrWhiteSpace(_coordinatorServer)
                ? $"Acquired team WMI locks on {targetServers.Count} server(s) (TTL {(int)_leaseTtl.TotalMinutes}m)."
                : $"Acquired team WMI locks ({targetAccounts.Count} account lock(s) on '{_coordinatorServer}', {targetServers.Count} server lock(s); TTL {(int)_leaseTtl.TotalMinutes}m).";

            return LockAcquireResult.Success(handle, msg);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            await RollbackAcquiredAsync(acquiredLeases, scope, CancellationToken.None).ConfigureAwait(false);
            await localHandle!.DisposeAsync().ConfigureAwait(false);
            AppDiagnostics.Warn(nameof(WmiTargetServerLockManager), "Failed acquiring WMI team lock (fail-closed)", ex);
            return LockAcquireResult.Blocked($"Team lock failed (blocked for safety): {ex.Message}");
        }
        catch
        {
            await RollbackAcquiredAsync(acquiredLeases, scope, CancellationToken.None).ConfigureAwait(false);
            await localHandle!.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async Task<LockInspectionResult> InspectLocksAsync(
        IReadOnlyList<string> servers,
        IReadOnlyList<string> accounts,
        RemoteCredentialSession? remoteSession = null,
        CancellationToken cancellationToken = default)
    {
        var result = new LockInspectionResult();
        var hostsToCheck = new List<string>(servers);
        if (!string.IsNullOrWhiteSpace(_coordinatorServer))
        {
            hostsToCheck.Add(_coordinatorServer);
        }

        var distinctHosts = LockKeyHelper.NormalizeAndSortDistinct(hostsToCheck);
        if (distinctHosts.Count == 0)
        {
            return result;
        }

        var now = _utcNow();
        var sync = new object();

        using var throttle = new SemaphoreSlim(MaxInspectParallelism);
        var tasks = distinctHosts.Select(async host =>
        {
            await throttle.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var (remoteUser, remotePwd) = remoteSession is not null
                    ? remoteSession.ResolveForServer(host)
                    : (null, ReadOnlyMemory<char>.Empty);
                var values = await _store.ListAllLeaseValuesAsync(host, remoteUser, remotePwd, cancellationToken)
                    .ConfigureAwait(false);

                foreach (var kvp in values)
                {
                    var lease = LockKeyHelper.TryDeserializeLease(kvp.Value);
                    if (lease is null || lease.IsExpired(now))
                    {
                        continue;
                    }

                    if (string.IsNullOrWhiteSpace(lease.HostLocation))
                    {
                        lease.HostLocation = host;
                    }

                    if (string.IsNullOrWhiteSpace(lease.StorageKey))
                    {
                        lease.StorageKey = kvp.Key;
                    }

                    lock (sync)
                    {
                        result.ActiveLeases.Add(lease);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                lock (sync)
                {
                    result.Warnings.Add($"{host}: {ex.Message}");
                }
            }
            finally
            {
                throttle.Release();
            }
        }).ToList();

        await Task.WhenAll(tasks).ConfigureAwait(false);

        result.ActiveLeases.Sort((a, b) =>
        {
            var c = string.Compare(a.ResourceType, b.ResourceType, StringComparison.OrdinalIgnoreCase);
            return c != 0 ? c : string.Compare(a.ResourceKey, b.ResourceKey, StringComparison.OrdinalIgnoreCase);
        });

        return result;
    }

    public async Task<(bool Success, string Message)> ForceUnlockAsync(
        LockLease lease,
        RemoteCredentialSession? remoteSession = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(lease.HostLocation) || string.IsNullOrWhiteSpace(lease.StorageKey))
        {
            return (false, "Invalid lock lease metadata: missing host or storage key.");
        }

        try
        {
            var (remoteUser, remotePwd) = remoteSession is not null
                ? remoteSession.ResolveForServer(lease.HostLocation)
                : (null, ReadOnlyMemory<char>.Empty);

            await _store.DeleteLeaseValueAsync(
                lease.HostLocation,
                lease.StorageKey,
                remoteUser,
                remotePwd,
                cancellationToken).ConfigureAwait(false);

            return (true, $"Force-unlocked {lease.ResourceType} '{lease.ResourceKey}' on '{lease.HostLocation}'.");
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(WmiTargetServerLockManager), $"Force unlock failed for '{lease.ResourceKey}' on '{lease.HostLocation}'", ex);
            return (false, $"Force unlock failed on '{lease.HostLocation}': {ex.Message}");
        }
    }

    private async Task<(bool Written, LockLease? Lease, LockLease? Blocker, string? Error)> TryWriteSingleLeaseAsync(
        string host,
        string valueName,
        string resourceType,
        string resourceKey,
        string initiatedBy,
        string? remoteUser,
        ReadOnlyMemory<char> remotePwd,
        CancellationToken cancellationToken)
    {
        var now = _utcNow();
        var existingJson = await _store.ReadLeaseJsonAsync(host, valueName, remoteUser, remotePwd, cancellationToken)
            .ConfigureAwait(false);

        var existing = LockKeyHelper.TryDeserializeLease(existingJson);
        if (existing is not null && !existing.IsExpired(now))
        {
            return (false, null, existing, $"Batch blocked: {existing.FormatHolderSummary(now)}.");
        }

        var candidate = new LockLease
        {
            LockId = Guid.NewGuid().ToString("N"),
            ResourceType = resourceType,
            ResourceKey = resourceKey,
            HostLocation = host,
            StorageKey = valueName,
            LockedBy = initiatedBy,
            Machine = Environment.MachineName,
            AcquiredUtc = now,
            ExpiresUtc = now.Add(_leaseTtl)
        };

        await _store.WriteLeaseJsonAsync(
            host,
            valueName,
            LockKeyHelper.SerializeLease(candidate),
            remoteUser,
            remotePwd,
            cancellationToken).ConfigureAwait(false);

        return (true, candidate, null, null);
    }

    private async Task<(bool AllOwned, LockLease? Blocker, string? Error)> VerifyAllLeasesOwnedAsync(
        List<LockLease> acquiredLeases,
        BatchLockScope scope,
        CancellationToken cancellationToken)
    {
        if (acquiredLeases.Count == 0)
        {
            return (true, null, null);
        }

        using var throttle = new SemaphoreSlim(8);
        var checks = acquiredLeases.Select(async candidate =>
        {
            await throttle.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var (user, pwd) = ResolveCredentials(scope, candidate.HostLocation);
                var verifyJson = await _store.ReadLeaseJsonAsync(
                    candidate.HostLocation,
                    candidate.StorageKey,
                    user,
                    pwd,
                    cancellationToken).ConfigureAwait(false);

                var verified = LockKeyHelper.TryDeserializeLease(verifyJson);
                if (verified is null || !verified.LockId.Equals(candidate.LockId, StringComparison.Ordinal))
                {
                    var blockerText = verified is not null
                        ? $"Batch blocked (concurrent race): {verified.FormatHolderSummary(_utcNow())}."
                        : $"Batch blocked: lock ownership verification failed on '{candidate.HostLocation}' for {candidate.ResourceType} '{candidate.ResourceKey}'.";
                    return (Owned: false, Blocker: verified, Error: (string?)blockerText);
                }

                return (Owned: true, Blocker: (LockLease?)null, Error: (string?)null);
            }
            finally
            {
                throttle.Release();
            }
        }).ToList();

        var results = await Task.WhenAll(checks).ConfigureAwait(false);
        var failed = results.FirstOrDefault(r => !r.Owned);
        return failed.Error is not null || !results.All(r => r.Owned)
            ? (false, failed.Blocker, failed.Error)
            : (true, null, null);
    }

    private async Task<bool> TryRenewSingleLeaseAsync(
        LockLease lease,
        DateTime newExpiryUtc,
        BatchLockScope scope,
        CancellationToken cancellationToken)
    {
        var (user, pwd) = ResolveCredentials(scope, lease.HostLocation);
        var currentJson = await _store.ReadLeaseJsonAsync(
            lease.HostLocation,
            lease.StorageKey,
            user,
            pwd,
            cancellationToken).ConfigureAwait(false);

        var current = LockKeyHelper.TryDeserializeLease(currentJson);
        if (current is null || !current.LockId.Equals(lease.LockId, StringComparison.Ordinal))
        {
            return false;
        }

        var updated = new LockLease
        {
            LockId = lease.LockId,
            ResourceType = lease.ResourceType,
            ResourceKey = lease.ResourceKey,
            HostLocation = lease.HostLocation,
            StorageKey = lease.StorageKey,
            LockedBy = lease.LockedBy,
            Machine = lease.Machine,
            AcquiredUtc = lease.AcquiredUtc,
            ExpiresUtc = newExpiryUtc
        };

        await _store.WriteLeaseJsonAsync(
            lease.HostLocation,
            lease.StorageKey,
            LockKeyHelper.SerializeLease(updated),
            user,
            pwd,
            cancellationToken).ConfigureAwait(false);

        return true;
    }

    private async Task ReleaseSingleLeaseIfOwnedAsync(
        LockLease lease,
        BatchLockScope scope,
        CancellationToken cancellationToken)
    {
        var (user, pwd) = ResolveCredentials(scope, lease.HostLocation);
        var currentJson = await _store.ReadLeaseJsonAsync(
            lease.HostLocation,
            lease.StorageKey,
            user,
            pwd,
            cancellationToken).ConfigureAwait(false);

        var current = LockKeyHelper.TryDeserializeLease(currentJson);
        if (current is null || !current.LockId.Equals(lease.LockId, StringComparison.Ordinal))
        {
            // Lock already expired and was claimed by another admin — NEVER delete someone else's lock!
            return;
        }

        await _store.DeleteLeaseValueAsync(
            lease.HostLocation,
            lease.StorageKey,
            user,
            pwd,
            cancellationToken).ConfigureAwait(false);
    }

    private async Task RollbackAcquiredAsync(
        List<LockLease> acquiredLeases,
        BatchLockScope scope,
        CancellationToken cancellationToken)
    {
        for (var i = acquiredLeases.Count - 1; i >= 0; i--)
        {
            try
            {
                await ReleaseSingleLeaseIfOwnedAsync(acquiredLeases[i], scope, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(
                    nameof(WmiTargetServerLockManager),
                    $"Rollback failed releasing lock '{acquiredLeases[i].ResourceKey}' on '{acquiredLeases[i].HostLocation}'",
                    ex);
            }
        }
    }

    private static (string? User, ReadOnlyMemory<char> Password) ResolveCredentials(BatchLockScope scope, string host)
    {
        if (scope.HostCredentialProvider is not null)
        {
            return scope.HostCredentialProvider(host);
        }

        return scope.CredentialProvider is not null
            ? scope.CredentialProvider()
            : (null, ReadOnlyMemory<char>.Empty);
    }

    private static TimeSpan ClampTtl(TimeSpan ttl)
    {
        var minutes = Math.Clamp(ttl.TotalMinutes, 2.0, 60.0);
        return TimeSpan.FromMinutes(minutes);
    }
}
