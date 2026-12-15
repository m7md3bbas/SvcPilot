using System.Text;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Distributed lease lock manager backed by strictly atomic FileMode.CreateNew lock files
/// in a Windows SMB/UNC shared network folder (e.g., \\FILESERVER\TeamShare\SvcPilotLocks).
/// Supports atomic stale-lock takeover, background heartbeat renewal, owner-LockId-checked release,
/// active-lock inspection, and Force Unlock.
/// </summary>
public sealed class FileShareLeaseLockManager : IBatchLockManager
{
    private const int MaxCreateAttempts = 3;

    private readonly string _lockDirectory;
    private readonly TimeSpan _leaseTtl;
    private readonly string _localMutexName;
    private readonly Func<DateTime> _utcNow;

    public FileShareLeaseLockManager(
        string lockDirectory,
        TimeSpan? leaseTtl = null,
        string localMutexName = LocalMutexLockManager.DefaultMutexBaseName,
        Func<DateTime>? utcNowProvider = null)
    {
        _lockDirectory = lockDirectory?.Trim() ?? string.Empty;
        _leaseTtl = TimeSpan.FromMinutes(Math.Clamp((leaseTtl ?? TimeSpan.FromMinutes(10)).TotalMinutes, 2.0, 60.0));
        _localMutexName = string.IsNullOrWhiteSpace(localMutexName)
            ? LocalMutexLockManager.DefaultMutexBaseName
            : localMutexName.Trim();
        _utcNow = utcNowProvider ?? (() => DateTime.UtcNow);
    }

    public string ProviderName => $"Shared Folder Locks ({_lockDirectory})";

    public async Task<LockAcquireResult> AcquireAsync(
        BatchLockScope scope,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(_lockDirectory))
        {
            return LockAcquireResult.Blocked(
                "Team Lock Mode is set to Shared Network Folder, but no folder path is configured in Settings.");
        }

        // Layer 1: Local machine lock first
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
            // Verify shared folder reachability off the UI thread (fail-closed if unreachable)
            var dirReachable = await Task.Run(() => EnsureLockDirectoryAvailable(), cancellationToken)
                .ConfigureAwait(false);

            if (!dirReachable.Ok)
            {
                await localHandle!.DisposeAsync().ConfigureAwait(false);
                return LockAcquireResult.Blocked(dirReachable.Error!);
            }

            var targets = new List<(string FileName, string ResourceType, string ResourceKey)>();
            foreach (var account in targetAccounts)
            {
                targets.Add((LockKeyHelper.BuildFileAccountLockName(account), "Account", account));
            }

            foreach (var server in targetServers)
            {
                targets.Add((LockKeyHelper.BuildFileServerLockName(server), "Server", server));
            }

            progress?.Report($"Acquiring team shared-folder lock(s) in '{_lockDirectory}'...");

            foreach (var target in targets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var (ok, lease, blocker, err) = await Task.Run(
                    () => TryAcquireSingleFileLock(target.FileName, target.ResourceType, target.ResourceKey, scope.InitiatedBy),
                    cancellationToken).ConfigureAwait(false);

                if (!ok)
                {
                    RollbackFiles(acquiredLeases);
                    await localHandle!.DisposeAsync().ConfigureAwait(false);

                    var blockers = blocker is not null ? new[] { blocker } : Array.Empty<LockLease>();
                    return LockAcquireResult.Blocked(err ?? "Batch blocked by an active team lock.", blockers);
                }

                acquiredLeases.Add(lease!);
            }

            var handle = new DistributedLeaseHandle(
                localHandle!,
                acquiredLeases,
                _leaseTtl,
                (lease, newExpiry, ct) => Task.Run(() => TryRenewFileLock(lease, newExpiry), ct),
                (lease, ct) => Task.Run(() => ReleaseFileLockIfOwned(lease), ct),
                _utcNow);

            return LockAcquireResult.Success(
                handle,
                $"Acquired team shared-folder locks ({targetAccounts.Count} account(s), {targetServers.Count} server(s); TTL {(int)_leaseTtl.TotalMinutes}m).");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            RollbackFiles(acquiredLeases);
            await localHandle!.DisposeAsync().ConfigureAwait(false);
            AppDiagnostics.Warn(nameof(FileShareLeaseLockManager), "Failed acquiring shared-folder lock (fail-closed)", ex);
            return LockAcquireResult.Blocked($"Shared-folder lock failed (blocked for safety): {ex.Message}");
        }
        catch
        {
            RollbackFiles(acquiredLeases);
            await localHandle!.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public Task<LockInspectionResult> InspectLocksAsync(
        IReadOnlyList<string> servers,
        IReadOnlyList<string> accounts,
        RemoteCredentialSession? remoteSession = null,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            var result = new LockInspectionResult();
            if (string.IsNullOrWhiteSpace(_lockDirectory))
            {
                result.Warnings.Add("No Shared Lock Folder path is configured in Settings.");
                return result;
            }

            if (!Directory.Exists(_lockDirectory))
            {
                result.Warnings.Add($"Shared Lock Folder '{_lockDirectory}' does not exist or is unreachable.");
                return result;
            }

            var now = _utcNow();
            foreach (var file in Directory.EnumerateFiles(_lockDirectory, "*.lock"))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var lease = ReadLeaseWithBriefRetry(file);
                if (lease is null || lease.IsExpired(now))
                {
                    continue;
                }

                if (string.IsNullOrWhiteSpace(lease.HostLocation))
                {
                    lease.HostLocation = _lockDirectory;
                }

                if (string.IsNullOrWhiteSpace(lease.StorageKey))
                {
                    lease.StorageKey = Path.GetFileName(file);
                }

                result.ActiveLeases.Add(lease);
            }

            result.ActiveLeases.Sort((a, b) =>
            {
                var c = string.Compare(a.ResourceType, b.ResourceType, StringComparison.OrdinalIgnoreCase);
                return c != 0 ? c : string.Compare(a.ResourceKey, b.ResourceKey, StringComparison.OrdinalIgnoreCase);
            });

            return result;
        }, cancellationToken);
    }

    public Task<(bool Success, string Message)> ForceUnlockAsync(
        LockLease lease,
        RemoteCredentialSession? remoteSession = null,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            if (string.IsNullOrWhiteSpace(lease.StorageKey))
            {
                return (false, "Invalid lock lease metadata: missing lock file name.");
            }

            // Guard against path traversal: only allow a single filename inside _lockDirectory
            var safeFileName = Path.GetFileName(lease.StorageKey);
            if (!safeFileName.Equals(lease.StorageKey, StringComparison.Ordinal) ||
                !safeFileName.EndsWith(".lock", StringComparison.OrdinalIgnoreCase))
            {
                return (false, "Invalid lock filename rejected.");
            }

            var folder = string.IsNullOrWhiteSpace(lease.HostLocation) ? _lockDirectory : lease.HostLocation;
            var fullPath = Path.Combine(folder, safeFileName);
            try
            {
                if (File.Exists(fullPath))
                {
                    File.Delete(fullPath);
                }

                return (true, $"Force-unlocked {lease.ResourceType} '{lease.ResourceKey}' ({safeFileName}).");
            }
            catch (Exception ex)
            {
                return (false, $"Failed deleting lock file '{safeFileName}': {ex.Message}");
            }
        }, cancellationToken);
    }

    private (bool Ok, string? Error) EnsureLockDirectoryAvailable()
    {
        try
        {
            if (!Directory.Exists(_lockDirectory))
            {
                Directory.CreateDirectory(_lockDirectory);
            }

            return (true, null);
        }
        catch (Exception ex)
        {
            return (false, $"Team Lock Folder '{_lockDirectory}' is unreachable (blocked for safety): {ex.Message}");
        }
    }

    private (bool Acquired, LockLease? Lease, LockLease? Blocker, string? Error) TryAcquireSingleFileLock(
        string fileName,
        string resourceType,
        string resourceKey,
        string initiatedBy)
    {
        var lockPath = Path.Combine(_lockDirectory, fileName);

        for (var attempt = 0; attempt < MaxCreateAttempts; attempt++)
        {
            var now = _utcNow();
            var candidate = new LockLease
            {
                LockId = Guid.NewGuid().ToString("N"),
                ResourceType = resourceType,
                ResourceKey = resourceKey,
                HostLocation = _lockDirectory,
                StorageKey = fileName,
                LockedBy = initiatedBy,
                Machine = Environment.MachineName,
                AcquiredUtc = now,
                ExpiresUtc = now.Add(_leaseTtl)
            };

            try
            {
                using var fs = new FileStream(lockPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                var payload = Encoding.UTF8.GetBytes(LockKeyHelper.SerializeLease(candidate));
                fs.Write(payload, 0, payload.Length);
                fs.Flush(flushToDisk: true);
                return (true, candidate, null, null);
            }
            catch (IOException)
            {
                // File already exists (or transient contention) — inspect current holder
                var existing = ReadLeaseWithBriefRetry(lockPath);
                var checkNow = _utcNow();

                if (existing is not null && !existing.IsExpired(checkNow))
                {
                    return (false, null, existing, $"Batch blocked: {existing.FormatHolderSummary(checkNow)}.");
                }

                if (existing is null && File.Exists(lockPath))
                {
                    // Could be a brand-new file still being flushed by a winner; brief wait before checking age
                    var age = checkNow - File.GetLastWriteTimeUtc(lockPath);
                    if (age < TimeSpan.FromSeconds(30))
                    {
                        return (false, null, null, $"Batch blocked: {resourceType} '{resourceKey}' is currently being locked by another admin.");
                    }
                }

                // Stale/expired lock: atomically move aside so two admins breaking a stale lock cannot both win
                var stalePath = $"{lockPath}.stale.{Guid.NewGuid():N}";
                try
                {
                    File.Move(lockPath, stalePath);
                    try
                    {
                        File.Delete(stalePath);
                    }
                    catch
                    {
                        // Best-effort cleanup of renamed stale file
                    }
                }
                catch (FileNotFoundException)
                {
                    // Another admin already took over or removed the stale lock; retry loop will observe it
                }
                catch (IOException)
                {
                    // Another admin is racing for takeover; loop and check who won
                }
            }
        }

        var finalHolder = ReadLeaseWithBriefRetry(lockPath);
        var finalMsg = finalHolder is not null
            ? $"Batch blocked: {finalHolder.FormatHolderSummary(_utcNow())}."
            : $"Batch blocked: {resourceType} '{resourceKey}' is locked by another admin.";
        return (false, null, finalHolder, finalMsg);
    }

    private bool TryRenewFileLock(LockLease lease, DateTime newExpiryUtc)
    {
        var lockPath = Path.Combine(_lockDirectory, lease.StorageKey);
        var current = ReadLeaseWithBriefRetry(lockPath);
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

        var tempPath = $"{lockPath}.renew.{Guid.NewGuid():N}";
        try
        {
            File.WriteAllText(tempPath, LockKeyHelper.SerializeLease(updated), Encoding.UTF8);
            File.Move(tempPath, lockPath, overwrite: true);
            return true;
        }
        finally
        {
            try
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
            }
            catch
            {
                // Best-effort temp cleanup
            }
        }
    }

    private void ReleaseFileLockIfOwned(LockLease lease)
    {
        var lockPath = Path.Combine(_lockDirectory, lease.StorageKey);
        if (!File.Exists(lockPath))
        {
            return;
        }

        var current = ReadLeaseWithBriefRetry(lockPath);
        if (current is null || !current.LockId.Equals(lease.LockId, StringComparison.Ordinal))
        {
            // Never delete a teammate's lock if ours expired and someone else acquired it
            return;
        }

        try
        {
            File.Delete(lockPath);
        }
        catch (FileNotFoundException)
        {
            // Already gone
        }
    }

    private void RollbackFiles(List<LockLease> acquiredLeases)
    {
        for (var i = acquiredLeases.Count - 1; i >= 0; i--)
        {
            try
            {
                ReleaseFileLockIfOwned(acquiredLeases[i]);
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(FileShareLeaseLockManager), $"Rollback failed for '{acquiredLeases[i].StorageKey}'", ex);
            }
        }
    }

    private static LockLease? ReadLeaseWithBriefRetry(string path)
    {
        for (var i = 0; i < 3; i++)
        {
            try
            {
                if (!File.Exists(path))
                {
                    return null;
                }

                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(fs, Encoding.UTF8);
                var json = reader.ReadToEnd();
                return LockKeyHelper.TryDeserializeLease(json);
            }
            catch (IOException)
            {
                Thread.Sleep(25);
            }
            catch
            {
                return null;
            }
        }

        return null;
    }
}
