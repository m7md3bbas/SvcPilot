using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Holds acquired local + distributed leases, runs a background heartbeat renewal loop while
/// active, and guarantees owner-safe release in reverse acquisition order on DisposeAsync().
/// </summary>
internal sealed class DistributedLeaseHandle : IAsyncDisposable
{
    private readonly IAsyncDisposable _localMutexHandle;
    private readonly List<LockLease> _acquiredLeases;
    private readonly Func<LockLease, DateTime, CancellationToken, Task<bool>> _renewLeaseAsync;
    private readonly Func<LockLease, CancellationToken, Task> _releaseLeaseAsync;
    private readonly TimeSpan _leaseTtl;
    private readonly Func<DateTime> _utcNow;
    private readonly SemaphoreSlim _sync = new(1, 1);
    private readonly CancellationTokenSource _heartbeatCts = new();
    private readonly Task _heartbeatTask;
    private int _disposed;

    public DistributedLeaseHandle(
        IAsyncDisposable localMutexHandle,
        List<LockLease> acquiredLeases,
        TimeSpan leaseTtl,
        Func<LockLease, DateTime, CancellationToken, Task<bool>> renewLeaseAsync,
        Func<LockLease, CancellationToken, Task> releaseLeaseAsync,
        Func<DateTime> utcNow)
    {
        _localMutexHandle = localMutexHandle;
        _acquiredLeases = acquiredLeases;
        _leaseTtl = leaseTtl;
        _renewLeaseAsync = renewLeaseAsync;
        _releaseLeaseAsync = releaseLeaseAsync;
        _utcNow = utcNow;

        var intervalSeconds = Math.Clamp(leaseTtl.TotalSeconds / 3.0, 20.0, 180.0);
        _heartbeatTask = RunHeartbeatLoopAsync(TimeSpan.FromSeconds(intervalSeconds), _heartbeatCts.Token);
    }

    private async Task RunHeartbeatLoopAsync(TimeSpan interval, CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(interval);
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                await _sync.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    if (Volatile.Read(ref _disposed) != 0)
                    {
                        return;
                    }

                    var now = _utcNow();
                    var newExpiry = now.Add(_leaseTtl);

                    // Renew leases in bounded parallel (8-way) so 50-100 server fleets finish heartbeat passes in seconds.
                    using var throttle = new SemaphoreSlim(8);
                    var renewTasks = _acquiredLeases.Select(async lease =>
                    {
                        if (ct.IsCancellationRequested)
                        {
                            return;
                        }

                        // Never try to renew a lease that is already expired or about to expire;
                        // another workstation could legitimately take it over.
                        if (lease.ExpiresUtc <= now.AddSeconds(15))
                        {
                            return;
                        }

                        await throttle.WaitAsync(ct).ConfigureAwait(false);
                        try
                        {
                            using var renewCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                            renewCts.CancelAfter(TimeSpan.FromSeconds(15));
                            if (await _renewLeaseAsync(lease, newExpiry, renewCts.Token).ConfigureAwait(false))
                            {
                                lease.ExpiresUtc = newExpiry;
                            }
                        }
                        catch (OperationCanceledException) when (ct.IsCancellationRequested)
                        {
                            // Shutting down heartbeat loop
                        }
                        catch (Exception ex)
                        {
                            AppDiagnostics.Warn(
                                nameof(DistributedLeaseHandle),
                                $"Heartbeat renewal failed for {lease.ResourceType} '{lease.ResourceKey}' on '{lease.HostLocation}'",
                                ex);
                        }
                        finally
                        {
                            throttle.Release();
                        }
                    }).ToList();

                    await Task.WhenAll(renewTasks).ConfigureAwait(false);
                }
                finally
                {
                    _sync.Release();
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on DisposeAsync
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(DistributedLeaseHandle), "Unexpected error in lock heartbeat loop", ex);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            await _heartbeatCts.CancelAsync().ConfigureAwait(false);
            try
            {
                await _heartbeatTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected
            }

            await _sync.WaitAsync().ConfigureAwait(false);
            try
            {
                // Release server locks in bounded parallel first, then account locks (scales smoothly to 50+ servers)
                var serverLeases = _acquiredLeases
                    .Where(l => !l.ResourceType.Equals("Account", StringComparison.OrdinalIgnoreCase))
                    .Reverse()
                    .ToList();
                var accountLeases = _acquiredLeases
                    .Where(l => l.ResourceType.Equals("Account", StringComparison.OrdinalIgnoreCase))
                    .Reverse()
                    .ToList();

                await ReleaseGroupInParallelAsync(serverLeases).ConfigureAwait(false);
                await ReleaseGroupInParallelAsync(accountLeases).ConfigureAwait(false);
            }
            finally
            {
                _sync.Release();
            }
        }
        finally
        {
            try
            {
                await _localMutexHandle.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(DistributedLeaseHandle), "Error disposing local machine mutex", ex);
            }

            _heartbeatCts.Dispose();
            _sync.Dispose();
        }
    }

    private async Task ReleaseGroupInParallelAsync(List<LockLease> leases)
    {
        if (leases.Count == 0)
        {
            return;
        }

        using var throttle = new SemaphoreSlim(8);
        var tasks = leases.Select(async lease =>
        {
            await throttle.WaitAsync().ConfigureAwait(false);
            try
            {
                using var releaseCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                await _releaseLeaseAsync(lease, releaseCts.Token).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(
                    nameof(DistributedLeaseHandle),
                    $"Best-effort lock release failed for {lease.ResourceType} '{lease.ResourceKey}' on '{lease.HostLocation}' (lease will auto-expire)",
                    ex);
            }
            finally
            {
                throttle.Release();
            }
        }).ToList();

        await Task.WhenAll(tasks).ConfigureAwait(false);
    }
}
