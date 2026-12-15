using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Always-on Layer 1 machine-wide named mutex lock that prevents two SvcPilot windows on
/// the same workstation from running overlapping batch credential updates.
/// Uses a dedicated owner thread so acquire and release always run on the same OS thread,
/// eliminating .NET Mutex thread-affinity errors across async/await continuations.
/// </summary>
public sealed class LocalMutexLockManager : IBatchLockManager
{
    public const string DefaultMutexBaseName = "SvcPilot.BatchExecutionLock";

    private readonly string _mutexBaseName;

    public LocalMutexLockManager(string mutexBaseName = DefaultMutexBaseName)
    {
        _mutexBaseName = string.IsNullOrWhiteSpace(mutexBaseName)
            ? DefaultMutexBaseName
            : mutexBaseName.Trim();
    }

    public string ProviderName => "Local Machine Lock";

    public Task<LockAcquireResult> AcquireAsync(
        BatchLockScope scope,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!TryAcquireLocalMutex(_mutexBaseName, out var handle, out var error))
        {
            return Task.FromResult(LockAcquireResult.Blocked(
                error ?? "Another SvcPilot batch credential update is already running on this workstation. Wait for it to finish before starting a second batch."));
        }

        return Task.FromResult(LockAcquireResult.Success(
            handle!,
            "Acquired local machine execution lock."));
    }

    public Task<LockInspectionResult> InspectLocksAsync(
        IReadOnlyList<string> servers,
        IReadOnlyList<string> accounts,
        RemoteCredentialSession? remoteSession = null,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(new LockInspectionResult());

    public Task<(bool Success, string Message)> ForceUnlockAsync(
        LockLease lease,
        RemoteCredentialSession? remoteSession = null,
        CancellationToken cancellationToken = default) =>
        Task.FromResult((false, "Local machine locks automatically release when the running batch or window exits."));

    internal static bool TryAcquireLocalMutex(
        string mutexBaseName,
        out IAsyncDisposable? leaseHandle,
        out string? failureMessage)
    {
        leaseHandle = null;
        failureMessage = null;

        var ready = new ManualResetEventSlim(false);
        var releaseSignal = new ManualResetEventSlim(false);
        var released = new ManualResetEventSlim(false);
        var acquired = false;
        string? threadError = null;

        var ownerThread = new Thread(() =>
        {
            Mutex? mutex = null;
            try
            {
                mutex = CreateOrOpenMutex(mutexBaseName);
                try
                {
                    acquired = mutex.WaitOne(0);
                }
                catch (AbandonedMutexException)
                {
                    // Previous SvcPilot process terminated unexpectedly while holding the mutex; we now own it.
                    acquired = true;
                }

                ready.Set();

                if (acquired)
                {
                    releaseSignal.Wait();
                }
            }
            catch (Exception ex)
            {
                threadError = $"Could not acquire local machine mutex: {ex.Message}";
                ready.Set();
            }
            finally
            {
                if (acquired && mutex is not null)
                {
                    try
                    {
                        mutex.ReleaseMutex();
                    }
                    catch (Exception ex)
                    {
                        AppDiagnostics.Warn(nameof(LocalMutexLockManager), "Failed releasing local machine mutex", ex);
                    }
                }

                mutex?.Dispose();
                released.Set();
            }
        })
        {
            IsBackground = true,
            Name = "SvcPilot.LocalMutexOwner"
        };

        ownerThread.Start();
        ready.Wait(TimeSpan.FromSeconds(5));

        if (!acquired)
        {
            releaseSignal.Set();
            released.Wait(TimeSpan.FromSeconds(2));
            ready.Dispose();
            releaseSignal.Dispose();
            released.Dispose();

            failureMessage = threadError ??
                "Another SvcPilot batch credential update is already running on this workstation. Wait for it to finish before starting a second batch.";
            return false;
        }

        leaseHandle = new OwnedMutexHandle(releaseSignal, released, ready);
        return true;
    }

    private static Mutex CreateOrOpenMutex(string baseName)
    {
        if (baseName.StartsWith(@"Global\", StringComparison.OrdinalIgnoreCase) ||
            baseName.StartsWith(@"Local\", StringComparison.OrdinalIgnoreCase))
        {
            return new Mutex(initiallyOwned: false, name: baseName);
        }

        try
        {
            return new Mutex(initiallyOwned: false, name: $@"Global\{baseName}");
        }
        catch (UnauthorizedAccessException)
        {
            // Non-elevated session accessing an elevated session's Global mutex: fall back cleanly to Local\.
            return new Mutex(initiallyOwned: false, name: $@"Local\{baseName}");
        }
    }

    private sealed class OwnedMutexHandle : IAsyncDisposable, IDisposable
    {
        private readonly ManualResetEventSlim _releaseSignal;
        private readonly ManualResetEventSlim _released;
        private readonly ManualResetEventSlim _ready;
        private int _disposed;

        public OwnedMutexHandle(
            ManualResetEventSlim releaseSignal,
            ManualResetEventSlim released,
            ManualResetEventSlim ready)
        {
            _releaseSignal = releaseSignal;
            _released = released;
            _ready = ready;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            try
            {
                _releaseSignal.Set();
                _released.Wait(TimeSpan.FromSeconds(3));
            }
            finally
            {
                _releaseSignal.Dispose();
                _released.Dispose();
                _ready.Dispose();
            }
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
