namespace SvcPilot.Core.Services;

/// <summary>
/// Enforces single-instance execution per Windows user session (Local\ namespace)
/// and lets a second launch signal the running instance to restore and focus its window.
/// Uses a dedicated mutex owner thread to eliminate .NET Mutex thread-affinity errors
/// across async continuations and unit tests, and handles AbandonedMutexException after crashes.
/// </summary>
public sealed class SingleInstanceGuard : IDisposable
{
    public const string DefaultBaseName = "SvcPilot.SingleInstance";

    private readonly string _mutexName;
    private readonly string _eventName;
    private readonly ManualResetEventSlim _releaseSignal = new(false);
    private readonly ManualResetEventSlim _released = new(false);
    private readonly CancellationTokenSource _listenerCts = new();
    private EventWaitHandle? _activationEvent;
    private Thread? _listenerThread;
    private int _disposed;

    private SingleInstanceGuard(string mutexName, string eventName)
    {
        _mutexName = mutexName;
        _eventName = eventName;
    }

    public event Action? ActivationRequested;

    /// <summary>
    /// Attempts to claim single-instance ownership for the current Windows user session.
    /// If another instance is already running, signals it to come to the foreground and returns false.
    /// </summary>
    public static SingleInstanceResult TryAcquire(
        string baseName = DefaultBaseName,
        TimeSpan? waitForHandover = null)
    {
        var normalizedBase = string.IsNullOrWhiteSpace(baseName) ? DefaultBaseName : baseName.Trim();
        var mutexName = normalizedBase.StartsWith(@"Local\", StringComparison.OrdinalIgnoreCase) ||
                        normalizedBase.StartsWith(@"Global\", StringComparison.OrdinalIgnoreCase)
            ? $"{normalizedBase}.Mutex"
            : $@"Local\{normalizedBase}.Mutex";

        var eventName = normalizedBase.StartsWith(@"Local\", StringComparison.OrdinalIgnoreCase) ||
                        normalizedBase.StartsWith(@"Global\", StringComparison.OrdinalIgnoreCase)
            ? $"{normalizedBase}.Activate"
            : $@"Local\{normalizedBase}.Activate";

        var guard = new SingleInstanceGuard(mutexName, eventName);
        var waitTimeout = waitForHandover is { TotalMilliseconds: > 0 } w ? w : TimeSpan.Zero;

        var ready = new ManualResetEventSlim(false);
        var acquired = false;
        var blockedByElevatedInstance = false;

        var ownerThread = new Thread(() =>
        {
            Mutex? mutex = null;
            try
            {
                mutex = new Mutex(initiallyOwned: false, name: mutexName);
                try
                {
                    acquired = mutex.WaitOne(waitTimeout);
                }
                catch (AbandonedMutexException)
                {
                    // Previous instance terminated unexpectedly; cleanly assume ownership.
                    acquired = true;
                }

                ready.Set();

                if (acquired)
                {
                    guard._releaseSignal.Wait();
                }
            }
            catch (UnauthorizedAccessException)
            {
                // An elevated (Administrator) instance in this session owns the mutex.
                blockedByElevatedInstance = true;
                ready.Set();
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(SingleInstanceGuard), "Error checking single-instance mutex", ex);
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
                        AppDiagnostics.Warn(nameof(SingleInstanceGuard), "Error releasing single-instance mutex", ex);
                    }
                }

                mutex?.Dispose();
                guard._released.Set();
            }
        })
        {
            IsBackground = true,
            Name = "SvcPilot.SingleInstanceMutexOwner"
        };

        ownerThread.Start();
        ready.Wait(waitTimeout + TimeSpan.FromSeconds(5));
        ready.Dispose();

        if (!acquired)
        {
            guard._releaseSignal.Set();
            guard._released.Wait(TimeSpan.FromSeconds(2));
            guard.DisposeInternalHandles();

            var signaled = TrySignalRunningInstance(eventName);
            return new SingleInstanceResult(
                IsPrimaryInstance: false,
                Guard: null,
                SignaledExistingInstance: signaled,
                ExistingInstanceIsElevated: blockedByElevatedInstance);
        }

        guard.StartActivationListener();
        return new SingleInstanceResult(
            IsPrimaryInstance: true,
            Guard: guard,
            SignaledExistingInstance: false,
            ExistingInstanceIsElevated: false);
    }

    private void StartActivationListener()
    {
        try
        {
            _activationEvent = new EventWaitHandle(
                initialState: false,
                mode: EventResetMode.AutoReset,
                name: _eventName);

            _listenerThread = new Thread(() =>
            {
                var handles = new WaitHandle[] { _activationEvent, _listenerCts.Token.WaitHandle };
                try
                {
                    while (!_listenerCts.IsCancellationRequested)
                    {
                        var signaledIndex = WaitHandle.WaitAny(handles);
                        if (signaledIndex == 0 && !_listenerCts.IsCancellationRequested)
                        {
                            try
                            {
                                ActivationRequested?.Invoke();
                            }
                            catch (Exception ex)
                            {
                                AppDiagnostics.Warn(nameof(SingleInstanceGuard), "ActivationRequested callback failed", ex);
                            }
                        }
                        else
                        {
                            break;
                        }
                    }
                }
                catch (ObjectDisposedException)
                {
                    // Expected during shutdown
                }
                catch (Exception ex)
                {
                    AppDiagnostics.Warn(nameof(SingleInstanceGuard), "Single-instance activation listener exited with error", ex);
                }
            })
            {
                IsBackground = true,
                Name = "SvcPilot.SingleInstanceListener"
            };

            _listenerThread.Start();
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(SingleInstanceGuard), "Could not start single-instance activation listener", ex);
        }
    }

    private static bool TrySignalRunningInstance(string eventName)
    {
        try
        {
            using var existingEvent = EventWaitHandle.OpenExisting(eventName);
            return existingEvent.Set();
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            _listenerCts.Cancel();
            _listenerThread?.Join(TimeSpan.FromSeconds(1));
            _releaseSignal.Set();
            _released.Wait(TimeSpan.FromSeconds(3));
        }
        finally
        {
            DisposeInternalHandles();
        }
    }

    private void DisposeInternalHandles()
    {
        _activationEvent?.Dispose();
        _activationEvent = null;
        _listenerCts.Dispose();
        _releaseSignal.Dispose();
        _released.Dispose();
    }
}

public sealed record SingleInstanceResult(
    bool IsPrimaryInstance,
    SingleInstanceGuard? Guard,
    bool SignaledExistingInstance,
    bool ExistingInstanceIsElevated);
