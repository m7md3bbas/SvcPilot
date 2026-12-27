namespace SvcPilot.Core.Models;

/// <summary>
/// Holds batch credential update parameters. Implements IDisposable to zero out
/// the in-memory password buffer immediately after execution.
/// </summary>
public sealed class BatchUpdateRequest : IDisposable
{
    private bool _disposed;

    public IReadOnlyList<ServiceItem> SelectedServices { get; init; } = Array.Empty<ServiceItem>();

    /// <summary>
    /// Optional explicit account name (DOMAIN\user). When empty, each service preserves
    /// its existing Log On account while updating its password.
    /// </summary>
    public string? TargetAccountOverride { get; init; }

    /// <summary>
    /// In-memory new password buffer. Cleared on Dispose(). Never written to disk or logs.
    /// </summary>
    public char[] PasswordChars { get; init; } = Array.Empty<char>();

    /// <summary>
    /// Optional in-memory current (old) password buffer when rotating AD first.
    /// Cleared on Dispose(). Never written to disk or logs.
    /// </summary>
    public char[] CurrentPasswordChars { get; init; } = Array.Empty<char>();

    /// <summary>
    /// Optional explicit remote admin credentials ("Connect As") used for remote WMI & AD calls.
    /// Does NOT own/clear this reference — the session owner clears it on Clear()/exit.
    /// </summary>
    public RemoteCredentialSession? RemoteSession { get; init; }

    public bool ChangeAdPasswordFirst { get; init; }
    public bool ValidateWithAdFirst { get; init; } = true;
    public bool SkipPreFlightReachabilityCheck { get; init; }
    public bool DryRun { get; init; }
    public bool RestartAffectedServices { get; init; }

    /// <summary>
    /// Optional case-insensitive set of <see cref="ServiceItem.UniqueKey"/> entries
    /// (<c>Server|ServiceName</c>) that must update credentials WITHOUT restarting,
    /// even when <see cref="RestartAffectedServices"/> is true (used for <c>PasswordOnly</c> policy).
    /// </summary>
    public IReadOnlySet<string>? NoRestartServiceKeys { get; init; }

    public bool CanaryFirstServerOnly { get; init; }
    public BatchResilienceOptions Resilience { get; init; } = new();

    /// <summary>
    /// Optional write-ahead persistence hook invoked strictly BEFORE Active Directory is asked
    /// to change the password. If this callback throws, Stage 3 is aborted and Active Directory
    /// is never touched — guaranteeing a crash or disk failure can never strand a rotated password
    /// only in RAM.
    /// </summary>
    public Action<ReadOnlyMemory<char>>? OnBeforeAdPasswordChange { get; init; }

    /// <summary>
    /// Optional crash-safety callback invoked immediately after Active Directory accepts
    /// the new password (before services begin updating), allowing callers such as the VM
    /// automation service to promote the pending secret and checkpoint the active job right away.
    /// </summary>
    public Action<ReadOnlyMemory<char>>? OnAdPasswordChanged { get; init; }

    /// <summary>
    /// Optional incremental progress callback invoked after each server finishes updating in Stage 4,
    /// allowing durable per-server job state persistence for partial-failure / crash reconciliation.
    /// </summary>
    public Action<string, IReadOnlyList<ServiceUpdateOutcome>>? OnServerCompleted { get; init; }

    public string InitiatedBy { get; init; } =
        $"{Environment.UserDomainName}\\{Environment.UserName}";

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        if (PasswordChars.Length > 0)
        {
            Array.Clear(PasswordChars, 0, PasswordChars.Length);
        }

        if (CurrentPasswordChars.Length > 0)
        {
            Array.Clear(CurrentPasswordChars, 0, CurrentPasswordChars.Length);
        }

        _disposed = true;
    }
}

/// <summary>
/// Optional per-service coordination context passed from <see cref="Services.BatchOrchestrator"/>
/// to <see cref="Services.IServiceCredentialUpdater"/> so restarting a parent service
/// (e.g., MSSQLSERVER) stops running dependents cleanly without prematurely starting sibling
/// dependents (e.g., SQLSERVERAGENT) that still hold the old password and are queued next in the batch.
/// </summary>
public sealed class ServiceRestartContext
{
    /// <summary>
    /// Sibling service names queued later on the same server in the current batch.
    /// If any are currently running dependents of the service being restarted, stop them cleanly
    /// and defer starting them until the batch updates their own credentials.
    /// </summary>
    public IReadOnlySet<string>? DeferredDependentServices { get; init; }

    /// <summary>
    /// Invoked with the service name of each deferred dependent that was actively Running
    /// when stopped by the parent restart, so the orchestrator remembers to start it after
    /// updating its credentials.
    /// </summary>
    public Action<string>? OnDeferredDependentStopped { get; init; }

    /// <summary>
    /// True when this service was actively Running at the start of the batch and was temporarily
    /// stopped by an upstream parent service earlier in this batch, so it must be started after
    /// its credential update even though its live state is currently Stopped.
    /// </summary>
    public bool WasStoppedByBatchParent { get; init; }
}

public sealed class ServiceUpdateOutcome
{
    public DateTime Timestamp { get; set; } = DateTime.Now;
    public string ServerName { get; set; } = string.Empty;
    public string ServiceName { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public ServiceKind ServiceKind { get; set; }
    public string AccountUsed { get; set; } = string.Empty;
    public string UpdateMethod { get; set; } = string.Empty;
    public string BeforeState { get; set; } = "Unknown";
    public string AfterState { get; set; } = "Unknown";
    public bool WasDryRun { get; set; }
    public bool RestartRequested { get; set; }
    public int ExecutionWave { get; set; } = TargetServer.MinWave;
    public int Attempts { get; set; } = 1;
    public bool Success { get; set; }
    public bool Skipped { get; set; }
    public bool CircuitBreakerHalted { get; set; }
    public string Message { get; set; } = string.Empty;

    public bool HasStateRegression =>
        BeforeState.Equals("Running", StringComparison.OrdinalIgnoreCase) &&
        !AfterState.Equals("Running", StringComparison.OrdinalIgnoreCase);
}

public sealed class BatchUpdateReport
{
    public DateTime StartedAt { get; set; } = DateTime.Now;
    public DateTime CompletedAt { get; set; } = DateTime.Now;
    public string InitiatedBy { get; set; } = string.Empty;
    public bool WasDryRun { get; set; }
    public bool AdValidationPerformed { get; set; }
    public bool AdValidationPassed { get; set; } = true;
    public string AdValidationMessage { get; set; } = string.Empty;
    public bool PreFlightReachabilityChecked { get; set; }
    public bool PreFlightReachabilityPassed { get; set; } = true;
    public bool AdPasswordChangePerformed { get; set; }
    public bool AdPasswordChangeSucceeded { get; set; }
    public string AdPasswordChangeMessage { get; set; } = string.Empty;
    public bool LockBlocked { get; set; }
    public string LockStatusMessage { get; set; } = string.Empty;
    public bool CircuitBreakerTripped { get; set; }
    public string CircuitBreakerReason { get; set; } = string.Empty;
    public int WavesExecuted { get; set; }
    public string? CanaryServerApplied { get; set; }
    public List<ServiceUpdateOutcome> Outcomes { get; set; } = new();

    public int TotalTargeted => Outcomes.Count;
    public int SucceededCount => Outcomes.Count(o => o.Success);
    public int SkippedCount => Outcomes.Count(o => o.Skipped);
    public int FailedCount => Outcomes.Count(o => !o.Success && !o.Skipped);
    public int CircuitBreakerHaltedCount => Outcomes.Count(o => o.CircuitBreakerHalted);
    public int TotalRetryCount => Outcomes.Sum(o => Math.Max(0, o.Attempts - 1));
    public int RegressionCount => Outcomes.Count(o => o.HasStateRegression);
}
