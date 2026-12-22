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
    public bool DryRun { get; init; }
    public bool RestartAffectedServices { get; init; }
    public bool CanaryFirstServerOnly { get; init; }
    public BatchResilienceOptions Resilience { get; init; } = new();

    /// <summary>
    /// Optional crash-safety callback invoked immediately after Active Directory accepts
    /// the new password (before services begin updating), allowing callers such as the VM
    /// automation service to persist the rotated password into encrypted storage right away.
    /// </summary>
    public Action<ReadOnlyMemory<char>>? OnAdPasswordChanged { get; init; }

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
