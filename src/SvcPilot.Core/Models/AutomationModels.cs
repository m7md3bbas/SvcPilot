namespace SvcPilot.Core.Models;

public enum ScheduleAction
{
    None = 0,
    RunScheduledRotation = 1,
    SendEmergencyExpiryAlert = 2,
    SendAccountCriticalAlert = 3,
    SendMissedWindowAlert = 4
}

public enum RotationJobPhase
{
    PendingAdChange = 0,
    PropagatingServices = 1,
    Completed = 2,
    EscalatedIncomplete = 3
}

public enum ServiceJobEntryStatus
{
    Pending = 0,
    Succeeded = 1,
    SkippedGmsa = 2,
    Failed = 3
}

/// <summary>
/// Per-service automation policy controlling credential updates, restarts, health verification,
/// and alert escalation during unattended rotations.
/// </summary>
public enum ServiceAutomationPolicy
{
    /// <summary>
    /// Smart default: Automatic services (Running or Stopped) and any currently Running service
    /// default to <see cref="MustRun"/>; Manual/Disabled Stopped services default to <see cref="PasswordOnly"/>.
    /// </summary>
    Auto = 0,

    /// <summary>
    /// Critical service: update password, restart, verify Running after stabilization,
    /// reconcile automatically on failure, and alert IT.
    /// </summary>
    MustRun = 1,

    /// <summary>
    /// Update credentials silently so the service never triggers an AD lockout if started later,
    /// but never restart/force-start it, never fail post-rotation verification if stopped,
    /// and never trap reconciliation loops.
    /// </summary>
    PasswordOnly = 2,

    /// <summary>
    /// Completely skipped by unattended automation (no credential update, no restart, no alert).
    /// Preflight still flags Excluded Automatic services as a lockout risk.
    /// </summary>
    Excluded = 3
}

/// <summary>
/// Explicit per-service policy override stored in <c>automation.json</c>.
/// Set <see cref="ServerPattern"/> to <c>"*"</c> for a fleet-wide rule matching any server.
/// </summary>
public sealed class ServicePolicyRule
{
    public string ServerPattern { get; set; } = "*";
    public string ServiceName { get; set; } = string.Empty;
    public ServiceAutomationPolicy Policy { get; set; } = ServiceAutomationPolicy.Auto;
    public string? Note { get; set; }
}

/// <summary>
/// Per-category alert deduplication &amp; rate-limit state persisted in <c>last-run.json</c>.
/// </summary>
public sealed class AlertThrottleEntry
{
    public string Fingerprint { get; set; } = string.Empty;
    public DateTime LastSentUtc { get; set; }
    public int SendCount { get; set; }
}

public sealed record ScheduleDecision(ScheduleAction Action, string Reason);

public enum AutomationRunStatus
{
    Skipped = 0,
    Succeeded = 1,
    PartialFailure = 2,
    AbortedBeforeAdChange = 3,
    EmergencyAlertSent = 4,
    CriticalAlertSent = 5,
    Error = 6
}

public sealed class EmailNotificationConfig
{
    public bool Enabled { get; set; }
    public string SmtpHost { get; set; } = string.Empty;
    public int SmtpPort { get; set; } = 587;
    public bool UseStartTls { get; set; } = true;
    public string FromAddress { get; set; } = string.Empty;
    public List<string> ToAddresses { get; set; } = new();
    public string SmtpUsername { get; set; } = string.Empty;

    /// <summary>
    /// Secure default is false (status & error reports only). Set to true only if your IT team
    /// explicitly accepts receiving the rotated password inside internal email notifications.
    /// </summary>
    public bool IncludeNewPasswordInEmail { get; set; } = false;

    public bool AttachAuditCsv { get; set; } = true;
}

/// <summary>
/// Background release check and silent staging settings (evaluated strictly inside SvcPilot.Service.exe —
/// keeps desktop SvcPilot.exe 100% offline with zero outbound HTTP references).
/// Downloads &amp; SHA-256-verifies the installer into <c>C:\ProgramData\SvcPilot\Updates\</c> so SvcPilot.exe
/// displays a clean "Restart to Update" prompt in the sidebar with zero update email spam.
/// </summary>
public sealed class UpdateCheckConfig
{
    public const string DefaultGitHubLatestUrl = "https://api.github.com/repos/m7md3bbas/SvcPilot/releases/latest";

    public bool Enabled { get; set; } = true;
    public bool AutoDownloadInBackground { get; set; } = true;
    public string SourceUrlOrPath { get; set; } = DefaultGitHubLatestUrl;
    public int CheckIntervalHours { get; set; } = 6;
    public bool NotifyByEmail { get; set; } = false;
    public bool IncludePrereleases { get; set; } = false;

    /// <summary>
    /// Pinned Authenticode signer certificate thumbprints (SHA-1 or SHA-256 hex). When any are set,
    /// staged installers must carry a valid signature from one of these publishers.
    /// </summary>
    public List<string> TrustedPublisherThumbprints { get; set; } = new();

    /// <summary>Refuse unsigned or untrusted installers even when no thumbprint is pinned.</summary>
    public bool RequireSignedInstaller { get; set; } = false;
}

public sealed class StagedUpdateRecord
{
    public string Version { get; set; } = string.Empty;
    public string CurrentVersionWhenStaged { get; set; } = string.Empty;
    public string InstallerPath { get; set; } = string.Empty;
    public string InstallerFileName { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;

    /// <summary>SHA-1 thumbprint of the verified signer; empty when signing was not enforced.</summary>
    public string SignerThumbprint { get; set; } = string.Empty;
    public string ReleaseName { get; set; } = string.Empty;
    public string ReleaseUrl { get; set; } = string.Empty;
    public string ReleaseNotesSummary { get; set; } = string.Empty;
    public DateTime StagedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class UpdateCheckState
{
    public DateTime? LastCheckUtc { get; set; }
    public string LastSeenLatestVersion { get; set; } = string.Empty;
    public string LastNotifiedVersion { get; set; } = string.Empty;
    public string LastError { get; set; } = string.Empty;
}

public sealed class ReleaseUpdateInfo
{
    public string CurrentVersion { get; init; } = string.Empty;
    public string LatestVersion { get; init; } = string.Empty;
    public bool IsUpdateAvailable { get; init; }
    public bool IsPrerelease { get; init; }
    public string ReleaseName { get; init; } = string.Empty;
    public string ReleaseUrl { get; init; } = string.Empty;
    public string InstallerFileName { get; init; } = string.Empty;
    public string InstallerDownloadUrl { get; init; } = string.Empty;
    public string ChecksumsUrl { get; init; } = string.Empty;
    public string InstallerSha256 { get; set; } = string.Empty;
    public string ReleaseNotesSummary { get; init; } = string.Empty;
    public DateTime? PublishedAtUtc { get; init; }
    public DateTime CheckedAtUtc { get; init; } = DateTime.UtcNow;
    public string Source { get; init; } = string.Empty;
    public string ErrorMessage { get; init; } = string.Empty;

    public bool Succeeded => string.IsNullOrWhiteSpace(ErrorMessage);
}

public sealed class AutomationConfig
{
    public static string DefaultBaseDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "SvcPilot");

    public bool Enabled { get; set; } = false;
    public bool IsDemoMode { get; set; } = false;
    public string TargetAccount { get; set; } = string.Empty;
    public string ServerInventoryPath { get; set; } = Path.Combine(DefaultBaseDirectory, "servers.json");
    public string VaultFilePath { get; set; } = Path.Combine(DefaultBaseDirectory, "vault.dpapi");
    public string AuditLogDirectory { get; set; } = Path.Combine(DefaultBaseDirectory, "AuditLogs");
    public string StateFilePath { get; set; } = Path.Combine(DefaultBaseDirectory, "last-run.json");
    public string ActiveJobFilePath { get; set; } = Path.Combine(DefaultBaseDirectory, "active-job.json");
    public string JobHistoryFilePath { get; set; } = Path.Combine(DefaultBaseDirectory, "job-history.jsonl");
    public string HealthFilePath { get; set; } = Path.Combine(DefaultBaseDirectory, "health.json");
    public string UpdateStateFilePath { get; set; } = Path.Combine(DefaultBaseDirectory, "update-state.json");

    // Schedule: prefers Friday maintenance window when <= 7 days remain (so a mid-week expiry never slips past Friday)
    public string TimeZoneId { get; set; } = string.Empty;
    public string PreferredDomainController { get; set; } = string.Empty;
    public DayOfWeek PreferredRotationDay { get; set; } = DayOfWeek.Friday;
    public int RotationWindowStartHour { get; set; } = 2;
    public int RotationWindowEndHour { get; set; } = 5;
    public const int MinRotateWhenDaysLeft = 1;
    public const int MaxRotateWhenDaysLeft = 50;

    public int RotateOnPreferredDayWhenDaysLeftAtMost { get; set; } = 7;
    public int EmergencyAlertDaysLeftThreshold { get; set; } = 2;
    public bool NotifyOnMissedWindow { get; set; } = true;
    public int CheckIntervalMinutes { get; set; } = 30;
    public int MinimumHoursBetweenRotations { get; set; } = 24;

    // Execution, Post-Rotation Health Verification, Reconciliation, Anti-Spam & Retention
    public int MaxParallelServers { get; set; } = 4;
    public int MaxReconciliationAttempts { get; set; } = 6;
    public int MaxEscalationEmails { get; set; } = 2;
    public int EscalationReminderCooldownHours { get; set; } = 24;
    public int StaleEscalatedJobBypassHours { get; set; } = 24;
    public int AuditRetentionDays { get; set; } = 90;
    public bool RestartAffectedServices { get; set; } = true;
    public int PostRotationVerificationDelaySeconds { get; set; } = 60;
    public bool RetryStoppedAutoServicesAfterVerification { get; set; } = true;
    public List<ServicePolicyRule> ServicePolicies { get; set; } = new();
    public TeamLockMode TeamLockMode { get; set; } = TeamLockMode.TargetServerWmi;
    public string TeamLockCoordinatorServer { get; set; } = string.Empty;
    public string TeamLockSharedFolder { get; set; } = string.Empty;
    public int TeamLockTtlMinutes { get; set; } = 10;
    public BatchResilienceOptions Resilience { get; set; } = new();
    public EmailNotificationConfig Email { get; set; } = new();
    public UpdateCheckConfig UpdateCheck { get; set; } = new();
}

public sealed class AutomationRunState
{
    public DateTime? LastCheckUtc { get; set; }
    public DateTime? LastSuccessfulRotationUtc { get; set; }
    public DateTime? LastAlertSentUtc { get; set; }
    public Dictionary<string, AlertThrottleEntry> AlertStates { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public string LastStatus { get; set; } = "Never run";
    public string LastSummary { get; set; } = string.Empty;
    public string? LastAuditCsvPath { get; set; }
}

public sealed class ServiceFailureDetail
{
    public string ServerName { get; set; } = string.Empty;
    public string ServerLabel { get; set; } = string.Empty;
    public int Wave { get; set; } = 1;
    public string ServiceName { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string CurrentState { get; set; } = "Unknown";
    public int Attempts { get; set; } = 1;
    public string ErrorMessage { get; set; } = string.Empty;
    public string SuggestedAction { get; set; } = string.Empty;
}

public sealed class ServiceJobEntry
{
    public string ServerName { get; set; } = string.Empty;
    public string ServerLabel { get; set; } = string.Empty;
    public int ExecutionWave { get; set; } = TargetServer.MinWave;
    public string ServiceName { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public ServiceKind ServiceKind { get; set; }
    public string? SqlWmiNamespace { get; set; }
    public string? SqlServiceTypeName { get; set; }
    public string AccountName { get; set; } = string.Empty;
    public string OriginalState { get; set; } = "Unknown";
    public string StartMode { get; set; } = "Unknown";
    public ServiceAutomationPolicy EffectivePolicy { get; set; } = ServiceAutomationPolicy.MustRun;
    public List<string> DependentServices { get; set; } = new();
    public ServiceJobEntryStatus Status { get; set; } = ServiceJobEntryStatus.Pending;
    public int Attempts { get; set; }
    public string LastState { get; set; } = "Unknown";
    public string LastMessage { get; set; } = string.Empty;
    public DateTime UpdatedUtc { get; set; } = DateTime.UtcNow;

    public string UniqueKey => ServiceItem.BuildUniqueKey(ServerName, ServiceName);

    public ServiceItem ToServiceItem() => new()
    {
        ServerName = ServerName,
        ServerLabel = ServerLabel,
        ServerExecutionWave = TargetServer.NormalizeWave(ExecutionWave),
        ServiceName = ServiceName,
        DisplayName = DisplayName,
        AccountName = AccountName,
        State = string.IsNullOrWhiteSpace(LastState) || LastState == "Unknown" ? OriginalState : LastState,
        StartMode = StartMode,
        Kind = ServiceKind,
        SqlWmiNamespace = SqlWmiNamespace,
        SqlServiceTypeName = SqlServiceTypeName,
        DependentServices = [.. DependentServices],
        IsGmsaAccount = Services.AccountMatcher.IsGmsaAccount(AccountName)
    };
}

/// <summary>
/// Durable checkpoint of an in-flight or partially failed rotation job (NEVER stores passwords).
/// Enables crash recovery and automatic reconciliation of only failed/pending servers using
/// the exact same password already stored in the encrypted machine vault.
/// </summary>
public sealed class RotationJobRecord
{
    public string JobId { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public string TargetAccount { get; set; } = string.Empty;
    public RotationJobPhase Phase { get; set; } = RotationJobPhase.PendingAdChange;
    public bool AdPasswordChanged { get; set; }
    public DateTime StartedUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastUpdatedUtc { get; set; } = DateTime.UtcNow;
    public DateTime? CompletedUtc { get; set; }
    public int ReconciliationAttempts { get; set; }
    public DateTime? EscalatedUtc { get; set; }
    public int EscalationEmailsSent { get; set; }
    public DateTime? LastEscalationEmailUtc { get; set; }
    public string? AuditCsvPath { get; set; }
    public List<ServiceJobEntry> Services { get; set; } = new();

    public int PendingOrFailedCount =>
        Services.Count(s => s.Status is ServiceJobEntryStatus.Pending or ServiceJobEntryStatus.Failed);

    public int SucceededCount =>
        Services.Count(s => s.Status == ServiceJobEntryStatus.Succeeded);
}

public sealed class WorkerHealthSnapshot
{
    public DateTime UpdatedUtc { get; set; } = DateTime.UtcNow;
    public DateTime StartedUtc { get; set; } = DateTime.UtcNow;
    public string ServiceVersion { get; set; } = string.Empty;
    public string MachineName { get; set; } = Environment.MachineName;
    public bool AutomationEnabled { get; set; }
    public string TargetAccount { get; set; } = string.Empty;
    public string LastStatus { get; set; } = "Starting";
    public string LastSummary { get; set; } = string.Empty;
    public DateTime? LastCycleCompletedUtc { get; set; }
    public DateTime? NextCheckUtc { get; set; }
    public bool HasIncompleteJob { get; set; }
    public string? ActiveJobId { get; set; }
    public int ActiveJobRemainingServices { get; set; }
    public bool VaultReadable { get; set; }
    public int ConsecutiveErrors { get; set; }
}

public sealed class AutomationRunReport
{
    public string JobId { get; set; } = string.Empty;
    public DateTime StartedAt { get; set; } = DateTime.Now;
    public DateTime CompletedAt { get; set; } = DateTime.Now;
    public AutomationRunStatus Status { get; set; } = AutomationRunStatus.Skipped;
    public string TargetAccount { get; set; } = string.Empty;
    public bool AdPasswordRotated { get; set; }
    public bool WasReconciliationResume { get; set; }
    public int ReconciliationAttempt { get; set; }
    public int RemainingIncompleteCount { get; set; }
    public bool VaultUpdatedAfterRotation { get; set; }
    public DateTime? NextPasswordExpiresOn { get; set; }
    public int? DaysUntilPasswordExpires { get; set; }
    public int TotalServersChecked { get; set; }
    public int TotalServicesTargeted { get; set; }
    public int ServicesSucceeded { get; set; }
    public int ServicesSkippedGmsa { get; set; }
    public int ServicesExcludedByPolicy { get; set; }
    public int ServicesPasswordOnly { get; set; }
    public int ServicesFailed { get; set; }
    public bool EscalationFinalNotice { get; set; }
    public bool AlertSuppressedByThrottle { get; set; }
    public List<string> PolicyWarnings { get; set; } = new();
    public int ServicesRecoveredOnPostCheck { get; set; }
    public int WavesExecuted { get; set; }
    public int TotalRetries { get; set; }
    public bool CircuitBreakerTripped { get; set; }
    public string CircuitBreakerReason { get; set; } = string.Empty;
    public bool PostVerificationPerformed { get; set; }
    public bool PostVerificationPassed { get; set; }
    public string Summary { get; set; } = string.Empty;
    public string? AuditCsvPath { get; set; }
    public bool NotificationSent { get; set; }
    public string NotificationStatus { get; set; } = string.Empty;
    public List<ServiceFailureDetail> Failures { get; set; } = new();
}
