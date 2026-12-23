namespace SvcPilot.Core.Models;

public enum ScheduleAction
{
    None = 0,
    RunScheduledRotation = 1,
    SendEmergencyExpiryAlert = 2,
    SendAccountCriticalAlert = 3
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

    // Schedule: prefers Friday maintenance window when <= 7 days remain (so a mid-week expiry never slips past Friday)
    public DayOfWeek PreferredRotationDay { get; set; } = DayOfWeek.Friday;
    public int RotationWindowStartHour { get; set; } = 2;
    public int RotationWindowEndHour { get; set; } = 5;
    public int RotateOnPreferredDayWhenDaysLeftAtMost { get; set; } = 7;
    public int EmergencyAlertDaysLeftThreshold { get; set; } = 2;
    public int CheckIntervalMinutes { get; set; } = 30;
    public int MinimumHoursBetweenRotations { get; set; } = 24;

    // Execution, Post-Rotation Health Verification & Team Locking
    public int MaxParallelServers { get; set; } = 4;
    public bool RestartAffectedServices { get; set; } = true;
    public int PostRotationVerificationDelaySeconds { get; set; } = 60;
    public bool RetryStoppedAutoServicesAfterVerification { get; set; } = true;
    public TeamLockMode TeamLockMode { get; set; } = TeamLockMode.TargetServerWmi;
    public string TeamLockCoordinatorServer { get; set; } = string.Empty;
    public string TeamLockSharedFolder { get; set; } = string.Empty;
    public int TeamLockTtlMinutes { get; set; } = 10;
    public BatchResilienceOptions Resilience { get; set; } = new();
    public EmailNotificationConfig Email { get; set; } = new();
}

public sealed class AutomationRunState
{
    public DateTime? LastCheckUtc { get; set; }
    public DateTime? LastSuccessfulRotationUtc { get; set; }
    public DateTime? LastAlertSentUtc { get; set; }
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

public sealed class AutomationRunReport
{
    public DateTime StartedAt { get; set; } = DateTime.Now;
    public DateTime CompletedAt { get; set; } = DateTime.Now;
    public AutomationRunStatus Status { get; set; } = AutomationRunStatus.Skipped;
    public string TargetAccount { get; set; } = string.Empty;
    public bool AdPasswordRotated { get; set; }
    public bool VaultUpdatedAfterRotation { get; set; }
    public DateTime? NextPasswordExpiresOn { get; set; }
    public int? DaysUntilPasswordExpires { get; set; }
    public int TotalServersChecked { get; set; }
    public int TotalServicesTargeted { get; set; }
    public int ServicesSucceeded { get; set; }
    public int ServicesSkippedGmsa { get; set; }
    public int ServicesFailed { get; set; }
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
