using System.Diagnostics;
using System.Runtime.Versioning;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Service;

/// <summary>
/// Writes structured security and operational audit records to the Windows Application Event Log
/// so IT monitoring tools (SCOM, SIEM, Event Forwarding) can alert on rotations, circuit breakers,
/// incomplete jobs, and privileged password reveals.
/// Never logs passwords. Best-effort when running non-elevated.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class WindowsEventAudit
{
    public const string DefaultSource = "SvcPilotService";
    private const string LogName = "Application";

    public const int EventServiceLifecycle = 1000;
    public const int EventRotationSucceeded = 1010;
    public const int EventReconciliationSucceeded = 1011;
    public const int EventJobDismissed = 1012;
    public const int EventUpdateAvailable = 1020;
    public const int EventUpdateStaged = 1021;
    public const int EventPartialFailure = 2001;
    public const int EventCircuitBreakerTripped = 2002;
    public const int EventRotationAbortedOrAlert = 2003;
    public const int EventUnhandledError = 3001;
    public const int EventVaultPasswordRevealed = 4001;
    public const int EventPasswordEmailedAudit = 4002;

    private static readonly object Sync = new();
    private static string _sourceName = DefaultSource;
    private static bool _sourceReady;

    public static void ConfigureSource(string? serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName))
        {
            return;
        }

        lock (Sync)
        {
            _sourceName = serviceName.Trim();
            _sourceReady = false;
        }
    }

    public static void WriteCycleReport(AutomationRunReport report)
    {
        if (report.Status == AutomationRunStatus.Skipped)
        {
            return;
        }

        var eventId = report.Status switch
        {
            AutomationRunStatus.Succeeded => report.WasReconciliationResume ? EventReconciliationSucceeded : EventRotationSucceeded,
            AutomationRunStatus.PartialFailure => EventPartialFailure,
            AutomationRunStatus.AbortedBeforeAdChange or AutomationRunStatus.EmergencyAlertSent or AutomationRunStatus.CriticalAlertSent => EventRotationAbortedOrAlert,
            _ => EventUnhandledError
        };

        var level = report.Status switch
        {
            AutomationRunStatus.Succeeded => EventLogEntryType.Information,
            AutomationRunStatus.Error or AutomationRunStatus.CriticalAlertSent => EventLogEntryType.Error,
            _ => EventLogEntryType.Warning
        };

        var message =
            $"Account: {report.TargetAccount}\n" +
            $"JobId: {(string.IsNullOrWhiteSpace(report.JobId) ? "(none)" : report.JobId)}\n" +
            $"Status: {report.Status} (Reconcile={report.WasReconciliationResume}, Attempt={report.ReconciliationAttempt})\n" +
            $"Services: {report.ServicesSucceeded} succeeded, {report.ServicesFailed} failed, {report.RemainingIncompleteCount} remaining\n" +
            $"Summary: {report.Summary}";

        Write(eventId, level, message);

        if (report.CircuitBreakerTripped && !string.IsNullOrWhiteSpace(report.CircuitBreakerReason))
        {
            Write(EventCircuitBreakerTripped, EventLogEntryType.Warning,
                $"Circuit Breaker tripped for '{report.TargetAccount}' (JobId={report.JobId}): {report.CircuitBreakerReason}");
        }
    }

    public static void WriteVaultReveal(string account, string invokedBy, string vaultPath) =>
        Write(
            EventVaultPasswordRevealed,
            EventLogEntryType.Warning,
            $"[SECURITY AUDIT] Vaulted AD password for '{account}' was revealed via --reveal-ad-password by '{invokedBy}' on '{Environment.MachineName}' (Vault: {vaultPath}).");

    public static void WriteJobDismissed(string jobId, string account, string dismissedBy, string reason, int excludedCount) =>
        Write(
            EventJobDismissed,
            EventLogEntryType.Warning,
            $"[AUDIT] Incomplete rotation job '{jobId}' for '{account}' was dismissed by '{dismissedBy}' on '{Environment.MachineName}' (ExcludedFailed={excludedCount}). Reason: {reason}");

    public static void WritePasswordEmailedAudit(string account, int recipientCount, string smtpHost) =>
        Write(
            EventPasswordEmailedAudit,
            EventLogEntryType.Information,
            $"[SECURITY AUDIT] Rotated password for '{account}' was included in email notification to {recipientCount} recipient(s) via '{smtpHost}' (IncludeNewPasswordInEmail=true).");

    public static void WriteUpdateAvailable(ReleaseUpdateInfo info) =>
        Write(
            EventUpdateAvailable,
            EventLogEntryType.Information,
            $"New SvcPilot release v{info.LatestVersion} is available (installed: v{info.CurrentVersion}).\n" +
            $"Release URL: {info.ReleaseUrl}\n" +
            $"Installer SHA-256: {(string.IsNullOrWhiteSpace(info.InstallerSha256) ? "(not provided)" : info.InstallerSha256)}\n" +
            "Upgrade safely using scripts\\Update-SvcPilotRemote.ps1 after reviewing the release.");

    public static void WriteUpdateStaged(StagedUpdateRecord record) =>
        Write(
            EventUpdateStaged,
            EventLogEntryType.Information,
            $"SvcPilot v{record.Version} downloaded and SHA-256 verified ({record.Sha256}).\n" +
            $"Staged Installer: {record.InstallerPath}\n" +
            "Open SvcPilot and click 'Restart to Update' to apply silently.");

    public static void WriteError(string context, Exception ex) =>
        Write(EventUnhandledError, EventLogEntryType.Error, $"{context}\n{ex.GetType().Name}: {ex.Message}");

    public static void WriteInfo(int eventId, string message) =>
        Write(eventId, EventLogEntryType.Information, message);

    private static void Write(int eventId, EventLogEntryType entryType, string message)
    {
        try
        {
            string source;
            lock (Sync)
            {
                source = _sourceName;
                if (!_sourceReady)
                {
                    if (!EventLog.SourceExists(source))
                    {
                        EventLog.CreateEventSource(source, LogName);
                    }

                    _sourceReady = true;
                }
            }

            EventLog.WriteEntry(source, message, entryType, eventId);
        }
        catch (Exception ex)
        {
            // Non-elevated dev/test runs cannot create EventLog sources; never crash the service.
            AppDiagnostics.Warn(nameof(WindowsEventAudit), $"Could not write Windows Event Log ID {eventId}", ex);
        }
    }
}
