using System.Text.Json;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Executes a single unattended automation check, crash recovery, partial-failure reconciliation,
/// or fresh scheduled rotation cycle:
/// 0. Checks for an incomplete active job (<c>active-job.json</c>) from a prior partial failure or crash:
///    - If crashed mid-AD-change (<c>PendingAdChange</c>), reconciles <c>ad_account_pending</c> vs AD.
///    - If propagating (<c>PropagatingServices</c>), resumes ONLY failed/pending services using the exact
///      same vaulted password — NEVER generating a second password or re-rotating AD.
/// 1. Checks AD health & evaluates time-zone-aware schedule / emergency expiry / missed-window rules.
/// 2. Scans all enabled servers in parallel (aborts before touching AD if any server is unreachable).
/// 3. Stages a fresh 20-char Strong password in <c>ad_account_pending</c> BEFORE touching AD (write-ahead),
///    rotates AD, promotes secret to <c>ad_account</c>, checkpoints each server incrementally,
///    and verifies services after stabilization.
/// 4. Exports audit CSV, appends structured <c>job-history.jsonl</c>, sends Outlook/SMTP report,
///    and persists <c>last-run.json</c> atomically.
/// </summary>
public sealed class AutomationCycleRunner
{
    private const int MaxParallelScans = 6;
    private const int IncompleteEscalationCooldownHours = 6;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    private readonly IServiceScanner _scanner;
    private readonly IServiceCredentialUpdater _updater;
    private readonly IActiveDirectoryService _adService;
    private readonly IMachineVaultStore _vault;
    private readonly IAutomationNotifier? _notifier;
    private readonly IBatchLockManager? _lockManagerOverride;
    private readonly Func<DateTime> _nowLocalProvider;

    public AutomationCycleRunner(
        IServiceScanner scanner,
        IServiceCredentialUpdater updater,
        IActiveDirectoryService adService,
        IMachineVaultStore vault,
        IAutomationNotifier? notifier = null,
        IBatchLockManager? lockManagerOverride = null,
        Func<DateTime>? nowLocalProvider = null)
    {
        _scanner = scanner;
        _updater = updater;
        _adService = adService;
        _vault = vault;
        _notifier = notifier;
        _lockManagerOverride = lockManagerOverride;
        _nowLocalProvider = nowLocalProvider ?? (() => DateTime.Now);
    }

    public async Task<AutomationRunReport> ExecuteCycleAsync(
        AutomationConfig config,
        bool forceRotateNow = false,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var nowLocal = _nowLocalProvider();
        var state = LoadState(config.StateFilePath);
        state.LastCheckUtc = nowLocal.ToUniversalTime();

        var activeJobPath = ResolveCompanionPath(config.ActiveJobFilePath, "active-job.json", config.StateFilePath);
        var historyPath = ResolveCompanionPath(config.JobHistoryFilePath, "job-history.jsonl", config.StateFilePath);

        var report = new AutomationRunReport
        {
            StartedAt = nowLocal,
            TargetAccount = config.TargetAccount?.Trim() ?? string.Empty
        };

        if (string.IsNullOrWhiteSpace(report.TargetAccount))
        {
            report.Status = AutomationRunStatus.Error;
            report.Summary = "Automation config error: TargetAccount is empty in automation.json.";
            report.CompletedAt = _nowLocalProvider();
            SaveState(config.StateFilePath, state, report);
            return report;
        }

        // Phase 0: Check for an incomplete rotation job (crash recovery or partial-failure reconciliation)
        var existingJob = RotationJobStore.LoadActiveJob(activeJobPath);
        if (existingJob is not null &&
            AccountMatcher.Matches(existingJob.TargetAccount, report.TargetAccount) &&
            existingJob.Phase != RotationJobPhase.Completed)
        {
            var recovered = await TryRecoverOrReconcileExistingJobAsync(
                config,
                existingJob,
                activeJobPath,
                historyPath,
                state,
                forceRotateNow,
                progress,
                cancellationToken);

            if (recovered is not null)
            {
                return recovered;
            }
        }

        using var remoteSession = BuildRemoteSession(config, out var currentAdPasswordChars);
        try
        {
            var dirUser = remoteSession.HasCredentials ? remoteSession.Username : null;
            var dirPwd = remoteSession.HasCredentials ? remoteSession.Password : ReadOnlyMemory<char>.Empty;

            progress?.Report($"Checking Active Directory health for '{report.TargetAccount}'...");
            var adHealth = await _adService.GetAccountHealthAsync(
                report.TargetAccount,
                dirUser,
                dirPwd,
                cancellationToken);

            report.NextPasswordExpiresOn = adHealth.PasswordExpiresOn;
            report.DaysUntilPasswordExpires = adHealth.DaysUntilPasswordExpires;

            ScheduleDecision decision = forceRotateNow
                ? new ScheduleDecision(ScheduleAction.RunScheduledRotation, "Manual --force-rotate requested.")
                : RotationScheduleEvaluator.Evaluate(config, adHealth, state, nowLocal);

            progress?.Report($"Schedule evaluation: {decision.Action} — {decision.Reason}");

            if (decision.Action == ScheduleAction.None)
            {
                report.Status = AutomationRunStatus.Skipped;
                report.Summary = decision.Reason;
                report.CompletedAt = _nowLocalProvider();
                SaveState(config.StateFilePath, state, report);
                return report;
            }

            if (decision.Action is ScheduleAction.SendEmergencyExpiryAlert
                or ScheduleAction.SendAccountCriticalAlert
                or ScheduleAction.SendMissedWindowAlert)
            {
                report.Status = decision.Action == ScheduleAction.SendAccountCriticalAlert
                    ? AutomationRunStatus.CriticalAlertSent
                    : AutomationRunStatus.EmergencyAlertSent;
                report.Summary = decision.Reason;
                report.CompletedAt = _nowLocalProvider();
                await TryNotifyAsync(config, report, ReadOnlyMemory<char>.Empty, progress, cancellationToken);
                state.LastAlertSentUtc = _nowLocalProvider().ToUniversalTime();
                SaveState(config.StateFilePath, state, report);
                return report;
            }

            // Decision == RunScheduledRotation
            if (currentAdPasswordChars.Length == 0)
            {
                report.Status = AutomationRunStatus.AbortedBeforeAdChange;
                report.Summary =
                    $"Aborted before AD change: current password for '{report.TargetAccount}' is not configured in machine vault. " +
                    "Run 'SvcPilot.Service.exe --set-ad-password' as Administrator on the VM first.";
                report.CompletedAt = _nowLocalProvider();
                await TryNotifyAsync(config, report, ReadOnlyMemory<char>.Empty, progress, cancellationToken);
                state.LastAlertSentUtc = _nowLocalProvider().ToUniversalTime();
                SaveState(config.StateFilePath, state, report);
                return report;
            }

            // 1. Load enabled servers
            var servers = LoadEnabledServers(config);
            report.TotalServersChecked = servers.Count;
            if (servers.Count == 0)
            {
                report.Status = AutomationRunStatus.AbortedBeforeAdChange;
                report.Summary = $"Aborted before AD change: no enabled servers found in '{config.ServerInventoryPath}'.";
                report.CompletedAt = _nowLocalProvider();
                await TryNotifyAsync(config, report, ReadOnlyMemory<char>.Empty, progress, cancellationToken);
                state.LastAlertSentUtc = _nowLocalProvider().ToUniversalTime();
                SaveState(config.StateFilePath, state, report);
                return report;
            }

            // 2. Scan ALL enabled servers first — abort BEFORE changing AD if any server is unreachable
            var scanParallelism = Math.Clamp(config.MaxParallelServers * 2, MaxParallelScans, 16);
            progress?.Report($"Scanning {servers.Count} enabled server(s) before rotation...");
            var scanResults = await ScanServersInParallelAsync(
                servers,
                report.TargetAccount,
                remoteSession,
                scanParallelism,
                cancellationToken);

            var offlineScans = scanResults.Where(r => !r.Reachable).ToList();
            if (offlineScans.Count > 0)
            {
                foreach (var offline in offlineScans)
                {
                    var errText = offline.ErrorMessage ?? "Server unreachable via WMI.";
                    report.Failures.Add(new ServiceFailureDetail
                    {
                        ServerName = offline.Server.Hostname,
                        ServerLabel = offline.Server.DisplayName,
                        Wave = TargetServer.NormalizeWave(offline.Server.ExecutionWave),
                        ServiceName = "(Server Scan)",
                        DisplayName = "Server Pre-Flight WMI Scan",
                        CurrentState = "Unreachable",
                        Attempts = 1,
                        ErrorMessage = errText,
                        SuggestedAction = EmailReportFormatter.BuildSuggestedAction(errText)
                    });
                }

                report.Status = AutomationRunStatus.AbortedBeforeAdChange;
                report.Summary =
                    $"Rotation ABORTED safely before changing AD password: {offlineScans.Count}/{servers.Count} server(s) unreachable " +
                    $"({string.Join(", ", offlineScans.Select(o => o.Server.EffectiveLabel))}).";
                report.CompletedAt = _nowLocalProvider();
                await TryNotifyAsync(config, report, ReadOnlyMemory<char>.Empty, progress, cancellationToken);
                state.LastAlertSentUtc = _nowLocalProvider().ToUniversalTime();
                SaveState(config.StateFilePath, state, report);
                return report;
            }

            var matchedServices = scanResults
                .SelectMany(r => r.Services)
                .Where(s => !s.IsGmsaAccount)
                .ToList();

            if (matchedServices.Count == 0)
            {
                report.Status = AutomationRunStatus.AbortedBeforeAdChange;
                report.Summary =
                    $"Rotation ABORTED before AD change: 0 non-gMSA services matched '{report.TargetAccount}' across {servers.Count} reachable server(s).";
                report.CompletedAt = _nowLocalProvider();
                await TryNotifyAsync(config, report, ReadOnlyMemory<char>.Empty, progress, cancellationToken);
                SaveState(config.StateFilePath, state, report);
                return report;
            }

            // 3. Create durable job record & generate fresh 20-char Strong password with write-ahead vault staging
            var jobRecord = RotationJobStore.CreateFromMatchedServices(report.TargetAccount, matchedServices);
            var jobEntryIndex = RotationJobStore.BuildServiceIndex(jobRecord);
            report.JobId = jobRecord.JobId;
            var jobSync = new object();

            var newPasswordChars = StrongPasswordGenerator.GenerateChars(StrongPasswordGenerator.DefaultLength);
            var notifyPasswordCopy = newPasswordChars.ToArray(); // zeroed in finally!
            try
            {
                var lockManager = CreateLockManager(config);
                var orchestrator = new BatchOrchestrator(
                    _adService,
                    _updater,
                    maxParallelServers: config.MaxParallelServers,
                    lockManager: lockManager);

                BatchUpdateReport batchReport;

                using (var req = new BatchUpdateRequest
                {
                    SelectedServices = matchedServices,
                    CurrentPasswordChars = currentAdPasswordChars.ToArray(),
                    PasswordChars = newPasswordChars,
                    RemoteSession = remoteSession,
                    ChangeAdPasswordFirst = true,
                    ValidateWithAdFirst = true,
                    SkipPreFlightReachabilityCheck = true, // All enabled servers just passed ScanServersInParallelAsync
                    DryRun = false,
                    RestartAffectedServices = config.RestartAffectedServices,
                    CanaryFirstServerOnly = false,
                    Resilience = config.Resilience ?? new BatchResilienceOptions(),
                    InitiatedBy = $"SvcPilot.Service ({Environment.MachineName})",
                    OnBeforeAdPasswordChange = freshPwd =>
                    {
                        // Write-ahead durability: persist pending secret + active job BEFORE calling Active Directory!
                        // If either write fails, throw -> BatchOrchestrator aborts before touching AD.
                        _vault.SetSecret(MachineVaultStore.SlotAdAccountPending, report.TargetAccount, freshPwd.Span);
                        lock (jobSync)
                        {
                            jobRecord.Phase = RotationJobPhase.PendingAdChange;
                            jobRecord.AdPasswordChanged = false;
                            RotationJobStore.SaveActiveJob(activeJobPath, jobRecord);
                        }
                    },
                    OnAdPasswordChanged = freshPwd =>
                    {
                        // Promote staged secret -> active secret and flip job checkpoint to PropagatingServices immediately!
                        _vault.SetSecret(MachineVaultStore.SlotAdAccount, report.TargetAccount, freshPwd.Span);
                        _vault.RemoveSecret(MachineVaultStore.SlotAdAccountPending);
                        report.VaultUpdatedAfterRotation = true;

                        if (_vault.TryGetSecret(MachineVaultStore.SlotConnectAs, out var caUser, out var caPwd))
                        {
                            Array.Clear(caPwd);
                            if (AccountMatcher.Matches(caUser, report.TargetAccount))
                            {
                                _vault.SetSecret(MachineVaultStore.SlotConnectAs, caUser, freshPwd.Span);
                            }
                        }

                        lock (jobSync)
                        {
                            jobRecord.Phase = RotationJobPhase.PropagatingServices;
                            jobRecord.AdPasswordChanged = true;
                            RotationJobStore.SaveActiveJob(activeJobPath, jobRecord);
                        }

                        state.LastSuccessfulRotationUtc = _nowLocalProvider().ToUniversalTime();
                        SaveState(config.StateFilePath, state, report);
                    },
                    OnServerCompleted = (_, serverOutcomes) =>
                    {
                        lock (jobSync)
                        {
                            RotationJobStore.ApplyOutcomes(jobEntryIndex, serverOutcomes);
                            RotationJobStore.SaveActiveJob(activeJobPath, jobRecord);
                        }
                    }
                })
                {
                    batchReport = await orchestrator.ExecuteBatchAsync(req, progress, cancellationToken);
                }

                report.AdPasswordRotated = batchReport.AdPasswordChangePerformed && batchReport.AdPasswordChangeSucceeded;
                report.TotalServicesTargeted = batchReport.TotalTargeted;
                report.ServicesSucceeded = batchReport.SucceededCount;
                report.ServicesSkippedGmsa = batchReport.SkippedCount;
                report.ServicesFailed = batchReport.FailedCount;
                report.WavesExecuted = batchReport.WavesExecuted;
                report.TotalRetries = batchReport.TotalRetryCount;
                report.CircuitBreakerTripped = batchReport.CircuitBreakerTripped;
                report.CircuitBreakerReason = batchReport.CircuitBreakerReason;

                try
                {
                    report.AuditCsvPath = AuditLogger.ExportBatchReportCsv(batchReport, config.AuditLogDirectory);
                    jobRecord.AuditCsvPath = report.AuditCsvPath;
                }
                catch (Exception ex)
                {
                    AppDiagnostics.Warn(nameof(AutomationCycleRunner), "Could not export automation audit CSV", ex);
                }

                if (batchReport.LockBlocked || !report.AdPasswordRotated)
                {
                    if (!batchReport.LockBlocked && batchReport.AdPasswordChangePerformed)
                    {
                        // Ambiguous AD failure guard: ChangePassword was invoked and returned failure (e.g. DC dropped mid-call).
                        // NEVER delete ad_account_pending unless AD confirms the previous password is still active!
                        var (oldStillValid, _) = await _adService.ValidateCredentialsAsync(
                            report.TargetAccount,
                            currentAdPasswordChars,
                            dirUser ?? report.TargetAccount,
                            dirUser is not null ? dirPwd : currentAdPasswordChars,
                            cancellationToken);

                        if (!oldStillValid)
                        {
                            var (pendingCommitted, _) = await _adService.ValidateCredentialsAsync(
                                report.TargetAccount,
                                notifyPasswordCopy,
                                dirUser ?? report.TargetAccount,
                                dirUser is not null ? dirPwd : notifyPasswordCopy,
                                cancellationToken);

                            if (pendingCommitted)
                            {
                                progress?.Report(
                                    $"[Crash Safety] AD confirmed the pending password committed despite error ({batchReport.AdPasswordChangeMessage}) — promoting vault secret and propagating to services.");
                                _vault.SetSecret(MachineVaultStore.SlotAdAccount, report.TargetAccount, notifyPasswordCopy);
                                _vault.RemoveSecret(MachineVaultStore.SlotAdAccountPending);

                                if (_vault.TryGetSecret(MachineVaultStore.SlotConnectAs, out var caUser, out var caPwd))
                                {
                                    Array.Clear(caPwd);
                                    if (AccountMatcher.Matches(caUser, report.TargetAccount))
                                    {
                                        _vault.SetSecret(MachineVaultStore.SlotConnectAs, caUser, notifyPasswordCopy);
                                    }
                                }

                                lock (jobSync)
                                {
                                    jobRecord.Phase = RotationJobPhase.PropagatingServices;
                                    jobRecord.AdPasswordChanged = true;
                                    RotationJobStore.SaveActiveJob(activeJobPath, jobRecord);
                                }

                                state.LastSuccessfulRotationUtc = _nowLocalProvider().ToUniversalTime();
                                return await ExecuteReconciliationPassAsync(
                                    config,
                                    jobRecord,
                                    activeJobPath,
                                    historyPath,
                                    state,
                                    progress,
                                    cancellationToken);
                            }

                            // Neither old nor pending validated (DC unreachable) -> keep ad_account_pending & active-job.json intact!
                            report.Status = AutomationRunStatus.Error;
                            report.Summary =
                                $"AD password change outcome is uncertain ({batchReport.AdPasswordChangeMessage}) and DC could not confirm old vs pending password. " +
                                $"Preserving pending vault secret and active job '{jobRecord.JobId}' for automatic recovery on the next check.";
                            report.CompletedAt = _nowLocalProvider();
                            await TryNotifyAsync(config, report, ReadOnlyMemory<char>.Empty, progress, cancellationToken);
                            state.LastAlertSentUtc = _nowLocalProvider().ToUniversalTime();
                            SaveState(config.StateFilePath, state, report);
                            return report;
                        }
                    }

                    // AD confirmed untouched — clean up write-ahead pending slot & job file cleanly
                    TryRemoveSecretSafe(MachineVaultStore.SlotAdAccountPending);
                    RotationJobStore.ClearActiveJob(activeJobPath);

                    report.Status = AutomationRunStatus.AbortedBeforeAdChange;
                    report.Summary = batchReport.LockBlocked
                        ? $"Rotation blocked by active team lock (AD untouched): {batchReport.LockStatusMessage}"
                        : $"Rotation aborted before AD change: {batchReport.AdPasswordChangeMessage}";
                    report.CompletedAt = _nowLocalProvider();
                    await TryNotifyAsync(config, report, ReadOnlyMemory<char>.Empty, progress, cancellationToken);
                    state.LastAlertSentUtc = _nowLocalProvider().ToUniversalTime();
                    SaveState(config.StateFilePath, state, report);
                    return report;
                }

                // Ensure all outcomes (including circuit-breaker-halted waves) are synced into jobRecord
                lock (jobSync)
                {
                    RotationJobStore.ApplyOutcomes(jobEntryIndex, batchReport.Outcomes);
                    RotationJobStore.SaveActiveJob(activeJobPath, jobRecord);
                }

                CollectBatchFailures(report, batchReport, servers);

                // 4. Refresh updated AD expiry date
                var refreshedDirUser = remoteSession.HasCredentials ? remoteSession.Username : report.TargetAccount;
                var refreshedDirPwd = remoteSession.HasCredentials ? remoteSession.Password : notifyPasswordCopy.AsMemory();
                var updatedAd = await _adService.GetAccountHealthAsync(
                    report.TargetAccount,
                    refreshedDirUser,
                    refreshedDirPwd,
                    cancellationToken);
                if (updatedAd.IsFound)
                {
                    report.NextPasswordExpiresOn = updatedAd.PasswordExpiresOn;
                    report.DaysUntilPasswordExpires = updatedAd.DaysUntilPasswordExpires;
                }

                // 5. Post-Rotation Stability Verification
                var touchedServers = ResolveTouchedServers(servers, matchedServices);
                await RunPostRotationVerificationAsync(
                    config,
                    report,
                    jobRecord,
                    batchReport,
                    touchedServers,
                    remoteSession,
                    notifyPasswordCopy,
                    scanParallelism,
                    progress,
                    cancellationToken);

                report.ServicesFailed = report.Failures.Count;
                report.RemainingIncompleteCount = jobRecord.PendingOrFailedCount;

                if (report.Failures.Count == 0 && !report.CircuitBreakerTripped && jobRecord.PendingOrFailedCount == 0)
                {
                    jobRecord.Phase = RotationJobPhase.Completed;
                    jobRecord.CompletedUtc = _nowLocalProvider().ToUniversalTime();
                    RotationJobStore.AppendJobHistory(historyPath, jobRecord, report);
                    RotationJobStore.ClearActiveJob(activeJobPath);

                    report.Status = AutomationRunStatus.Succeeded;
                    report.Summary =
                        $"Password rotated for '{report.TargetAccount}'. All {report.ServicesSucceeded} service(s) across {touchedServers.Count} server(s) " +
                        $"updated and verified Running{(report.ServicesRecoveredOnPostCheck > 0 ? $" ({report.ServicesRecoveredOnPostCheck} auto-recovered)" : string.Empty)}.";
                    state.LastSuccessfulRotationUtc = _nowLocalProvider().ToUniversalTime();
                }
                else
                {
                    // Keep active-job.json on disk so the next tick automatically reconciles ONLY remaining failed/pending services!
                    jobRecord.Phase = RotationJobPhase.PropagatingServices;
                    RotationJobStore.SaveActiveJob(activeJobPath, jobRecord);
                    RotationJobStore.AppendJobHistory(historyPath, jobRecord, report);

                    report.Status = AutomationRunStatus.PartialFailure;
                    report.Summary =
                        $"AD password rotated for '{report.TargetAccount}', but {report.Failures.Count} service issue(s) remain " +
                        $"({jobRecord.SucceededCount}/{jobRecord.Services.Count} succeeded). Automatic reconciliation will retry ONLY the remaining services on the next check using the same vaulted password.";
                    state.LastSuccessfulRotationUtc = _nowLocalProvider().ToUniversalTime();
                    state.LastAlertSentUtc = _nowLocalProvider().ToUniversalTime();
                }

                report.CompletedAt = _nowLocalProvider();
                var pwdForEmail = config.Email.IncludeNewPasswordInEmail
                    ? notifyPasswordCopy.AsMemory()
                    : ReadOnlyMemory<char>.Empty;
                await TryNotifyAsync(config, report, pwdForEmail, progress, cancellationToken);
                SaveState(config.StateFilePath, state, report);
                return report;
            }
            finally
            {
                Array.Clear(notifyPasswordCopy, 0, notifyPasswordCopy.Length);
            }
        }
        finally
        {
            if (currentAdPasswordChars.Length > 0)
            {
                Array.Clear(currentAdPasswordChars, 0, currentAdPasswordChars.Length);
            }
        }
    }

    private async Task<AutomationRunReport?> TryRecoverOrReconcileExistingJobAsync(
        AutomationConfig config,
        RotationJobRecord job,
        string activeJobPath,
        string historyPath,
        AutomationRunState state,
        bool forceReconcileNow,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var nowLocal = _nowLocalProvider();
        var nowUtc = nowLocal.ToUniversalTime();

        // Case 0A: Crash happened during Stage 3 (PendingAdChange) — check whether AD accepted ad_account_pending!
        if (job.Phase == RotationJobPhase.PendingAdChange)
        {
            progress?.Report($"[Crash Recovery] Found interrupted job '{job.JobId}' in PendingAdChange phase — verifying Active Directory state...");

            if (_vault.TryGetSecret(MachineVaultStore.SlotAdAccountPending, out var pendingUser, out var pendingPwd))
            {
                string? recoveryDirUser = null;
                char[] recoveryDirPwd = Array.Empty<char>();
                if (_vault.TryGetSecret(MachineVaultStore.SlotConnectAs, out var connUser, out var connPwd) &&
                    !string.IsNullOrWhiteSpace(connUser) &&
                    connPwd.Length > 0 &&
                    !AccountMatcher.Matches(connUser, job.TargetAccount))
                {
                    recoveryDirUser = connUser;
                    recoveryDirPwd = connPwd;
                }
                else if (connPwd is { Length: > 0 })
                {
                    Array.Clear(connPwd);
                }

                try
                {
                    var (pendingValid, _) = await _adService.ValidateCredentialsAsync(
                        job.TargetAccount,
                        pendingPwd,
                        recoveryDirUser ?? job.TargetAccount,
                        recoveryDirUser is not null ? recoveryDirPwd : pendingPwd,
                        cancellationToken);

                    if (pendingValid)
                    {
                        progress?.Report($"[Crash Recovery] Pending password IS active in AD — promoting vault secret and resuming job '{job.JobId}'.");
                        _vault.SetSecret(MachineVaultStore.SlotAdAccount, job.TargetAccount, pendingPwd);
                        _vault.RemoveSecret(MachineVaultStore.SlotAdAccountPending);

                        if (_vault.TryGetSecret(MachineVaultStore.SlotConnectAs, out var caUser, out var caPwd))
                        {
                            Array.Clear(caPwd);
                            if (AccountMatcher.Matches(caUser, job.TargetAccount))
                            {
                                _vault.SetSecret(MachineVaultStore.SlotConnectAs, caUser, pendingPwd);
                            }
                        }

                        job.Phase = RotationJobPhase.PropagatingServices;
                        job.AdPasswordChanged = true;
                        RotationJobStore.SaveActiveJob(activeJobPath, job);
                        state.LastSuccessfulRotationUtc = nowUtc;
                    }
                    else
                    {
                        // Check if old password is still valid -> AD was never changed before crash!
                        var oldStillValid = false;
                        if (_vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out _, out var oldPwd))
                        {
                            try
                            {
                                (oldStillValid, _) = await _adService.ValidateCredentialsAsync(
                                    job.TargetAccount,
                                    oldPwd,
                                    recoveryDirUser ?? job.TargetAccount,
                                    recoveryDirUser is not null ? recoveryDirPwd : oldPwd,
                                    cancellationToken);
                            }
                            finally
                            {
                                Array.Clear(oldPwd);
                            }
                        }

                        if (oldStillValid)
                        {
                            progress?.Report($"[Crash Recovery] AD still holds previous password — clearing aborted pending job '{job.JobId}' cleanly.");
                            TryRemoveSecretSafe(MachineVaultStore.SlotAdAccountPending);
                            RotationJobStore.ClearActiveJob(activeJobPath);
                            return null; // Continue normal schedule evaluation!
                        }

                        // Neither validated (AD DC temporarily unreachable) -> preserve job safely and retry next tick
                        var deferred = new AutomationRunReport
                        {
                            JobId = job.JobId,
                            StartedAt = nowLocal,
                            CompletedAt = _nowLocalProvider(),
                            Status = AutomationRunStatus.Error,
                            TargetAccount = job.TargetAccount,
                            WasReconciliationResume = true,
                            RemainingIncompleteCount = job.PendingOrFailedCount,
                            Summary = $"Crash recovery deferred for job '{job.JobId}': could not verify pending vs current password against Active Directory (DC unavailable). Will retry on next check."
                        };
                        SaveState(config.StateFilePath, state, deferred);
                        return deferred;
                    }
                }
                finally
                {
                    Array.Clear(pendingPwd);
                    if (recoveryDirPwd.Length > 0)
                    {
                        Array.Clear(recoveryDirPwd);
                    }
                }
            }
            else
            {
                // No pending secret exists -> clean up orphaned PendingAdChange checkpoint
                RotationJobStore.ClearActiveJob(activeJobPath);
                return null;
            }
        }

        // Case 0B: Escalated or active PropagatingServices job — reconcile ONLY remaining Pending/Failed services!
        var maxReconcile = Math.Clamp(config.MaxReconciliationAttempts, 1, 50);
        if (!forceReconcileNow &&
            (job.Phase == RotationJobPhase.EscalatedIncomplete || job.ReconciliationAttempts >= maxReconcile))
        {
            if (job.Phase != RotationJobPhase.EscalatedIncomplete)
            {
                job.Phase = RotationJobPhase.EscalatedIncomplete;
                RotationJobStore.SaveActiveJob(activeJobPath, job);
            }

            var shouldAlert = !state.LastAlertSentUtc.HasValue ||
                              (nowUtc - state.LastAlertSentUtc.Value).TotalHours >= IncompleteEscalationCooldownHours;

            var escalatedReport = new AutomationRunReport
            {
                JobId = job.JobId,
                StartedAt = nowLocal,
                CompletedAt = _nowLocalProvider(),
                Status = AutomationRunStatus.PartialFailure,
                TargetAccount = job.TargetAccount,
                WasReconciliationResume = true,
                ReconciliationAttempt = job.ReconciliationAttempts,
                RemainingIncompleteCount = job.PendingOrFailedCount,
                TotalServicesTargeted = job.Services.Count,
                ServicesSucceeded = job.SucceededCount,
                ServicesFailed = job.PendingOrFailedCount,
                AuditCsvPath = job.AuditCsvPath,
                Summary =
                    $"Incomplete rotation job '{job.JobId}' exhausted {maxReconcile} automatic reconciliation attempt(s) with " +
                    $"{job.PendingOrFailedCount}/{job.Services.Count} service(s) still unfinished. Manual IT intervention required (or run --force-rotate after fixing servers)."
            };

            PopulateFailuresFromJob(escalatedReport, job);

            if (shouldAlert)
            {
                await TryNotifyAsync(config, escalatedReport, ReadOnlyMemory<char>.Empty, progress, cancellationToken);
                state.LastAlertSentUtc = _nowLocalProvider().ToUniversalTime();
            }

            SaveState(config.StateFilePath, state, escalatedReport);
            return escalatedReport;
        }

        // Perform automatic reconciliation of ONLY Pending/Failed services using the EXACT SAME password in vault.dpapi!
        return await ExecuteReconciliationPassAsync(
            config,
            job,
            activeJobPath,
            historyPath,
            state,
            progress,
            cancellationToken);
    }

    private async Task<AutomationRunReport> ExecuteReconciliationPassAsync(
        AutomationConfig config,
        RotationJobRecord job,
        string activeJobPath,
        string historyPath,
        AutomationRunState state,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var nowLocal = _nowLocalProvider();
        job.ReconciliationAttempts++;
        job.Phase = RotationJobPhase.PropagatingServices;
        RotationJobStore.SaveActiveJob(activeJobPath, job);

        var report = new AutomationRunReport
        {
            JobId = job.JobId,
            StartedAt = nowLocal,
            TargetAccount = job.TargetAccount,
            AdPasswordRotated = false,
            WasReconciliationResume = true,
            ReconciliationAttempt = job.ReconciliationAttempts
        };

        using var remoteSession = BuildRemoteSession(config, out var vaultedPasswordChars);
        try
        {
            if (vaultedPasswordChars.Length == 0)
            {
                report.Status = AutomationRunStatus.Error;
                report.RemainingIncompleteCount = job.PendingOrFailedCount;
                report.Summary = $"Reconciliation #{job.ReconciliationAttempts} failed for job '{job.JobId}': vaulted AD password is missing.";
                report.CompletedAt = _nowLocalProvider();
                SaveState(config.StateFilePath, state, report);
                return report;
            }

            var remainingEntries = job.Services
                .Where(s => s.Status is ServiceJobEntryStatus.Pending or ServiceJobEntryStatus.Failed)
                .ToList();

            if (remainingEntries.Count == 0)
            {
                job.Phase = RotationJobPhase.Completed;
                job.CompletedUtc = _nowLocalProvider().ToUniversalTime();
                RotationJobStore.AppendJobHistory(historyPath, job, report);
                RotationJobStore.ClearActiveJob(activeJobPath);

                report.Status = AutomationRunStatus.Succeeded;
                report.ServicesSucceeded = job.SucceededCount;
                report.Summary = $"Job '{job.JobId}' already had 0 pending services and is now marked Completed.";
                report.CompletedAt = _nowLocalProvider();
                SaveState(config.StateFilePath, state, report);
                return report;
            }

            progress?.Report(
                $"[Reconciliation #{job.ReconciliationAttempts}] Resuming job '{job.JobId}': " +
                $"{remainingEntries.Count} remaining service(s) across " +
                $"{remainingEntries.Select(e => e.ServerName).Distinct(StringComparer.OrdinalIgnoreCase).Count()} server(s) " +
                "(reusing vaulted AD password — AD will NOT be rotated again)...");

            var allServers = LoadEnabledServers(config);
            var serverByHost = allServers.ToDictionary(s => s.Hostname, StringComparer.OrdinalIgnoreCase);
            var remainingHosts = remainingEntries
                .Select(e => e.ServerName)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var serversToScan = remainingHosts
                .Select(h => serverByHost.TryGetValue(h, out var meta)
                    ? meta
                    : new TargetServer
                    {
                        Hostname = h,
                        DisplayName = remainingEntries.First(e => e.ServerName.Equals(h, StringComparison.OrdinalIgnoreCase)).ServerLabel,
                        ExecutionWave = remainingEntries.First(e => e.ServerName.Equals(h, StringComparison.OrdinalIgnoreCase)).ExecutionWave,
                        Enabled = true
                    })
                .ToList();

            report.TotalServersChecked = serversToScan.Count;
            var scanParallelism = Math.Clamp(config.MaxParallelServers * 2, MaxParallelScans, 16);
            var scans = await ScanServersInParallelAsync(
                serversToScan,
                job.TargetAccount,
                remoteSession,
                scanParallelism,
                cancellationToken);

            var liveByKey = new Dictionary<string, ServiceItem>(StringComparer.OrdinalIgnoreCase);
            var unreachableByHost = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var scan in scans)
            {
                if (!scan.Reachable)
                {
                    unreachableByHost[scan.Server.Hostname] = scan.ErrorMessage ?? "Server still unreachable via WMI.";
                    continue;
                }

                foreach (var svc in scan.Services)
                {
                    liveByKey[svc.UniqueKey] = svc;
                }
            }

            var servicesToRetry = new List<ServiceItem>();
            foreach (var entry in remainingEntries)
            {
                if (unreachableByHost.TryGetValue(entry.ServerName, out var offlineErr))
                {
                    entry.Status = ServiceJobEntryStatus.Failed;
                    entry.LastState = "Unreachable";
                    entry.LastMessage = offlineErr;
                    entry.UpdatedUtc = DateTime.UtcNow;
                    continue;
                }

                servicesToRetry.Add(liveByKey.TryGetValue(entry.UniqueKey, out var liveSvc)
                    ? liveSvc
                    : entry.ToServiceItem());
            }

            var jobSync = new object();
            var reconcileJobIndex = RotationJobStore.BuildServiceIndex(job);
            BatchUpdateReport? batchReport = null;

            if (servicesToRetry.Count > 0)
            {
                var lockManager = CreateLockManager(config);
                var orchestrator = new BatchOrchestrator(
                    _adService,
                    _updater,
                    maxParallelServers: config.MaxParallelServers,
                    lockManager: lockManager);

                var baseResilience = config.Resilience ?? new BatchResilienceOptions();
                // During reconciliation AD has ALREADY rotated — disable the cross-wave breaker so a single
                // persistent Wave 1 failure cannot indefinitely block healthy Wave 2/3 servers from getting the new password.
                var reconcileResilience = new BatchResilienceOptions
                {
                    EnableWaveOrdering = baseResilience.EnableWaveOrdering,
                    InterWaveStabilizationDelayMs = baseResilience.InterWaveStabilizationDelayMs,
                    PostAdChangeReplicationDelayMs = 0,
                    MaxTransientRetries = baseResilience.MaxTransientRetries,
                    BaseRetryDelayMs = baseResilience.BaseRetryDelayMs,
                    AuthCircuitBreakerThreshold = baseResilience.AuthCircuitBreakerThreshold,
                    EnableServerUnreachableBreaker = baseResilience.EnableServerUnreachableBreaker,
                    EnableWaveDependencyBreaker = false
                };

                using var req = new BatchUpdateRequest
                {
                    SelectedServices = servicesToRetry,
                    PasswordChars = vaultedPasswordChars.ToArray(),
                    RemoteSession = remoteSession,
                    ChangeAdPasswordFirst = false, // CRITICAL: NEVER change AD password again during reconciliation!
                    ValidateWithAdFirst = true,
                    DryRun = false,
                    RestartAffectedServices = config.RestartAffectedServices,
                    CanaryFirstServerOnly = false,
                    Resilience = reconcileResilience,
                    InitiatedBy = $"SvcPilot.Service Reconcile ({Environment.MachineName})",
                    OnServerCompleted = (_, serverOutcomes) =>
                    {
                        lock (jobSync)
                        {
                            RotationJobStore.ApplyOutcomes(reconcileJobIndex, serverOutcomes);
                            RotationJobStore.SaveActiveJob(activeJobPath, job);
                        }
                    }
                };

                batchReport = await orchestrator.ExecuteBatchAsync(req, progress, cancellationToken);

                if (batchReport.LockBlocked)
                {
                    report.Status = AutomationRunStatus.PartialFailure;
                    report.RemainingIncompleteCount = job.PendingOrFailedCount;
                    report.Summary = $"Reconciliation #{job.ReconciliationAttempts} for job '{job.JobId}' deferred: {batchReport.LockStatusMessage}";
                    report.CompletedAt = _nowLocalProvider();
                    SaveState(config.StateFilePath, state, report);
                    return report;
                }

                lock (jobSync)
                {
                    RotationJobStore.ApplyOutcomes(reconcileJobIndex, batchReport.Outcomes);
                    RotationJobStore.SaveActiveJob(activeJobPath, job);
                }

                report.WavesExecuted = batchReport.WavesExecuted;
                report.TotalRetries = batchReport.TotalRetryCount;
                report.CircuitBreakerTripped = batchReport.CircuitBreakerTripped;
                report.CircuitBreakerReason = batchReport.CircuitBreakerReason;

                try
                {
                    report.AuditCsvPath = AuditLogger.ExportBatchReportCsv(batchReport, config.AuditLogDirectory);
                    job.AuditCsvPath = report.AuditCsvPath;
                }
                catch (Exception ex)
                {
                    AppDiagnostics.Warn(nameof(AutomationCycleRunner), "Could not export reconciliation audit CSV", ex);
                }

                // Post-check newly reconciled servers
                var reconciledServers = ResolveTouchedServers(serversToScan, servicesToRetry);
                await RunPostRotationVerificationAsync(
                    config,
                    report,
                    job,
                    batchReport,
                    reconciledServers,
                    remoteSession,
                    vaultedPasswordChars,
                    scanParallelism,
                    progress,
                    cancellationToken);
            }

            PopulateFailuresFromJob(report, job);

            report.TotalServicesTargeted = job.Services.Count;
            report.ServicesSucceeded = job.SucceededCount;
            report.ServicesFailed = report.Failures.Count;
            report.RemainingIncompleteCount = job.PendingOrFailedCount;

            if (job.PendingOrFailedCount == 0 && report.Failures.Count == 0)
            {
                job.Phase = RotationJobPhase.Completed;
                job.CompletedUtc = _nowLocalProvider().ToUniversalTime();
                RotationJobStore.AppendJobHistory(historyPath, job, report);
                RotationJobStore.ClearActiveJob(activeJobPath);

                report.Status = AutomationRunStatus.Succeeded;
                report.Summary =
                    $"Reconciliation #{job.ReconciliationAttempts} succeeded for job '{job.JobId}': " +
                    $"all {job.SucceededCount}/{job.Services.Count} service(s) for '{job.TargetAccount}' are now updated and verified using the same vaulted password.";
                report.CompletedAt = _nowLocalProvider();
                await TryNotifyAsync(config, report, ReadOnlyMemory<char>.Empty, progress, cancellationToken);
                SaveState(config.StateFilePath, state, report);
                return report;
            }

            var maxReconcile = Math.Clamp(config.MaxReconciliationAttempts, 1, 50);
            var justExhausted = job.ReconciliationAttempts >= maxReconcile;
            if (justExhausted)
            {
                job.Phase = RotationJobPhase.EscalatedIncomplete;
            }

            RotationJobStore.SaveActiveJob(activeJobPath, job);
            RotationJobStore.AppendJobHistory(historyPath, job, report);

            report.Status = AutomationRunStatus.PartialFailure;
            report.Summary = justExhausted
                ? $"Reconciliation exhausted ({job.ReconciliationAttempts}/{maxReconcile}) for job '{job.JobId}': {job.PendingOrFailedCount}/{job.Services.Count} service(s) still need manual IT attention."
                : $"Reconciliation #{job.ReconciliationAttempts}/{maxReconcile} for job '{job.JobId}': {job.SucceededCount}/{job.Services.Count} succeeded, {job.PendingOrFailedCount} remaining (will retry on next check).";
            report.CompletedAt = _nowLocalProvider();

            var nowUtc = _nowLocalProvider().ToUniversalTime();
            var canAlert = justExhausted ||
                           !state.LastAlertSentUtc.HasValue ||
                           (nowUtc - state.LastAlertSentUtc.Value).TotalHours >= IncompleteEscalationCooldownHours;
            if (canAlert)
            {
                await TryNotifyAsync(config, report, ReadOnlyMemory<char>.Empty, progress, cancellationToken);
                state.LastAlertSentUtc = nowUtc;
            }

            SaveState(config.StateFilePath, state, report);
            return report;
        }
        finally
        {
            if (vaultedPasswordChars.Length > 0)
            {
                Array.Clear(vaultedPasswordChars, 0, vaultedPasswordChars.Length);
            }
        }
    }

    private async Task RunPostRotationVerificationAsync(
        AutomationConfig config,
        AutomationRunReport report,
        RotationJobRecord job,
        BatchUpdateReport batchReport,
        List<TargetServer> touchedServers,
        RemoteCredentialSession remoteSession,
        char[] activePasswordChars,
        int scanParallelism,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var expectedRunningKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var serviceNamesByHost = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var outcome in batchReport.Outcomes)
        {
            if (outcome.Success && !outcome.Skipped &&
                (outcome.BeforeState.Equals("Running", StringComparison.OrdinalIgnoreCase) ||
                 outcome.AfterState.Equals("Running", StringComparison.OrdinalIgnoreCase)))
            {
                expectedRunningKeys.Add(ServiceItem.BuildUniqueKey(outcome.ServerName, outcome.ServiceName));
                if (!serviceNamesByHost.TryGetValue(outcome.ServerName, out var names))
                {
                    names = new List<string>();
                    serviceNamesByHost[outcome.ServerName] = names;
                }

                names.Add(outcome.ServiceName);
            }
        }

        var verifyDelaySec = Math.Clamp(config.PostRotationVerificationDelaySeconds, 0, 300);
        if (verifyDelaySec > 0)
        {
            progress?.Report($"Waiting {verifyDelaySec}s for post-rotation service stability verification...");
            await Task.Delay(TimeSpan.FromSeconds(verifyDelaySec), cancellationToken);
        }

        report.PostVerificationPerformed = true;
        progress?.Report($"Running post-rotation health verification across {touchedServers.Count} server(s)...");
        var postScans = await ScanServerStatesInParallelAsync(
            touchedServers,
            report.TargetAccount,
            serviceNamesByHost,
            remoteSession,
            scanParallelism,
            cancellationToken);

        var jobByKey = RotationJobStore.BuildServiceIndex(job);
        var failureIndex = BuildFailureIndex(report.Failures);
        var postFailures = 0;

        foreach (var scan in postScans)
        {
            if (!scan.Reachable)
            {
                var scanErr = scan.ErrorMessage ?? "Server unreachable during post-rotation check.";
                postFailures++;
                AddOrReplaceFailure(report.Failures, failureIndex, new ServiceFailureDetail
                {
                    ServerName = scan.Server.Hostname,
                    ServerLabel = scan.Server.DisplayName,
                    Wave = TargetServer.NormalizeWave(scan.Server.ExecutionWave),
                    ServiceName = "(Post-Check Scan)",
                    DisplayName = "Post-Rotation Verification Scan",
                    CurrentState = "Unreachable",
                    Attempts = 1,
                    ErrorMessage = $"Server became unreachable during post-rotation check: {scanErr}",
                    SuggestedAction = EmailReportFormatter.BuildSuggestedAction(scanErr)
                });
                continue;
            }

            foreach (var svc in scan.Services.Where(s => s.IsStoppedAutoAlert && expectedRunningKeys.Contains(s.UniqueKey)))
            {
                var recovered = false;
                var retryMessage = "Automatic service was found Stopped during post-rotation stability check.";

                if (config.RetryStoppedAutoServicesAfterVerification)
                {
                    progress?.Report($"[Post-Check Retry] Starting stopped Automatic service {svc.ServerName}/{svc.ServiceName}...");
                    var (authUser, authPwd) = remoteSession.ResolveForServer(svc.ServerName);
                    if (string.IsNullOrWhiteSpace(authUser))
                    {
                        authUser = report.TargetAccount;
                        authPwd = activePasswordChars.AsMemory();
                    }

                    var (ok, afterState, startMsg) = await _updater.StartServiceAsync(
                        svc,
                        authUser,
                        authPwd,
                        cancellationToken);

                    if (ok && afterState.Equals("Running", StringComparison.OrdinalIgnoreCase))
                    {
                        recovered = true;
                        report.ServicesRecoveredOnPostCheck++;
                        if (jobByKey.TryGetValue(svc.UniqueKey, out var jobEntry))
                        {
                            jobEntry.Status = ServiceJobEntryStatus.Succeeded;
                            jobEntry.LastState = "Running";
                            jobEntry.LastMessage = "Recovered on post-rotation stability check.";
                            jobEntry.UpdatedUtc = DateTime.UtcNow;
                        }
                    }
                    else
                    {
                        retryMessage = $"Automatic service stopped after rotation and retry start failed: {startMsg}";
                    }
                }

                if (!recovered)
                {
                    postFailures++;
                    if (jobByKey.TryGetValue(svc.UniqueKey, out var jobEntry))
                    {
                        jobEntry.Status = ServiceJobEntryStatus.Failed;
                        jobEntry.LastState = "Stopped";
                        jobEntry.LastMessage = retryMessage;
                        jobEntry.UpdatedUtc = DateTime.UtcNow;
                    }

                    AddOrReplaceFailure(report.Failures, failureIndex, new ServiceFailureDetail
                    {
                        ServerName = svc.ServerName,
                        ServerLabel = svc.ServerLabel,
                        Wave = svc.ServerExecutionWave,
                        ServiceName = svc.ServiceName,
                        DisplayName = svc.DisplayName,
                        CurrentState = "Stopped",
                        Attempts = config.RetryStoppedAutoServicesAfterVerification ? 2 : 1,
                        ErrorMessage = retryMessage,
                        SuggestedAction = EmailReportFormatter.BuildSuggestedAction(retryMessage)
                    });
                }
            }
        }

        report.PostVerificationPassed = postFailures == 0;
    }

    private IBatchLockManager CreateLockManager(AutomationConfig config) =>
        _lockManagerOverride ?? BatchLockManagerFactory.Create(
            new AppSettings
            {
                TeamLockMode = config.TeamLockMode,
                TeamLockCoordinatorServer = config.TeamLockCoordinatorServer,
                TeamLockSharedFolder = config.TeamLockSharedFolder,
                TeamLockTtlMinutes = config.TeamLockTtlMinutes
            },
            config.IsDemoMode);

    private RemoteCredentialSession BuildRemoteSession(AutomationConfig config, out char[] currentAdPasswordChars)
    {
        var session = new RemoteCredentialSession();
        currentAdPasswordChars = Array.Empty<char>();

        if (_vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out _, out var adPwd))
        {
            currentAdPasswordChars = adPwd;
        }

        if (_vault.TryGetSecret(MachineVaultStore.SlotConnectAs, out var connectUser, out var connectPwd) &&
            !string.IsNullOrWhiteSpace(connectUser) &&
            connectPwd.Length > 0)
        {
            session.Set(connectUser, connectPwd);
        }
        else if (!string.IsNullOrWhiteSpace(config.TargetAccount) && currentAdPasswordChars.Length > 0)
        {
            session.Set(config.TargetAccount.Trim(), currentAdPasswordChars.ToArray());
        }

        return session;
    }

    private static List<TargetServer> LoadEnabledServers(AutomationConfig config)
    {
        var store = new ServerInventoryStore(config.ServerInventoryPath);
        return store.Load().Where(s => s.Enabled).ToList();
    }

    private static List<TargetServer> ResolveTouchedServers(
        List<TargetServer> servers,
        List<ServiceItem> targetedServices)
    {
        var touchedHostSet = targetedServices
            .Select(s => s.ServerName)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        return servers.Where(s => touchedHostSet.Contains(s.Hostname)).ToList();
    }

    private static void CollectBatchFailures(
        AutomationRunReport report,
        BatchUpdateReport batchReport,
        List<TargetServer> servers)
    {
        var serverByHost = servers.ToDictionary(s => s.Hostname, StringComparer.OrdinalIgnoreCase);
        var failureIndex = BuildFailureIndex(report.Failures);
        foreach (var outcome in batchReport.Outcomes.Where(o => !o.Success && !o.Skipped))
        {
            serverByHost.TryGetValue(outcome.ServerName, out var srvMeta);
            AddOrReplaceFailure(report.Failures, failureIndex, new ServiceFailureDetail
            {
                ServerName = outcome.ServerName,
                ServerLabel = srvMeta?.DisplayName ?? outcome.ServerName,
                Wave = outcome.ExecutionWave,
                ServiceName = outcome.ServiceName,
                DisplayName = outcome.DisplayName,
                CurrentState = outcome.AfterState,
                Attempts = outcome.Attempts,
                ErrorMessage = outcome.Message,
                SuggestedAction = EmailReportFormatter.BuildSuggestedAction(outcome.Message)
            });
        }
    }

    private static void PopulateFailuresFromJob(AutomationRunReport report, RotationJobRecord job)
    {
        var failureIndex = BuildFailureIndex(report.Failures);
        foreach (var entry in job.Services.Where(s => s.Status is ServiceJobEntryStatus.Pending or ServiceJobEntryStatus.Failed))
        {
            var err = string.IsNullOrWhiteSpace(entry.LastMessage)
                ? "Service credential update still pending after previous failure or worker restart."
                : entry.LastMessage;
            AddOrReplaceFailure(report.Failures, failureIndex, new ServiceFailureDetail
            {
                ServerName = entry.ServerName,
                ServerLabel = entry.ServerLabel,
                Wave = entry.ExecutionWave,
                ServiceName = entry.ServiceName,
                DisplayName = entry.DisplayName,
                CurrentState = entry.LastState,
                Attempts = Math.Max(1, entry.Attempts),
                ErrorMessage = err,
                SuggestedAction = EmailReportFormatter.BuildSuggestedAction(err)
            });
        }
    }

    private async Task<List<ServerScanResult>> ScanServerStatesInParallelAsync(
        IReadOnlyList<TargetServer> servers,
        string targetAccount,
        Dictionary<string, List<string>> serviceNamesByHost,
        RemoteCredentialSession session,
        int maxParallelScans,
        CancellationToken cancellationToken)
    {
        using var throttle = new SemaphoreSlim(Math.Clamp(maxParallelScans, 1, 16));
        var tasks = servers.Select(async srv =>
        {
            await throttle.WaitAsync(cancellationToken);
            try
            {
                var (user, pwd) = session.ResolveForServer(srv.Hostname);
                IReadOnlyCollection<string> targetNames = serviceNamesByHost.TryGetValue(srv.Hostname, out var list)
                    ? list
                    : Array.Empty<string>();
                return await _scanner.ScanServerStatesOnlyAsync(
                    srv,
                    targetAccount,
                    targetNames,
                    remoteAuthAccount: user,
                    remoteAuthPassword: pwd,
                    cancellationToken: cancellationToken);
            }
            finally
            {
                throttle.Release();
            }
        }).ToList();

        return (await Task.WhenAll(tasks)).ToList();
    }

    private async Task<List<ServerScanResult>> ScanServersInParallelAsync(
        IReadOnlyList<TargetServer> servers,
        string targetAccount,
        RemoteCredentialSession session,
        int maxParallelScans,
        CancellationToken cancellationToken)
    {
        using var throttle = new SemaphoreSlim(Math.Clamp(maxParallelScans, 1, 16));
        var tasks = servers.Select(async srv =>
        {
            await throttle.WaitAsync(cancellationToken);
            try
            {
                var (user, pwd) = session.ResolveForServer(srv.Hostname);
                return await _scanner.ScanServerAsync(
                    srv,
                    targetAccount,
                    scanAllCustomDomainAccounts: false,
                    remoteAuthAccount: user,
                    remoteAuthPassword: pwd,
                    cancellationToken: cancellationToken);
            }
            finally
            {
                throttle.Release();
            }
        }).ToList();

        return (await Task.WhenAll(tasks)).ToList();
    }

    private async Task TryNotifyAsync(
        AutomationConfig config,
        AutomationRunReport report,
        ReadOnlyMemory<char> rotatedPasswordIfAllowed,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        if (_notifier is null || !config.Email.Enabled)
        {
            report.NotificationSent = false;
            report.NotificationStatus = "Email notifications disabled.";
            return;
        }

        try
        {
            var (sent, msg) = await _notifier.SendReportAsync(config, report, rotatedPasswordIfAllowed, cancellationToken);
            report.NotificationSent = sent;
            report.NotificationStatus = msg;
            progress?.Report($"Notification: {msg}");
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(AutomationCycleRunner), "Failed sending automation email notification", ex);
            report.NotificationSent = false;
            report.NotificationStatus = $"Notification failed: {ex.Message}";
        }
    }

    private void TryRemoveSecretSafe(string slotName)
    {
        try
        {
            _vault.RemoveSecret(slotName);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(AutomationCycleRunner), $"Could not clean up vault slot '{slotName}'", ex);
        }
    }

    public static string ResolveCompanionPath(string configuredPath, string defaultFileName, string stateFilePath)
    {
        var defaultPath = Path.Combine(AutomationConfig.DefaultBaseDirectory, defaultFileName);
        if (!string.IsNullOrWhiteSpace(configuredPath) &&
            !configuredPath.Equals(defaultPath, StringComparison.OrdinalIgnoreCase))
        {
            return configuredPath;
        }

        var stateDir = Path.GetDirectoryName(stateFilePath);
        return string.IsNullOrWhiteSpace(stateDir)
            ? defaultPath
            : Path.Combine(stateDir, defaultFileName);
    }

    private static Dictionary<string, int> BuildFailureIndex(List<ServiceFailureDetail> list)
    {
        var index = new Dictionary<string, int>(list.Count, StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < list.Count; i++)
        {
            index[ServiceItem.BuildUniqueKey(list[i].ServerName, list[i].ServiceName)] = i;
        }

        return index;
    }

    private static void AddOrReplaceFailure(
        List<ServiceFailureDetail> list,
        Dictionary<string, int> index,
        ServiceFailureDetail detail)
    {
        var key = ServiceItem.BuildUniqueKey(detail.ServerName, detail.ServiceName);
        if (index.TryGetValue(key, out var existingIdx))
        {
            list[existingIdx] = detail;
        }
        else
        {
            index[key] = list.Count;
            list.Add(detail);
        }
    }

    private static AutomationRunState LoadState(string filePath)
    {
        if (!File.Exists(filePath))
        {
            return new AutomationRunState();
        }

        try
        {
            var json = File.ReadAllText(filePath);
            return JsonSerializer.Deserialize<AutomationRunState>(json, JsonOptions) ?? new AutomationRunState();
        }
        catch
        {
            return new AutomationRunState();
        }
    }

    private static void SaveState(string filePath, AutomationRunState state, AutomationRunReport report)
    {
        try
        {
            state.LastStatus = report.Status.ToString();
            state.LastSummary = report.Summary;
            state.LastAuditCsvPath = report.AuditCsvPath ?? state.LastAuditCsvPath;
            AtomicFileWriter.WriteAllText(filePath, JsonSerializer.Serialize(state, JsonOptions));
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(AutomationCycleRunner), $"Could not persist automation state to '{filePath}'", ex);
        }
    }
}
