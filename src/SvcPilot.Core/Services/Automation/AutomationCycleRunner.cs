using System.Text.Json;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Executes a single unattended automation check/rotation cycle:
/// 1. Checks AD health & evaluates Friday schedule / emergency expiry rules
/// 2. Scans all enabled servers in parallel (aborts before touching AD if any server is unreachable)
/// 3. Rotates AD password to a fresh 20-char Strong password with crash-safe vault persistence
/// 4. Propagates to all services using Waves + Transient Retry + 3-Level Circuit Breaker + Team Locking
/// 5. Waits PostRotationVerificationDelaySeconds, re-scans all updated servers, auto-retries any stopped Automatic service once
/// 6. Exports audit CSV, sends clear HTML/Outlook notification, and persists AutomationRunState atomically.
/// </summary>
public sealed class AutomationCycleRunner
{
    private const int MaxParallelScans = 6;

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

            if (decision.Action is ScheduleAction.SendEmergencyExpiryAlert or ScheduleAction.SendAccountCriticalAlert)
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

            // 3. Generate fresh 20-char Strong password and execute 1-step AD rotation + Waves + Retry + Circuit Breaker
            var newPasswordChars = StrongPasswordGenerator.GenerateChars(StrongPasswordGenerator.DefaultLength);
            var notifyPasswordCopy = newPasswordChars.ToArray(); // kept only until optional email send, then zeroed in finally!
            try
            {
                var lockManager = _lockManagerOverride ?? BatchLockManagerFactory.Create(
                    new AppSettings
                    {
                        TeamLockMode = config.TeamLockMode,
                        TeamLockCoordinatorServer = config.TeamLockCoordinatorServer,
                        TeamLockSharedFolder = config.TeamLockSharedFolder,
                        TeamLockTtlMinutes = config.TeamLockTtlMinutes
                    },
                    config.IsDemoMode);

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
                    DryRun = false,
                    RestartAffectedServices = config.RestartAffectedServices,
                    CanaryFirstServerOnly = false,
                    Resilience = config.Resilience ?? new BatchResilienceOptions(),
                    InitiatedBy = $"SvcPilot.Service ({Environment.MachineName})",
                    OnAdPasswordChanged = freshPwd =>
                    {
                        // Crash-safety: save newly rotated AD password to encrypted vault IMMEDIATELY before updating services!
                        _vault.SetSecret(MachineVaultStore.SlotAdAccount, report.TargetAccount, freshPwd.Span);
                        report.VaultUpdatedAfterRotation = true;
                        if (_vault.TryGetSecret(MachineVaultStore.SlotConnectAs, out var caUser, out var caPwd))
                        {
                            Array.Clear(caPwd);
                            if (AccountMatcher.Matches(caUser, report.TargetAccount))
                            {
                                _vault.SetSecret(MachineVaultStore.SlotConnectAs, caUser, freshPwd.Span);
                            }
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
                }
                catch (Exception ex)
                {
                    AppDiagnostics.Warn(nameof(AutomationCycleRunner), "Could not export automation audit CSV", ex);
                }

                if (batchReport.LockBlocked || !report.AdPasswordRotated)
                {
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

                // Collect any batch-phase failures
                var serverByHost = servers.ToDictionary(s => s.Hostname, StringComparer.OrdinalIgnoreCase);
                foreach (var outcome in batchReport.Outcomes.Where(o => !o.Success && !o.Skipped))
                {
                    serverByHost.TryGetValue(outcome.ServerName, out var srvMeta);
                    report.Failures.Add(new ServiceFailureDetail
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

                // Track which services were successfully updated AND expected to remain Running.
                // Never auto-start a service whose Stage 4 credential update failed/halted (it may still hold the OLD password!)
                // and never unexpectedly boot a service that was already Stopped before rotation began.
                var expectedRunningKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var outcome in batchReport.Outcomes)
                {
                    if (outcome.Success && !outcome.Skipped &&
                        (outcome.BeforeState.Equals("Running", StringComparison.OrdinalIgnoreCase) ||
                         outcome.AfterState.Equals("Running", StringComparison.OrdinalIgnoreCase)))
                    {
                        expectedRunningKeys.Add(ServiceItem.BuildUniqueKey(outcome.ServerName, outcome.ServiceName));
                    }
                }

                // 5. Post-Rotation Stability Verification (wait 60s -> re-scan -> auto-retry stopped Automatic services once)
                var verifyDelaySec = Math.Clamp(config.PostRotationVerificationDelaySeconds, 0, 300);
                if (verifyDelaySec > 0)
                {
                    progress?.Report($"Waiting {verifyDelaySec}s for post-rotation service stability verification...");
                    await Task.Delay(TimeSpan.FromSeconds(verifyDelaySec), cancellationToken);
                }

                report.PostVerificationPerformed = true;
                var touchedHostSet = matchedServices
                    .Select(s => s.ServerName)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);
                var touchedServers = servers.Where(s => touchedHostSet.Contains(s.Hostname)).ToList();

                progress?.Report($"Running post-rotation health verification across {touchedServers.Count} server(s)...");
                var postScans = await ScanServersInParallelAsync(
                    touchedServers,
                    report.TargetAccount,
                    remoteSession,
                    scanParallelism,
                    cancellationToken);

                var postFailures = 0;
                foreach (var scan in postScans)
                {
                    if (!scan.Reachable)
                    {
                        var scanErr = scan.ErrorMessage ?? "Server unreachable during post-rotation check.";
                        postFailures++;
                        AddOrReplaceFailure(report.Failures, new ServiceFailureDetail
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
                                authPwd = notifyPasswordCopy.AsMemory();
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
                            }
                            else
                            {
                                retryMessage = $"Automatic service stopped after rotation and retry start failed: {startMsg}";
                            }
                        }

                        if (!recovered)
                        {
                            postFailures++;
                            AddOrReplaceFailure(report.Failures, new ServiceFailureDetail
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
                report.ServicesFailed = report.Failures.Count;

                if (report.Failures.Count == 0 && !report.CircuitBreakerTripped)
                {
                    report.Status = AutomationRunStatus.Succeeded;
                    report.Summary =
                        $"Password rotated for '{report.TargetAccount}'. All {report.ServicesSucceeded} service(s) across {touchedServers.Count} server(s) " +
                        $"updated and verified Running{(report.ServicesRecoveredOnPostCheck > 0 ? $" ({report.ServicesRecoveredOnPostCheck} auto-recovered)" : string.Empty)}.";
                    state.LastSuccessfulRotationUtc = _nowLocalProvider().ToUniversalTime();
                }
                else
                {
                    report.Status = AutomationRunStatus.PartialFailure;
                    report.Summary =
                        $"AD password rotated for '{report.TargetAccount}', but {report.Failures.Count} service issue(s) need attention " +
                        $"({report.ServicesSucceeded}/{report.TotalServicesTargeted} updated).";
                    // Record rotation timestamp so the next tick won't rotate AD a second time while IT fixes the failed service!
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

    private static void AddOrReplaceFailure(List<ServiceFailureDetail> list, ServiceFailureDetail detail)
    {
        var existingIdx = list.FindIndex(f =>
            f.ServerName.Equals(detail.ServerName, StringComparison.OrdinalIgnoreCase) &&
            f.ServiceName.Equals(detail.ServiceName, StringComparison.OrdinalIgnoreCase));
        if (existingIdx >= 0)
        {
            list[existingIdx] = detail;
        }
        else
        {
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
