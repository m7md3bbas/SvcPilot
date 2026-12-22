using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Orchestrates multi-server service credential updates with:
/// - Single-gate AD credential pre-validation or 1-step AD password rotation
/// - Parallel pre-flight WMI reachability checks across servers
/// - Hybrid execution: bounded parallel across distinct servers (default 4),
///   strictly sequential within each server to preserve dependency order and avoid SCM lock conflicts.
/// </summary>
public sealed class BatchOrchestrator
{
    public const int DefaultMaxParallelServers = 4;

    private readonly IActiveDirectoryService _adService;
    private readonly IServiceCredentialUpdater _updater;
    private readonly IBatchLockManager? _lockManager;
    private readonly int _maxParallelServers;

    public BatchOrchestrator(
        IActiveDirectoryService adService,
        IServiceCredentialUpdater updater,
        int maxParallelServers = DefaultMaxParallelServers,
        IBatchLockManager? lockManager = null)
    {
        _adService = adService;
        _updater = updater;
        _lockManager = lockManager;
        _maxParallelServers = Math.Clamp(maxParallelServers, 1, 16);
    }

    public async Task<BatchUpdateReport> ExecuteBatchAsync(
        BatchUpdateRequest request,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var report = new BatchUpdateReport
        {
            StartedAt = DateTime.Now,
            InitiatedBy = request.InitiatedBy,
            WasDryRun = request.DryRun
        };

        if (request.SelectedServices.Count == 0)
        {
            report.CompletedAt = DateTime.Now;
            return report;
        }

        IReadOnlyList<ServiceItem> targeted = request.SelectedServices;
        if (request.CanaryFirstServerOnly && !request.ChangeAdPasswordFirst)
        {
            var firstServer = targeted[0].ServerName;
            report.CanaryServerApplied = firstServer;
            targeted = targeted
                .Where(s => s.ServerName.Equals(firstServer, StringComparison.OrdinalIgnoreCase))
                .ToList();
            progress?.Report($"Canary mode enabled: targeting only first server ({firstServer}) — {targeted.Count} service(s).");
        }

        var distinctAccounts = GetDistinctCanonicalAccounts(targeted, request.TargetAccountOverride);
        var nonGmsaAccounts = distinctAccounts
            .Where(a => !AccountMatcher.IsGmsaAccount(a))
            .ToList();
        var gmsaAccountCount = distinctAccounts.Count - nonGmsaAccounts.Count;

        var distinctServers = targeted
            .Select(s => s.ServerName)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToList();

        // Reject explicit Target Account Override pointing at a gMSA account (gMSA passwords cannot be set manually)
        if (!request.DryRun &&
            !string.IsNullOrWhiteSpace(request.TargetAccountOverride) &&
            AccountMatcher.IsGmsaAccount(request.TargetAccountOverride))
        {
            var err = $"Aborted: '{request.TargetAccountOverride.Trim()}' is a gMSA account managed automatically by Active Directory and cannot be assigned with a manual password.";
            report.AdValidationPerformed = request.ValidateWithAdFirst;
            report.AdValidationPassed = false;
            report.AdValidationMessage = err;
            if (request.ChangeAdPasswordFirst)
            {
                report.AdPasswordChangeMessage = err;
            }

            progress?.Report(err);
            AddAbortedOutcomes(report, targeted, request, err);
            report.CompletedAt = DateTime.Now;
            return report;
        }

        // Pure in-memory pre-validation for 1-step AD rotation before acquiring remote locks
        if (request.ChangeAdPasswordFirst)
        {
            if (nonGmsaAccounts.Count != 1)
            {
                var err = nonGmsaAccounts.Count == 0
                    ? gmsaAccountCount > 0
                        ? $"AD rotation aborted: selected services only use gMSA account(s) ({string.Join(", ", distinctAccounts)}) managed automatically by Active Directory."
                        : "AD rotation aborted: no target account could be determined from selected services."
                    : $"AD rotation aborted: selected services use {nonGmsaAccounts.Count} different accounts ({string.Join(", ", nonGmsaAccounts)}). Select services for one account at a time when changing the AD password.";

                report.AdPasswordChangePerformed = false;
                report.AdPasswordChangeSucceeded = false;
                report.AdPasswordChangeMessage = err;
                progress?.Report(err);
                AddAbortedOutcomes(report, targeted, request, err);
                report.CompletedAt = DateTime.Now;
                return report;
            }

            // Defense-in-depth: strictly require Strong new password when changing AD password
            if (!request.DryRun)
            {
                var policy = StrongPasswordGenerator.EvaluatePolicy(request.PasswordChars, isChangingAdPassword: true);
                if (policy.Action == PasswordPolicyAction.Block)
                {
                    var err = $"AD rotation aborted: {policy.Message}";
                    report.AdPasswordChangePerformed = false;
                    report.AdPasswordChangeSucceeded = false;
                    report.AdPasswordChangeMessage = err;
                    progress?.Report(err);
                    AddAbortedOutcomes(report, targeted, request, err);
                    report.CompletedAt = DateTime.Now;
                    return report;
                }
            }
        }

        string? postRotationFallbackUser = null;
        IAsyncDisposable? lockHandle = null;

        if (_lockManager is not null)
        {
            if (request.DryRun)
            {
                await CheckDryRunLocksAsync(
                    report,
                    distinctServers,
                    nonGmsaAccounts,
                    request.RemoteSession,
                    progress,
                    cancellationToken);
            }
            else
            {
                var lockScope = new BatchLockScope
                {
                    Servers = distinctServers,
                    Accounts = nonGmsaAccounts,
                    InitiatedBy = request.InitiatedBy,
                    CredentialProvider = () =>
                    {
                        if (request.RemoteSession?.HasCredentials == true)
                        {
                            return (request.RemoteSession.Username, request.RemoteSession.Password);
                        }

                        if (!string.IsNullOrWhiteSpace(postRotationFallbackUser))
                        {
                            return (postRotationFallbackUser, request.PasswordChars);
                        }

                        return (null, ReadOnlyMemory<char>.Empty);
                    }
                };

                var lockResult = await _lockManager.AcquireAsync(lockScope, progress, cancellationToken);
                report.LockStatusMessage = lockResult.Message;

                if (!lockResult.Acquired)
                {
                    report.LockBlocked = true;
                    progress?.Report(lockResult.Message);
                    AddAbortedOutcomes(report, targeted, request, lockResult.Message);
                    report.CompletedAt = DateTime.Now;
                    return report;
                }

                lockHandle = lockResult.Handle;
                if (!string.IsNullOrWhiteSpace(lockResult.Message))
                {
                    progress?.Report(lockResult.Message);
                }
            }
        }

        await using (lockHandle)
        {
            // Handle 1-step Active Directory password change + multi-server update
            if (request.ChangeAdPasswordFirst)
            {
                var rotatedAccount = nonGmsaAccounts[0];
                var rotationServers = targeted
                    .Where(s => !AccountMatcher.IsGmsaAccount(ResolveAccountName(s, request.TargetAccountOverride)))
                    .Select(s => s.ServerName)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                    .ToList();

                if (request.DryRun)
                {
                    report.AdPasswordChangeMessage =
                        $"DRY-RUN: Would verify old password, check reachability on {rotationServers.Count} server(s), change AD password for '{rotatedAccount}', and update {targeted.Count} service(s).";
                    progress?.Report(report.AdPasswordChangeMessage);
                }
                else
                {
                    var dirAuthUser = request.RemoteSession?.HasCredentials == true ? request.RemoteSession.Username : null;
                    var dirAuthPwd = request.RemoteSession?.HasCredentials == true ? request.RemoteSession.Password : ReadOnlyMemory<char>.Empty;

                    // Stage 1: Validate current (old) password against AD before touching anything
                    report.AdValidationPerformed = true;
                    progress?.Report($"[Stage 1/4] Validating current (old) password against Active Directory for '{rotatedAccount}'...");
                    var (oldValid, oldMsg) = await _adService.ValidateCredentialsAsync(
                        rotatedAccount,
                        request.CurrentPasswordChars,
                        dirAuthUser,
                        dirAuthPwd,
                        cancellationToken);

                    if (!oldValid)
                    {
                        report.AdValidationPassed = false;
                        report.AdValidationMessage = oldMsg;
                        report.AdPasswordChangeMessage = $"Aborted before AD change: {oldMsg}";
                        progress?.Report(report.AdPasswordChangeMessage);
                        AddAbortedOutcomes(report, targeted, request, report.AdPasswordChangeMessage);
                        report.CompletedAt = DateTime.Now;
                        return report;
                    }

                    report.AdValidationPassed = true;
                    report.AdValidationMessage = $"Current password verified for '{rotatedAccount}'.";

                    // Stage 2: Parallel pre-flight reachability check on ALL selected servers BEFORE touching AD
                    report.PreFlightReachabilityChecked = true;
                    progress?.Report($"[Stage 2/4] Checking WMI reachability for {rotationServers.Count} server(s) in parallel before changing AD...");

                    var unreachableMessages = await CheckServersReachableInParallelAsync(
                        rotationServers,
                        dirAuthUser,
                        dirAuthPwd,
                        cancellationToken);

                    if (unreachableMessages.Count > 0)
                    {
                        report.PreFlightReachabilityPassed = false;
                        var err = $"Pre-flight aborted BEFORE changing AD password — unreachable server(s): {string.Join(" | ", unreachableMessages)}";
                        report.AdPasswordChangeMessage = err;
                        progress?.Report(err);
                        AddAbortedOutcomes(report, targeted, request, err);
                        report.CompletedAt = DateTime.Now;
                        return report;
                    }

                    report.PreFlightReachabilityPassed = true;
                    progress?.Report($"All {rotationServers.Count} server(s) reachable.");

                    // Stage 3: Change Active Directory password (Old + New — no Domain Admin required)
                    report.AdPasswordChangePerformed = true;
                    progress?.Report($"[Stage 3/4] Changing Active Directory password for '{rotatedAccount}'...");
                    var (changed, changeMsg) = await _adService.ChangePasswordAsync(
                        rotatedAccount,
                        request.CurrentPasswordChars,
                        request.PasswordChars,
                        dirAuthUser,
                        dirAuthPwd,
                        cancellationToken);

                    report.AdPasswordChangeSucceeded = changed;
                    report.AdPasswordChangeMessage = changeMsg;
                    progress?.Report(changeMsg);

                    if (!changed)
                    {
                        AddAbortedOutcomes(report, targeted, request, $"AD change failed: {changeMsg}");
                        report.CompletedAt = DateTime.Now;
                        return report;
                    }

                    // Refresh in-memory Connect As session password (or fallback credential for lock renewal/release)
                    if (request.RemoteSession?.HasCredentials == true &&
                        AccountMatcher.Matches(request.RemoteSession.Username, rotatedAccount))
                    {
                        request.RemoteSession.UpdatePassword(request.PasswordChars);
                    }
                    else if (AccountMatcher.Matches(request.InitiatedBy, rotatedAccount))
                    {
                        postRotationFallbackUser = rotatedAccount;
                    }

                    progress?.Report($"[Stage 4/4] Propagating new credentials to {targeted.Count} service(s) across {distinctServers.Count} server(s) (up to {_maxParallelServers} servers in parallel)...");
                }
            }
            else if (!request.DryRun && request.ValidateWithAdFirst)
            {
                // Standard mode: pre-validate only non-gMSA accounts (gMSA rows are skipped automatically)
                if (nonGmsaAccounts.Count == 0)
                {
                    report.AdValidationPerformed = false;
                    report.AdValidationPassed = true;
                    report.AdValidationMessage = "Skipped AD pre-check: all selected services use AD-managed gMSA accounts.";
                    progress?.Report(report.AdValidationMessage);
                }
                else
                {
                    report.AdValidationPerformed = true;
                    var dirAuthUser = request.RemoteSession?.HasCredentials == true ? request.RemoteSession.Username : null;
                    var dirAuthPwd = request.RemoteSession?.HasCredentials == true ? request.RemoteSession.Password : ReadOnlyMemory<char>.Empty;

                    foreach (var account in nonGmsaAccounts)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        progress?.Report($"Validating credentials against Active Directory for '{account}'...");
                        var (isValid, message) = await _adService.ValidateCredentialsAsync(
                            account,
                            request.PasswordChars,
                            dirAuthUser,
                            dirAuthPwd,
                            cancellationToken);

                        if (!isValid)
                        {
                            report.AdValidationPassed = false;
                            report.AdValidationMessage = message;
                            progress?.Report(message);
                            AddAbortedOutcomes(report, targeted, request, $"Aborted: {message}");
                            report.CompletedAt = DateTime.Now;
                            return report;
                        }
                    }

                    report.AdValidationPassed = true;
                    report.AdValidationMessage = gmsaAccountCount > 0
                        ? $"AD credential pre-check passed for {nonGmsaAccounts.Count} account(s) ({gmsaAccountCount} gMSA account(s) will be skipped automatically)."
                        : $"AD credential pre-check passed for {nonGmsaAccounts.Count} account(s).";
                    progress?.Report(report.AdValidationMessage);
                }
            }

            // Group by server: parallel across distinct servers (bounded), strictly sequential inside each server
            var serverGroups = targeted
                .GroupBy(s => s.ServerName, StringComparer.OrdinalIgnoreCase)
                .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
                .Select(g => g
                    .OrderByDescending(s => s.DependentServices.Count)
                    .ThenBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase)
                    .ToList())
                .ToList();

            var totalServices = targeted.Count;
            var completedCount = 0;

            using var serverThrottle = new SemaphoreSlim(_maxParallelServers);
            var serverTasks = serverGroups.Select(async servicesOnServer =>
            {
                await serverThrottle.WaitAsync(cancellationToken);
                try
                {
                    return await ProcessSingleServerSequentiallyAsync(
                        servicesOnServer,
                        request,
                        totalServices,
                        () => Interlocked.Increment(ref completedCount),
                        progress,
                        cancellationToken);
                }
                finally
                {
                    serverThrottle.Release();
                }
            }).ToList();

            var perServerOutcomes = await Task.WhenAll(serverTasks);

            // Merge in deterministic order (by server, then display name) for clean audit reports
            foreach (var list in perServerOutcomes)
            {
                report.Outcomes.AddRange(list);
            }

            report.CompletedAt = DateTime.Now;
            var skippedSuffix = report.SkippedCount > 0 ? $", {report.SkippedCount} skipped (gMSA)" : string.Empty;
            progress?.Report($"Batch complete: {report.SucceededCount}/{report.TotalTargeted} succeeded{skippedSuffix}, {report.FailedCount} failed.");
            return report;
        }
    }

    private async Task CheckDryRunLocksAsync(
        BatchUpdateReport report,
        IReadOnlyList<string> distinctServers,
        IReadOnlyList<string> distinctAccounts,
        RemoteCredentialSession? remoteSession,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        if (_lockManager is null)
        {
            return;
        }

        try
        {
            var inspected = await _lockManager.InspectLocksAsync(
                distinctServers,
                distinctAccounts,
                remoteSession,
                cancellationToken);

            var serverSet = new HashSet<string>(distinctServers, StringComparer.OrdinalIgnoreCase);
            var now = DateTime.UtcNow;
            var relevant = inspected.ActiveLeases
                .Where(l => !l.IsExpired(now) && (
                    (l.ResourceType.Equals("Server", StringComparison.OrdinalIgnoreCase) && serverSet.Contains(l.ResourceKey)) ||
                    (l.ResourceType.Equals("Account", StringComparison.OrdinalIgnoreCase) && distinctAccounts.Any(a => AccountMatcher.Matches(a, l.ResourceKey)))))
                .ToList();

            if (relevant.Count > 0)
            {
                var details = string.Join("; ", relevant.Select(l => l.FormatHolderSummary(now)));
                report.LockStatusMessage = $"DRY-RUN WARNING — Active team lock(s) detected: {details}";
                progress?.Report(report.LockStatusMessage);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            AppDiagnostics.Warn(nameof(BatchOrchestrator), "Dry-run active lock inspection failed (non-fatal)", ex);
        }
    }

    private async Task<List<string>> CheckServersReachableInParallelAsync(
        IReadOnlyList<string> distinctServers,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken)
    {
        using var throttle = new SemaphoreSlim(_maxParallelServers);
        var checks = distinctServers.Select(async srv =>
        {
            await throttle.WaitAsync(cancellationToken);
            try
            {
                return await _updater.CheckServerReachableAsync(
                    srv,
                    remoteAuthAccount,
                    remoteAuthPassword,
                    cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return (Reachable: false, Message: $"Server '{srv}' check error: {ex.Message}");
            }
            finally
            {
                throttle.Release();
            }
        }).ToList();

        var results = await Task.WhenAll(checks);
        return results
            .Where(r => !r.Reachable)
            .Select(r => r.Message)
            .ToList();
    }

    private async Task<List<ServiceUpdateOutcome>> ProcessSingleServerSequentiallyAsync(
        IReadOnlyList<ServiceItem> servicesOnServer,
        BatchUpdateRequest request,
        int totalServices,
        Func<int> nextProgressIndex,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var outcomes = new List<ServiceUpdateOutcome>(servicesOnServer.Count);

        foreach (var svc in servicesOnServer)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var stepIndex = nextProgressIndex();
            var accountToUse = ResolveAccountName(svc, request.TargetAccountOverride);
            var beforeState = svc.State;
            var serverTag = svc.EffectiveServerTitle;

            progress?.Report($"[{stepIndex}/{totalServices}] {(request.DryRun ? "[DRY-RUN] " : string.Empty)}{serverTag} -> {svc.DisplayName} ({svc.UpdateStrategyLabel})");

            var isGmsa = AccountMatcher.IsGmsaAccount(accountToUse);

            if (request.DryRun)
            {
                var isSqlBlocked = svc.Kind == ServiceKind.SqlServerService && string.IsNullOrWhiteSpace(svc.SqlWmiNamespace);
                var dryMsg = isGmsa
                    ? "DRY-RUN: Would SKIP (gMSA account is managed automatically by AD)."
                    : isSqlBlocked
                        ? "DRY-RUN: BLOCKED for safety (SQL Server WMI namespace unavailable; will not fall back to Win32_Service)."
                        : $"DRY-RUN: Would update '{svc.ServiceName}' on '{svc.ServerName}' via {svc.UpdateStrategyLabel}" +
                          (request.RestartAffectedServices ? " and restart service." : " (no restart).");

                outcomes.Add(new ServiceUpdateOutcome
                {
                    Timestamp = DateTime.Now,
                    ServerName = svc.ServerName,
                    ServiceName = svc.ServiceName,
                    DisplayName = svc.DisplayName,
                    ServiceKind = svc.Kind,
                    AccountUsed = accountToUse,
                    UpdateMethod = svc.UpdateStrategyLabel,
                    BeforeState = beforeState,
                    AfterState = beforeState,
                    WasDryRun = true,
                    RestartRequested = request.RestartAffectedServices,
                    Success = !isGmsa && !isSqlBlocked,
                    Skipped = isGmsa,
                    Message = dryMsg
                });
                continue;
            }

            if (isGmsa)
            {
                outcomes.Add(new ServiceUpdateOutcome
                {
                    Timestamp = DateTime.Now,
                    ServerName = svc.ServerName,
                    ServiceName = svc.ServiceName,
                    DisplayName = svc.DisplayName,
                    ServiceKind = svc.Kind,
                    AccountUsed = accountToUse,
                    UpdateMethod = svc.UpdateStrategyLabel,
                    BeforeState = beforeState,
                    AfterState = beforeState,
                    WasDryRun = false,
                    RestartRequested = request.RestartAffectedServices,
                    Success = false,
                    Skipped = true,
                    Message = "Skipped: gMSA account is managed automatically by Active Directory."
                });
                continue;
            }

            try
            {
                var (effectiveRemoteUser, effectiveRemotePwd) = ResolveRemoteAuth(request, accountToUse);

                var (success, afterState, msg) = await _updater.UpdateServiceCredentialsAsync(
                    svc,
                    accountToUse,
                    request.PasswordChars,
                    request.RestartAffectedServices,
                    remoteAuthAccount: effectiveRemoteUser,
                    remoteAuthPassword: effectiveRemotePwd,
                    cancellationToken: cancellationToken);

                outcomes.Add(new ServiceUpdateOutcome
                {
                    Timestamp = DateTime.Now,
                    ServerName = svc.ServerName,
                    ServiceName = svc.ServiceName,
                    DisplayName = svc.DisplayName,
                    ServiceKind = svc.Kind,
                    AccountUsed = accountToUse,
                    UpdateMethod = svc.UpdateStrategyLabel,
                    BeforeState = beforeState,
                    AfterState = afterState,
                    WasDryRun = false,
                    RestartRequested = request.RestartAffectedServices,
                    Success = success,
                    Message = msg
                });
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                // Fault isolation: one service error must never crash or abort other servers
                AppDiagnostics.Error(nameof(BatchOrchestrator), $"Unexpected error updating '{svc.ServiceName}' on '{svc.ServerName}'", ex);
                outcomes.Add(new ServiceUpdateOutcome
                {
                    Timestamp = DateTime.Now,
                    ServerName = svc.ServerName,
                    ServiceName = svc.ServiceName,
                    DisplayName = svc.DisplayName,
                    ServiceKind = svc.Kind,
                    AccountUsed = accountToUse,
                    UpdateMethod = svc.UpdateStrategyLabel,
                    BeforeState = beforeState,
                    AfterState = beforeState,
                    WasDryRun = false,
                    RestartRequested = request.RestartAffectedServices,
                    Success = false,
                    Message = $"Unexpected error: {ex.Message}"
                });
            }
        }

        return outcomes;
    }

    private static (string? User, ReadOnlyMemory<char> Password) ResolveRemoteAuth(
        BatchUpdateRequest request,
        string accountToUse)
    {
        if (request.RemoteSession?.HasCredentials == true)
        {
            return AccountMatcher.Matches(request.RemoteSession.Username, accountToUse)
                ? (accountToUse, request.PasswordChars)
                : (request.RemoteSession.Username, request.RemoteSession.Password);
        }

        if (AccountMatcher.Matches(request.InitiatedBy, accountToUse))
        {
            return (accountToUse, request.PasswordChars);
        }

        return (null, ReadOnlyMemory<char>.Empty);
    }

    private static List<string> GetDistinctCanonicalAccounts(
        IReadOnlyList<ServiceItem> services,
        string? accountOverride)
    {
        var distinct = new List<string>();
        foreach (var svc in services)
        {
            var acct = ResolveAccountName(svc, accountOverride);
            if (string.IsNullOrWhiteSpace(acct))
            {
                continue;
            }

            if (!distinct.Any(existing => AccountMatcher.Matches(existing, acct)))
            {
                distinct.Add(acct);
            }
        }

        return distinct;
    }

    private static void AddAbortedOutcomes(
        BatchUpdateReport report,
        IReadOnlyList<ServiceItem> targeted,
        BatchUpdateRequest request,
        string message)
    {
        foreach (var svc in targeted)
        {
            report.Outcomes.Add(new ServiceUpdateOutcome
            {
                Timestamp = DateTime.Now,
                ServerName = svc.ServerName,
                ServiceName = svc.ServiceName,
                DisplayName = svc.DisplayName,
                ServiceKind = svc.Kind,
                AccountUsed = ResolveAccountName(svc, request.TargetAccountOverride),
                UpdateMethod = svc.UpdateStrategyLabel,
                BeforeState = svc.State,
                AfterState = svc.State,
                WasDryRun = false,
                RestartRequested = request.RestartAffectedServices,
                Success = false,
                Message = message
            });
        }
    }

    private static string ResolveAccountName(ServiceItem service, string? accountOverride)
    {
        return string.IsNullOrWhiteSpace(accountOverride)
            ? service.AccountName
            : accountOverride.Trim();
    }
}
