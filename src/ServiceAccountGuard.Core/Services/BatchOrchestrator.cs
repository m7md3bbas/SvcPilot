using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.Core.Services;

public sealed class BatchOrchestrator
{
    private readonly IActiveDirectoryService _adService;
    private readonly IServiceCredentialUpdater _updater;

    public BatchOrchestrator(
        IActiveDirectoryService adService,
        IServiceCredentialUpdater updater)
    {
        _adService = adService;
        _updater = updater;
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

        // Handle 1-step Active Directory password change + multi-server update
        if (request.ChangeAdPasswordFirst)
        {
            var distinctAccounts = GetDistinctCanonicalAccounts(targeted, request.TargetAccountOverride);
            if (distinctAccounts.Count != 1)
            {
                var err = distinctAccounts.Count == 0
                    ? "AD rotation aborted: no target account could be determined from selected services."
                    : $"AD rotation aborted: selected services use {distinctAccounts.Count} different accounts ({string.Join(", ", distinctAccounts)}). Select services for one account at a time when changing the AD password.";

                report.AdPasswordChangePerformed = false;
                report.AdPasswordChangeSucceeded = false;
                report.AdPasswordChangeMessage = err;
                progress?.Report(err);
                AddAbortedOutcomes(report, targeted, request, err);
                report.CompletedAt = DateTime.Now;
                return report;
            }

            var rotatedAccount = distinctAccounts[0];

            if (AccountMatcher.IsGmsaAccount(rotatedAccount))
            {
                var err = $"AD rotation aborted: '{rotatedAccount}' is a gMSA account managed automatically by Active Directory.";
                report.AdPasswordChangeMessage = err;
                progress?.Report(err);
                AddAbortedOutcomes(report, targeted, request, err);
                report.CompletedAt = DateTime.Now;
                return report;
            }

            var distinctServers = targeted
                .Select(s => s.ServerName)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (request.DryRun)
            {
                report.AdPasswordChangeMessage =
                    $"DRY-RUN: Would verify old password, check reachability on {distinctServers.Count} server(s), change AD password for '{rotatedAccount}', and update {targeted.Count} service(s).";
                progress?.Report(report.AdPasswordChangeMessage);
            }
            else
            {
                // Stage 1: Validate current (old) password against AD before touching anything
                var dirAuthUser = request.RemoteSession?.HasCredentials == true ? request.RemoteSession.Username : null;
                var dirAuthPwd = request.RemoteSession?.HasCredentials == true ? request.RemoteSession.Password : ReadOnlyMemory<char>.Empty;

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

                // Stage 2: Pre-flight reachability check on ALL selected servers BEFORE touching AD
                report.PreFlightReachabilityChecked = true;
                progress?.Report($"[Stage 2/4] Checking WMI reachability for {distinctServers.Count} server(s) before changing AD...");

                var unreachableMessages = new List<string>();
                foreach (var srv in distinctServers)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var (reachable, reachMsg) = await _updater.CheckServerReachableAsync(
                        srv,
                        dirAuthUser,
                        dirAuthPwd,
                        cancellationToken);
                    if (!reachable)
                    {
                        unreachableMessages.Add(reachMsg);
                    }
                }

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
                progress?.Report($"All {distinctServers.Count} server(s) reachable.");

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

                // If the active "Connect As" session uses the account we just rotated, refresh its in-memory
                // password immediately so Stage 4 and subsequent scans keep authenticating cleanly.
                if (request.RemoteSession?.HasCredentials == true &&
                    AccountMatcher.Matches(request.RemoteSession.Username, rotatedAccount))
                {
                    request.RemoteSession.UpdatePassword(request.PasswordChars);
                }

                progress?.Report($"[Stage 4/4] Propagating new credentials to {targeted.Count} service(s) across {distinctServers.Count} server(s)...");
            }
        }
        else if (!request.DryRun && request.ValidateWithAdFirst)
        {
            // Standard mode: pre-validate the new password against Active Directory first
            report.AdValidationPerformed = true;
            var distinctAccounts = GetDistinctCanonicalAccounts(targeted, request.TargetAccountOverride);

            var dirAuthUser = request.RemoteSession?.HasCredentials == true ? request.RemoteSession.Username : null;
            var dirAuthPwd = request.RemoteSession?.HasCredentials == true ? request.RemoteSession.Password : ReadOnlyMemory<char>.Empty;

            foreach (var account in distinctAccounts)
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
            report.AdValidationMessage = $"AD credential pre-check passed for {distinctAccounts.Count} account(s).";
            progress?.Report(report.AdValidationMessage);
        }

        // Process services grouped by server; update services with dependents before leaf services
        var orderedServices = targeted
            .OrderBy(s => s.ServerName, StringComparer.OrdinalIgnoreCase)
            .ThenByDescending(s => s.DependentServices.Count)
            .ThenBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        for (var i = 0; i < orderedServices.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var svc = orderedServices[i];
            var accountToUse = ResolveAccountName(svc, request.TargetAccountOverride);
            var beforeState = svc.State;

            progress?.Report($"[{i + 1}/{orderedServices.Count}] {(request.DryRun ? "[DRY-RUN] " : string.Empty)}{svc.ServerName} -> {svc.DisplayName} ({svc.UpdateStrategyLabel})");

            if (request.DryRun)
            {
                var isGmsa = AccountMatcher.IsGmsaAccount(accountToUse);
                var isSqlBlocked = svc.Kind == ServiceKind.SqlServerService && string.IsNullOrWhiteSpace(svc.SqlWmiNamespace);
                var dryMsg = isGmsa
                    ? "DRY-RUN: Would SKIP (gMSA account is managed automatically by AD)."
                    : isSqlBlocked
                        ? "DRY-RUN: BLOCKED for safety (SQL Server WMI namespace unavailable; will not fall back to Win32_Service)."
                        : $"DRY-RUN: Would update '{svc.ServiceName}' on '{svc.ServerName}' via {svc.UpdateStrategyLabel}" +
                          (request.RestartAffectedServices ? " and restart service." : " (no restart).");

                report.Outcomes.Add(new ServiceUpdateOutcome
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
                    Message = dryMsg
                });
                continue;
            }

            // Determine remote WMI authentication credentials:
            // 1. If "Connect As" is active, use it (refreshing to new password if it matches the updated account).
            // 2. Otherwise, if rotating the current Windows session user, use the fresh new password.
            string? effectiveRemoteUser = null;
            ReadOnlyMemory<char> effectiveRemotePwd = ReadOnlyMemory<char>.Empty;

            if (request.RemoteSession?.HasCredentials == true)
            {
                if (AccountMatcher.Matches(request.RemoteSession.Username, accountToUse))
                {
                    effectiveRemoteUser = accountToUse;
                    effectiveRemotePwd = request.PasswordChars;
                }
                else
                {
                    effectiveRemoteUser = request.RemoteSession.Username;
                    effectiveRemotePwd = request.RemoteSession.Password;
                }
            }
            else if (AccountMatcher.Matches(request.InitiatedBy, accountToUse))
            {
                effectiveRemoteUser = accountToUse;
                effectiveRemotePwd = request.PasswordChars;
            }

            var (success, afterState, msg) = await _updater.UpdateServiceCredentialsAsync(
                svc,
                accountToUse,
                request.PasswordChars,
                request.RestartAffectedServices,
                remoteAuthAccount: effectiveRemoteUser,
                remoteAuthPassword: effectiveRemotePwd,
                cancellationToken: cancellationToken);

            report.Outcomes.Add(new ServiceUpdateOutcome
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

        report.CompletedAt = DateTime.Now;
        progress?.Report($"Batch complete: {report.SucceededCount}/{report.TotalTargeted} succeeded, {report.FailedCount} failed.");
        return report;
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
