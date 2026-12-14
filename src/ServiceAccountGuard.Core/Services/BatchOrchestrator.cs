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
        if (request.CanaryFirstServerOnly)
        {
            var firstServer = targeted[0].ServerName;
            report.CanaryServerApplied = firstServer;
            targeted = targeted
                .Where(s => s.ServerName.Equals(firstServer, StringComparison.OrdinalIgnoreCase))
                .ToList();
            progress?.Report($"Canary mode enabled: targeting only first server ({firstServer}) — {targeted.Count} service(s).");
        }

        // Pre-validate against Active Directory before touching any service (live mode)
        if (!request.DryRun && request.ValidateWithAdFirst)
        {
            report.AdValidationPerformed = true;
            var distinctAccounts = targeted
                .Select(s => ResolveAccountName(s, request.TargetAccountOverride))
                .Where(a => !string.IsNullOrWhiteSpace(a))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            foreach (var account in distinctAccounts)
            {
                cancellationToken.ThrowIfCancellationRequested();
                progress?.Report($"Validating credentials against Active Directory for '{account}'...");
                var (isValid, message) = await _adService.ValidateCredentialsAsync(
                    account,
                    request.PasswordChars,
                    cancellationToken);

                if (!isValid)
                {
                    report.AdValidationPassed = false;
                    report.AdValidationMessage = message;
                    progress?.Report(message);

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
                            Message = $"Aborted: {message}"
                        });
                    }

                    report.CompletedAt = DateTime.Now;
                    return report;
                }
            }

            report.AdValidationPassed = true;
            report.AdValidationMessage = $"AD credential pre-check passed for {distinctAccounts.Count} account(s).";
            progress?.Report(report.AdValidationMessage);
        }

        // Process services grouped by server; update SQL services before dependent services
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
                var dryMsg = isGmsa
                    ? "DRY-RUN: Would SKIP (gMSA account is managed automatically by AD)."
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
                    Success = !isGmsa,
                    Message = dryMsg
                });
                continue;
            }

            var (success, afterState, msg) = await _updater.UpdateServiceCredentialsAsync(
                svc,
                accountToUse,
                request.PasswordChars,
                request.RestartAffectedServices,
                cancellationToken);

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

    private static string ResolveAccountName(ServiceItem service, string? accountOverride)
    {
        return string.IsNullOrWhiteSpace(accountOverride)
            ? service.AccountName
            : accountOverride.Trim();
    }
}
