using System.Collections.Concurrent;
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
                    },
                    HostCredentialProvider = host =>
                    {
                        if (request.RemoteSession is not null)
                        {
                            var resolved = request.RemoteSession.ResolveForServer(host);
                            if (!string.IsNullOrWhiteSpace(resolved.Username) && !resolved.Password.IsEmpty)
                            {
                                return resolved;
                            }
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
                    // (AutomationCycleRunner can skip this redundant WMI pass right after a fresh full scan + lock acquire.)
                    report.PreFlightReachabilityChecked = true;
                    if (request.SkipPreFlightReachabilityCheck)
                    {
                        report.PreFlightReachabilityPassed = true;
                        progress?.Report($"[Stage 2/4] All {rotationServers.Count} server(s) already verified online by pre-rotation scan & lock acquisition.");
                    }
                    else
                    {
                        progress?.Report($"[Stage 2/4] Checking WMI reachability for {rotationServers.Count} server(s) in parallel before changing AD...");

                        var unreachableMessages = await CheckServersReachableInParallelAsync(
                            rotationServers,
                            request.RemoteSession,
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
                    }

                    // Write-ahead persistence: durably stage the new password BEFORE touching Active Directory!
                    // If the vault/disk write fails here, abort cleanly with AD untouched.
                    if (request.OnBeforeAdPasswordChange is not null)
                    {
                        try
                        {
                            request.OnBeforeAdPasswordChange(request.PasswordChars);
                        }
                        catch (Exception ex)
                        {
                            AppDiagnostics.Error(nameof(BatchOrchestrator), "OnBeforeAdPasswordChange write-ahead hook failed; aborting before AD change", ex);
                            var err = $"Aborted BEFORE changing AD password: could not durably stage new password in vault ({ex.Message}).";
                            report.AdPasswordChangePerformed = false;
                            report.AdPasswordChangeSucceeded = false;
                            report.AdPasswordChangeMessage = err;
                            progress?.Report(err);
                            AddAbortedOutcomes(report, targeted, request, err);
                            report.CompletedAt = DateTime.Now;
                            return report;
                        }
                    }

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

                    // Crash-safety hook: persist the newly rotated AD password immediately before updating services
                    if (request.OnAdPasswordChanged is not null)
                    {
                        try
                        {
                            request.OnAdPasswordChanged(request.PasswordChars);
                        }
                        catch (Exception ex)
                        {
                            AppDiagnostics.Error(nameof(BatchOrchestrator), "OnAdPasswordChanged persistence callback failed after AD rotation", ex);
                            progress?.Report($"WARNING: AD password changed, but post-rotation vault callback failed: {ex.Message}");
                        }
                    }

                    // Refresh in-memory Connect As session password (profile default + any matching per-server overrides)
                    if (request.RemoteSession is not null)
                    {
                        request.RemoteSession.UpdateMatchingPasswords(rotatedAccount, request.PasswordChars);
                    }

                    if (request.RemoteSession?.HasCredentials != true &&
                        AccountMatcher.Matches(request.InitiatedBy, rotatedAccount))
                    {
                        postRotationFallbackUser = rotatedAccount;
                    }

                    var adReplicationDelayMs = (request.Resilience ?? new BatchResilienceOptions()).EffectivePostAdChangeDelayMs;
                    if (adReplicationDelayMs > 0)
                    {
                        progress?.Report($"[Stage 3/4] Waiting {adReplicationDelayMs / 1000.0:0.#}s for Active Directory domain controller replication...");
                        await Task.Delay(adReplicationDelayMs, cancellationToken);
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

            var resilience = request.Resilience ?? new BatchResilienceOptions();
            var waveGroups = resilience.EnableWaveOrdering
                ? targeted
                    .GroupBy(s => TargetServer.NormalizeWave(s.ServerExecutionWave))
                    .OrderBy(g => g.Key)
                    .Select(g => (Wave: g.Key, Services: g.ToList()))
                    .ToList()
                : [(Wave: TargetServer.MinWave, Services: targeted.ToList())];

            var totalServices = targeted.Count;
            var completedCount = 0;
            var breaker = new BatchCircuitBreakerState(resilience);
            var isMultiWave = waveGroups.Count > 1;

            for (var waveIdx = 0; waveIdx < waveGroups.Count; waveIdx++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var (waveNumber, waveServices) = waveGroups[waveIdx];

                // If Global Auth Breaker or Cross-Wave Dependency Breaker tripped earlier, halt this wave cleanly
                if (!request.DryRun && breaker.TryGetGlobalHaltReason(out var globalHaltReason))
                {
                    foreach (var svc in waveServices
                        .OrderBy(s => s.ServerName, StringComparer.OrdinalIgnoreCase)
                        .ThenBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase))
                    {
                        Interlocked.Increment(ref completedCount);
                        report.Outcomes.Add(CreateHaltedOutcome(svc, request, waveNumber, globalHaltReason));
                    }

                    continue;
                }

                report.WavesExecuted++;

                // Group by server inside the wave: parallel across distinct servers (bounded).
                // Topological DAG layering guarantees e.g. MSSQLSERVER updates before SQLSERVERAGENT & SSRS,
                // while independent sibling services at the same layer can overlap their Stop/Start waits.
                var serverGroups = waveServices
                    .GroupBy(s => s.ServerName, StringComparer.OrdinalIgnoreCase)
                    .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
                    .Select(g => BuildServerDependencyLayers(g))
                    .ToList();

                if (isMultiWave)
                {
                    progress?.Report($"[Wave {waveNumber}] {(request.DryRun ? "Previewing" : "Updating")} {waveServices.Count} service(s) across {serverGroups.Count} server(s)...");
                }

                using var serverThrottle = new SemaphoreSlim(_maxParallelServers);
                var serverTasks = serverGroups.Select(async serverLayers =>
                {
                    await serverThrottle.WaitAsync(cancellationToken);
                    try
                    {
                        var serverName = serverLayers.Count > 0 && serverLayers[0].Count > 0
                            ? serverLayers[0][0].ServerName
                            : string.Empty;
                        using var serverSession = !request.DryRun &&
                                                  !string.IsNullOrEmpty(serverName) &&
                                                  _updater is IPhaseSplitServiceUpdater splitSessionUpdater
                            ? splitSessionUpdater.BeginServerBatchSession(serverName)
                            : null;

                        var serverOutcomes = await ProcessSingleServerLayersAsync(
                            serverLayers,
                            request,
                            resilience,
                            breaker,
                            waveNumber,
                            isMultiWave,
                            totalServices,
                            () => Interlocked.Increment(ref completedCount),
                            progress,
                            cancellationToken);

                        if (!request.DryRun && request.OnServerCompleted is not null && !string.IsNullOrEmpty(serverName))
                        {
                            try
                            {
                                request.OnServerCompleted(serverName, serverOutcomes);
                            }
                            catch (Exception ex)
                            {
                                AppDiagnostics.Warn(nameof(BatchOrchestrator), $"OnServerCompleted checkpoint callback failed for '{serverName}'", ex);
                            }
                        }

                        return serverOutcomes;
                    }
                    finally
                    {
                        serverThrottle.Release();
                    }
                }).ToList();

                var perServerOutcomes = await Task.WhenAll(serverTasks);
                var waveOutcomes = new List<ServiceUpdateOutcome>(waveServices.Count);

                // Merge in deterministic order (by wave, server, then display name) for clean audit reports
                foreach (var list in perServerOutcomes)
                {
                    waveOutcomes.AddRange(list);
                    report.Outcomes.AddRange(list);
                }

                var hasNextWave = waveIdx < waveGroups.Count - 1;
                if (!request.DryRun && hasNextWave)
                {
                    var waveFailures = waveOutcomes.Where(o => !o.Success && !o.Skipped).ToList();
                    if (resilience.EnableWaveDependencyBreaker && waveFailures.Count > 0)
                    {
                        var sample = string.Join(
                            ", ",
                            waveFailures.Take(3).Select(f => $"{f.ServerName}/{f.ServiceName}"));
                        var more = waveFailures.Count > 3 ? $" (+{waveFailures.Count - 3} more)" : string.Empty;
                        var waveTripMsg =
                            $"Wave {waveNumber} Dependency Circuit Breaker tripped: {waveFailures.Count} service(s) failed ({sample}{more}). " +
                            $"Holding Wave {waveGroups[waveIdx + 1].Wave}+ to prevent dependent service crashes.";
                        breaker.TripGlobal(waveTripMsg);
                        progress?.Report($"[CIRCUIT BREAKER] {waveTripMsg}");
                    }
                    else if (!breaker.IsGloballyTripped &&
                             request.RestartAffectedServices &&
                             resilience.EffectiveInterWaveDelayMs > 0)
                    {
                        var delayMs = resilience.EffectiveInterWaveDelayMs;
                        progress?.Report($"[Wave {waveNumber}] Healthy — waiting {delayMs / 1000.0:0.#}s stabilization before Wave {waveGroups[waveIdx + 1].Wave}...");
                        await Task.Delay(delayMs, cancellationToken);
                    }
                }
            }

            if (breaker.TryGetGlobalHaltReason(out var finalBreakerReason))
            {
                report.CircuitBreakerTripped = true;
                report.CircuitBreakerReason = finalBreakerReason;
            }
            else if (breaker.TryGetSummaryWarning(out var serverBreakerSummary))
            {
                report.CircuitBreakerTripped = true;
                report.CircuitBreakerReason = serverBreakerSummary;
            }

            report.CompletedAt = DateTime.Now;
            var skippedSuffix = report.SkippedCount > 0 ? $", {report.SkippedCount} skipped (gMSA)" : string.Empty;
            var retrySuffix = report.TotalRetryCount > 0 ? $", {report.TotalRetryCount} retry(s)" : string.Empty;
            var breakerSuffix = report.CircuitBreakerTripped ? " [CIRCUIT BREAKER TRIPPED]" : string.Empty;
            progress?.Report($"Batch complete: {report.SucceededCount}/{report.TotalTargeted} succeeded{skippedSuffix}, {report.FailedCount} failed{retrySuffix}.{breakerSuffix}");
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
        RemoteCredentialSession? remoteSession,
        CancellationToken cancellationToken)
    {
        using var throttle = new SemaphoreSlim(_maxParallelServers);
        var checks = distinctServers.Select(async srv =>
        {
            await throttle.WaitAsync(cancellationToken);
            try
            {
                var (remoteUser, remotePwd) = remoteSession is not null
                    ? remoteSession.ResolveForServer(srv)
                    : (null, ReadOnlyMemory<char>.Empty);

                return await _updater.CheckServerReachableAsync(
                    srv,
                    remoteUser,
                    remotePwd,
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

    private const int MaxParallelRestartsPerServer = 4;
    private const string RestartNotRequestedSuffix = " Restart not requested (new password takes effect on next restart).";

    private async Task<List<ServiceUpdateOutcome>> ProcessSingleServerLayersAsync(
        IReadOnlyList<List<ServiceItem>> serverLayers,
        BatchUpdateRequest request,
        BatchResilienceOptions resilience,
        BatchCircuitBreakerState breaker,
        int waveNumber,
        bool showWaveTag,
        int totalServices,
        Func<int> nextProgressIndex,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var totalOnServer = serverLayers.Sum(l => l.Count);
        var outcomes = new List<ServiceUpdateOutcome>(totalOnServer);
        var stoppedByParentOnServer = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        string? serverUnreachableReason = null;
        var maxAttempts = 1 + resilience.EffectiveMaxRetries;
        var baseDelayMs = resilience.EffectiveBaseRetryDelayMs;

        // O(M) single-allocation set of remaining non-gMSA services on this server (replaces O(M^2) inner rebuild).
        var remainingNonGmsa = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!request.DryRun)
        {
            foreach (var layer in serverLayers)
            {
                foreach (var item in layer)
                {
                    var acct = ResolveAccountName(item, request.TargetAccountOverride);
                    if (!AccountMatcher.IsGmsaAccount(acct))
                    {
                        remainingNonGmsa.Add(item.ServiceName);
                    }
                }
            }
        }

        var splitUpdater = !request.DryRun && request.RestartAffectedServices
            ? _updater as IPhaseSplitServiceUpdater
            : null;

        for (var layerIdx = 0; layerIdx < serverLayers.Count; layerIdx++)
        {
            var layer = serverLayers[layerIdx];
            var usePhaseSplitParallelRestart = splitUpdater is not null && layer.Count > 1;

            if (!usePhaseSplitParallelRestart)
            {
                foreach (var svc in layer)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    remainingNonGmsa.Remove(svc.ServiceName);

                    var (outcome, unreachableTrip) = await ExecuteSingleServiceFullAsync(
                        svc,
                        request,
                        resilience,
                        breaker,
                        waveNumber,
                        showWaveTag,
                        totalServices,
                        nextProgressIndex,
                        progress,
                        remainingNonGmsa,
                        stoppedByParentOnServer,
                        serverUnreachableReason,
                        maxAttempts,
                        baseDelayMs,
                        cancellationToken);

                    if (unreachableTrip is not null)
                    {
                        serverUnreachableReason ??= unreachableTrip;
                    }

                    outcomes.Add(outcome);
                }

                continue;
            }

            // Phase-split layer execution (live WmiServiceUpdater, >= 2 independent siblings in same DAG layer):
            // Remove all services in the current layer so DeferredDependentServices contains strictly later layers.
            foreach (var svc in layer)
            {
                remainingNonGmsa.Remove(svc.ServiceName);
            }

            IReadOnlySet<string>? laterLayerDeferred = remainingNonGmsa.Count > 0
                ? new HashSet<string>(remainingNonGmsa, StringComparer.OrdinalIgnoreCase)
                : null;

            // Phase A: Fast serialized credential config writes (avoids SCM/SQL WMI config lock races)
            var layerOutcomes = new ServiceUpdateOutcome?[layer.Count];
            var readyForParallelRestart = new List<(int SlotIndex, ServiceItem Service, string AccountUsed, string BeforeState, string UpdateMsg, int AttemptsUsed, string? RemoteUser, ReadOnlyMemory<char> RemotePwd)>(layer.Count);

            for (var i = 0; i < layer.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var svc = layer[i];
                var stepIndex = nextProgressIndex();
                var accountToUse = ResolveAccountName(svc, request.TargetAccountOverride);
                var beforeState = svc.State;
                var serverTag = svc.EffectiveServerTitle;
                var wavePrefix = showWaveTag ? $"[Wave {waveNumber}] " : string.Empty;

                if (breaker.TryGetGlobalHaltReason(out var globalHaltReason))
                {
                    layerOutcomes[i] = CreateHaltedOutcome(svc, request, waveNumber, globalHaltReason);
                    continue;
                }

                if (serverUnreachableReason is not null)
                {
                    layerOutcomes[i] = CreateHaltedOutcome(svc, request, waveNumber, serverUnreachableReason);
                    continue;
                }

                progress?.Report($"[{stepIndex}/{totalServices}] {wavePrefix}{serverTag} -> {svc.DisplayName} ({svc.UpdateStrategyLabel})");

                if (AccountMatcher.IsGmsaAccount(accountToUse))
                {
                    layerOutcomes[i] = CreateGmsaSkippedOutcome(svc, accountToUse, request.RestartAffectedServices, waveNumber);
                    continue;
                }

                var (effectiveRemoteUser, effectiveRemotePwd) = ResolveRemoteAuth(request, svc.ServerName, accountToUse);
                var (cfgSuccess, cfgAfterState, cfgMsg, cfgAttempts, cfgCategory, cfgHaltedOutcome) = await ExecuteWithTransientRetriesAsync(
                    svc,
                    request,
                    resilience,
                    breaker,
                    waveNumber,
                    maxAttempts,
                    baseDelayMs,
                    progress,
                    () => splitUpdater!.UpdateServiceCredentialsAsync(
                        svc,
                        accountToUse,
                        request.PasswordChars,
                        restartService: false,
                        restartContext: null,
                        remoteAuthAccount: effectiveRemoteUser,
                        remoteAuthPassword: effectiveRemotePwd,
                        cancellationToken: cancellationToken),
                    cancellationToken);

                if (cfgHaltedOutcome is not null)
                {
                    layerOutcomes[i] = cfgHaltedOutcome;
                    continue;
                }

                if (!cfgSuccess)
                {
                    var unreachable = RecordFailureAndMaybeTripBreakers(svc, cfgCategory, cfgMsg, resilience, breaker, progress);
                    if (unreachable is not null)
                    {
                        serverUnreachableReason ??= unreachable;
                    }

                    layerOutcomes[i] = BuildFinalOutcome(svc, accountToUse, beforeState, cfgAfterState, request.RestartAffectedServices, waveNumber, cfgAttempts, false, cfgMsg, maxAttempts);
                    continue;
                }

                var cleanedUpdateMsg = cfgMsg.EndsWith(RestartNotRequestedSuffix, StringComparison.Ordinal)
                    ? cfgMsg[..^RestartNotRequestedSuffix.Length]
                    : cfgMsg;

                var shouldRestartThis = ShouldRestartService(request, svc) ||
                                        stoppedByParentOnServer.ContainsKey(svc.ServiceName);
                if (!shouldRestartThis)
                {
                    var noRestartMsg = $"{cleanedUpdateMsg} Password-only policy — restart skipped.".Trim();
                    layerOutcomes[i] = BuildFinalOutcome(svc, accountToUse, beforeState, cfgAfterState, false, waveNumber, cfgAttempts, true, noRestartMsg, maxAttempts);
                    continue;
                }

                readyForParallelRestart.Add((i, svc, accountToUse, beforeState, cleanedUpdateMsg, cfgAttempts, effectiveRemoteUser, effectiveRemotePwd));
            }

            // Phase B: Parallel bounded Stop/Start waits across independent siblings (2x-4x faster restarts!)
            if (readyForParallelRestart.Count > 0)
            {
                if (readyForParallelRestart.Count > 1)
                {
                    var wavePrefix = showWaveTag ? $"[Wave {waveNumber}] " : string.Empty;
                    progress?.Report($"{wavePrefix}{readyForParallelRestart[0].Service.EffectiveServerTitle} -> Restarting {readyForParallelRestart.Count} independent service(s) concurrently...");
                }

                using var restartThrottle = new SemaphoreSlim(Math.Min(MaxParallelRestartsPerServer, readyForParallelRestart.Count));
                var restartTasks = readyForParallelRestart.Select(async item =>
                {
                    await restartThrottle.WaitAsync(cancellationToken);
                    try
                    {
                        if (breaker.TryGetGlobalHaltReason(out var haltedBeforeRestart))
                        {
                            layerOutcomes[item.SlotIndex] = CreateHaltedOutcome(item.Service, request, waveNumber, haltedBeforeRestart);
                            return;
                        }

                        var restartContext = new ServiceRestartContext
                        {
                            DeferredDependentServices = laterLayerDeferred,
                            OnDeferredDependentStopped = depName => stoppedByParentOnServer.TryAdd(depName, 0),
                            WasStoppedByBatchParent = stoppedByParentOnServer.ContainsKey(item.Service.ServiceName)
                        };

                        var (restartSuccess, afterState, restartMsg, restartAttempts, restartCategory, restartHalted) =
                            await ExecuteWithTransientRetriesAsync(
                                item.Service,
                                request,
                                resilience,
                                breaker,
                                waveNumber,
                                maxAttempts,
                                baseDelayMs,
                                progress,
                                () => splitUpdater!.RestartServiceOnlyAsync(
                                    item.Service,
                                    restartContext,
                                    remoteAuthAccount: item.RemoteUser,
                                    remoteAuthPassword: item.RemotePwd,
                                    cancellationToken: cancellationToken),
                                cancellationToken);

                        if (restartHalted is not null)
                        {
                            layerOutcomes[item.SlotIndex] = restartHalted;
                            return;
                        }

                        var combinedMsg = $"{item.UpdateMsg} {restartMsg}".Trim();
                        var totalAttempts = Math.Max(item.AttemptsUsed, restartAttempts);

                        if (!restartSuccess)
                        {
                            var unreachable = RecordFailureAndMaybeTripBreakers(item.Service, restartCategory, combinedMsg, resilience, breaker, progress);
                            if (unreachable is not null)
                            {
                                Interlocked.CompareExchange(ref serverUnreachableReason, unreachable, null);
                            }
                        }

                        layerOutcomes[item.SlotIndex] = BuildFinalOutcome(
                            item.Service,
                            item.AccountUsed,
                            item.BeforeState,
                            afterState,
                            request.RestartAffectedServices,
                            waveNumber,
                            totalAttempts,
                            restartSuccess,
                            combinedMsg,
                            maxAttempts);
                    }
                    finally
                    {
                        restartThrottle.Release();
                    }
                }).ToList();

                await Task.WhenAll(restartTasks);
            }

            foreach (var outcome in layerOutcomes)
            {
                if (outcome is not null)
                {
                    outcomes.Add(outcome);
                }
            }
        }

        return outcomes;
    }

    private async Task<(ServiceUpdateOutcome Outcome, string? UnreachableTrip)> ExecuteSingleServiceFullAsync(
        ServiceItem svc,
        BatchUpdateRequest request,
        BatchResilienceOptions resilience,
        BatchCircuitBreakerState breaker,
        int waveNumber,
        bool showWaveTag,
        int totalServices,
        Func<int> nextProgressIndex,
        IProgress<string>? progress,
        HashSet<string> remainingNonGmsa,
        ConcurrentDictionary<string, byte> stoppedByParentOnServer,
        string? serverUnreachableReason,
        int maxAttempts,
        int baseDelayMs,
        CancellationToken cancellationToken)
    {
        var stepIndex = nextProgressIndex();
        var accountToUse = ResolveAccountName(svc, request.TargetAccountOverride);
        var beforeState = svc.State;
        var serverTag = svc.EffectiveServerTitle;
        var wavePrefix = showWaveTag ? $"[Wave {waveNumber}] " : string.Empty;

        if (!request.DryRun && breaker.TryGetGlobalHaltReason(out var globalHaltReason))
        {
            return (CreateHaltedOutcome(svc, request, waveNumber, globalHaltReason), null);
        }

        if (!request.DryRun && serverUnreachableReason is not null)
        {
            return (CreateHaltedOutcome(svc, request, waveNumber, serverUnreachableReason), null);
        }

        progress?.Report($"[{stepIndex}/{totalServices}] {wavePrefix}{(request.DryRun ? "[DRY-RUN] " : string.Empty)}{serverTag} -> {svc.DisplayName} ({svc.UpdateStrategyLabel})");

        var isGmsa = AccountMatcher.IsGmsaAccount(accountToUse);
        var shouldRestart = ShouldRestartService(request, svc) ||
                            stoppedByParentOnServer.ContainsKey(svc.ServiceName);

        if (request.DryRun)
        {
            var isSqlBlocked = svc.Kind == ServiceKind.SqlServerService && string.IsNullOrWhiteSpace(svc.SqlWmiNamespace);
            var upnNote = svc.Kind == ServiceKind.SqlServerService && !isSqlBlocked && AccountMatcher.IsUpnFormat(accountToUse)
                ? " (UPN will be normalized to DOMAIN\\user for SQL WMI)"
                : string.Empty;
            var dryMsg = isGmsa
                ? "DRY-RUN: Would SKIP (gMSA account is managed automatically by AD)."
                : isSqlBlocked
                    ? "DRY-RUN: BLOCKED for safety (SQL Server WMI namespace unavailable; will not fall back to Win32_Service)."
                    : $"DRY-RUN: {wavePrefix}Would update '{svc.ServiceName}' on '{svc.ServerName}' via {svc.UpdateStrategyLabel}{upnNote}" +
                      (shouldRestart ? " and restart service." : " (no restart).");

            return (new ServiceUpdateOutcome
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
                RestartRequested = shouldRestart,
                ExecutionWave = waveNumber,
                Attempts = 1,
                Success = !isGmsa && !isSqlBlocked,
                Skipped = isGmsa,
                Message = dryMsg
            }, null);
        }

        if (isGmsa)
        {
            return (CreateGmsaSkippedOutcome(svc, accountToUse, shouldRestart, waveNumber), null);
        }

        var (effectiveRemoteUser, effectiveRemotePwd) = ResolveRemoteAuth(request, svc.ServerName, accountToUse);
        var restartContext = new ServiceRestartContext
        {
            DeferredDependentServices = remainingNonGmsa.Count > 0 ? remainingNonGmsa : null,
            OnDeferredDependentStopped = depName => stoppedByParentOnServer.TryAdd(depName, 0),
            WasStoppedByBatchParent = stoppedByParentOnServer.ContainsKey(svc.ServiceName)
        };

        var (finalSuccess, finalAfterState, finalMessage, attemptsUsed, lastCategory, haltedOutcome) =
            await ExecuteWithTransientRetriesAsync(
                svc,
                request,
                resilience,
                breaker,
                waveNumber,
                maxAttempts,
                baseDelayMs,
                progress,
                () => _updater.UpdateServiceCredentialsAsync(
                    svc,
                    accountToUse,
                    request.PasswordChars,
                    shouldRestart,
                    restartContext,
                    remoteAuthAccount: effectiveRemoteUser,
                    remoteAuthPassword: effectiveRemotePwd,
                    cancellationToken: cancellationToken),
                cancellationToken);

        if (haltedOutcome is not null)
        {
            return (haltedOutcome, null);
        }

        string? unreachableTrip = null;
        if (!finalSuccess)
        {
            unreachableTrip = RecordFailureAndMaybeTripBreakers(svc, lastCategory, finalMessage, resilience, breaker, progress);
        }

        return (BuildFinalOutcome(
            svc,
            accountToUse,
            beforeState,
            finalAfterState,
            shouldRestart,
            waveNumber,
            attemptsUsed,
            finalSuccess,
            finalMessage,
            maxAttempts), unreachableTrip);
    }

    private static bool ShouldRestartService(BatchUpdateRequest request, ServiceItem svc) =>
        request.RestartAffectedServices &&
        (request.NoRestartServiceKeys is null || !request.NoRestartServiceKeys.Contains(svc.UniqueKey));

    private static async Task<(bool Success, string AfterState, string Message, int Attempts, FailureCategory Category, ServiceUpdateOutcome? HaltedOutcome)> ExecuteWithTransientRetriesAsync(
        ServiceItem svc,
        BatchUpdateRequest request,
        BatchResilienceOptions resilience,
        BatchCircuitBreakerState breaker,
        int waveNumber,
        int maxAttempts,
        int baseDelayMs,
        IProgress<string>? progress,
        Func<Task<(bool Success, string AfterState, string Message)>> action,
        CancellationToken cancellationToken)
    {
        var attemptsUsed = 0;
        var finalSuccess = false;
        var finalAfterState = svc.State;
        var finalMessage = string.Empty;
        var lastCategory = FailureCategory.None;
        var serverTag = svc.EffectiveServerTitle;

        for (var attempt = 1; attempt <= maxAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            attemptsUsed = attempt;

            if (attempt > 1)
            {
                var delayMs = ComputeExponentialBackoffMs(baseDelayMs, retryNumber: attempt - 1);
                progress?.Report($"[Retry {attempt - 1}/{resilience.EffectiveMaxRetries}] {serverTag} -> {svc.DisplayName} (waiting {delayMs / 1000.0:0.#}s after transient error)...");
                if (delayMs > 0)
                {
                    await Task.Delay(delayMs, cancellationToken);
                }

                if (breaker.TryGetGlobalHaltReason(out var haltedDuringWait))
                {
                    return (false, svc.State, haltedDuringWait, attemptsUsed, lastCategory, CreateHaltedOutcome(svc, request, waveNumber, haltedDuringWait));
                }
            }

            try
            {
                var (success, afterState, msg) = await action();
                finalSuccess = success;
                finalAfterState = afterState;
                finalMessage = msg;

                if (success)
                {
                    lastCategory = FailureCategory.None;
                    break;
                }

                lastCategory = ResilienceClassifier.Classify(msg);
                if (!ResilienceClassifier.ShouldRetry(lastCategory))
                {
                    break;
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                AppDiagnostics.Error(nameof(BatchOrchestrator), $"Error updating '{svc.ServiceName}' on '{svc.ServerName}' (attempt {attempt}/{maxAttempts})", ex);
                finalSuccess = false;
                finalAfterState = svc.State;
                finalMessage = $"Unexpected error: {ex.Message}";
                lastCategory = ResilienceClassifier.Classify(ex.Message, ex);

                if (!ResilienceClassifier.ShouldRetry(lastCategory))
                {
                    break;
                }
            }
        }

        return (finalSuccess, finalAfterState, finalMessage, attemptsUsed, lastCategory, null);
    }

    private static string? RecordFailureAndMaybeTripBreakers(
        ServiceItem svc,
        FailureCategory category,
        string errorMessage,
        BatchResilienceOptions resilience,
        BatchCircuitBreakerState breaker,
        IProgress<string>? progress)
    {
        if (category == FailureCategory.AuthenticationOrLockout)
        {
            if (breaker.RecordAuthFailure(svc.ServerName, svc.ServiceName, errorMessage, out var authTripMsg))
            {
                progress?.Report($"[CIRCUIT BREAKER] {authTripMsg}");
            }
        }
        else if (category == FailureCategory.ServerUnreachable && resilience.EnableServerUnreachableBreaker)
        {
            var reason =
                $"Server Unreachable Circuit Breaker tripped for '{svc.ServerName}' after '{svc.ServiceName}' failed ({errorMessage}). Skipping remaining services on this server.";
            breaker.RecordServerUnreachableTrip(svc.ServerName, reason);
            progress?.Report($"[CIRCUIT BREAKER] {reason}");
            return reason;
        }

        return null;
    }

    private static ServiceUpdateOutcome CreateGmsaSkippedOutcome(
        ServiceItem svc,
        string accountToUse,
        bool restartRequested,
        int waveNumber) => new()
        {
            Timestamp = DateTime.Now,
            ServerName = svc.ServerName,
            ServiceName = svc.ServiceName,
            DisplayName = svc.DisplayName,
            ServiceKind = svc.Kind,
            AccountUsed = accountToUse,
            UpdateMethod = svc.UpdateStrategyLabel,
            BeforeState = svc.State,
            AfterState = svc.State,
            WasDryRun = false,
            RestartRequested = restartRequested,
            ExecutionWave = waveNumber,
            Attempts = 1,
            Success = false,
            Skipped = true,
            Message = "Skipped: gMSA account is managed automatically by Active Directory."
        };

    private static ServiceUpdateOutcome BuildFinalOutcome(
        ServiceItem svc,
        string accountToUse,
        string beforeState,
        string afterState,
        bool restartRequested,
        int waveNumber,
        int attemptsUsed,
        bool success,
        string message,
        int maxAttempts)
    {
        var messageWithAttempts = attemptsUsed > 1
            ? $"{message} (succeeded on attempt {attemptsUsed}/{maxAttempts})"
            : message;
        if (!success && attemptsUsed > 1)
        {
            messageWithAttempts = $"{message} (failed after {attemptsUsed} attempt(s))";
        }

        return new ServiceUpdateOutcome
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
            RestartRequested = restartRequested,
            ExecutionWave = waveNumber,
            Attempts = attemptsUsed,
            Success = success,
            Message = messageWithAttempts
        };
    }

    private static ServiceUpdateOutcome CreateHaltedOutcome(
        ServiceItem svc,
        BatchUpdateRequest request,
        int waveNumber,
        string haltReason) => new()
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
            ExecutionWave = waveNumber,
            Attempts = 0,
            Success = false,
            CircuitBreakerHalted = true,
            Message = $"Halted by Circuit Breaker: {haltReason}"
        };

    private sealed class BatchCircuitBreakerState
    {
        private readonly int _authThreshold;
        private readonly object _sync = new();
        private readonly List<string> _trippedServers = new();
        private int _authFailureCount;
        private string? _globalHaltReason;

        public BatchCircuitBreakerState(BatchResilienceOptions options)
        {
            _authThreshold = options.EffectiveAuthThreshold;
        }

        public bool IsGloballyTripped
        {
            get
            {
                lock (_sync)
                {
                    return _globalHaltReason is not null;
                }
            }
        }

        public bool TryGetGlobalHaltReason(out string reason)
        {
            lock (_sync)
            {
                if (_globalHaltReason is not null)
                {
                    reason = _globalHaltReason;
                    return true;
                }
            }

            reason = string.Empty;
            return false;
        }

        public void TripGlobal(string reason)
        {
            lock (_sync)
            {
                _globalHaltReason ??= reason;
            }
        }

        public bool RecordAuthFailure(string serverName, string serviceName, string errorMessage, out string tripMessage)
        {
            var count = Interlocked.Increment(ref _authFailureCount);
            if (count >= _authThreshold)
            {
                var msg =
                    $"Auth/Lockout Circuit Breaker tripped after {count} authentication failure(s) " +
                    $"(latest: {serverName}/{serviceName} — {errorMessage}). Halting remaining servers to prevent AD lockout.";
                lock (_sync)
                {
                    if (_globalHaltReason is null)
                    {
                        _globalHaltReason = msg;
                        tripMessage = msg;
                        return true;
                    }
                }
            }

            tripMessage = string.Empty;
            return false;
        }

        public void RecordServerUnreachableTrip(string serverName, string reason)
        {
            lock (_sync)
            {
                if (!_trippedServers.Contains(serverName, StringComparer.OrdinalIgnoreCase))
                {
                    _trippedServers.Add(serverName);
                }
            }
        }

        public bool TryGetSummaryWarning(out string warning)
        {
            lock (_sync)
            {
                if (_trippedServers.Count > 0)
                {
                    warning = $"Server Unreachable Circuit Breaker tripped on {_trippedServers.Count} offline server(s): {string.Join(", ", _trippedServers)} (healthy servers continued).";
                    return true;
                }
            }

            warning = string.Empty;
            return false;
        }
    }

    private static (string? User, ReadOnlyMemory<char> Password) ResolveRemoteAuth(
        BatchUpdateRequest request,
        string serverName,
        string accountToUse)
    {
        if (request.RemoteSession is not null)
        {
            var (resolvedUser, resolvedPwd) = request.RemoteSession.ResolveForServer(serverName);
            if (!string.IsNullOrWhiteSpace(resolvedUser) && !resolvedPwd.IsEmpty)
            {
                return AccountMatcher.Matches(resolvedUser, accountToUse)
                    ? (accountToUse, request.PasswordChars)
                    : (resolvedUser, resolvedPwd);
            }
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
        var seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var svc in services)
        {
            var acct = ResolveAccountName(svc, accountOverride);
            if (string.IsNullOrWhiteSpace(acct))
            {
                continue;
            }

            var key = AccountMatcher.GetCanonicalKey(acct);
            if (seenKeys.Add(key))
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
                ExecutionWave = TargetServer.NormalizeWave(svc.ServerExecutionWave),
                Attempts = 0,
                Success = false,
                Message = message
            });
        }
    }

    public static int ComputeExponentialBackoffMs(int baseDelayMs, int retryNumber)
    {
        if (baseDelayMs <= 0)
        {
            return 0;
        }

        var exp = Math.Clamp(retryNumber - 1, 0, 6);
        var raw = (long)baseDelayMs << exp;
        var capped = (int)Math.Min(60_000, raw);
        var jitter = capped >= 100 ? Random.Shared.Next(0, Math.Max(1, capped / 5)) : 0;
        return Math.Min(60_000, capped + jitter);
    }

    private static string ResolveAccountName(ServiceItem service, string? accountOverride)
    {
        return string.IsNullOrWhiteSpace(accountOverride)
            ? service.AccountName
            : accountOverride.Trim();
    }

    /// <summary>
    /// Partitions services on a single server into O((M + E) log M) topological DAG layers so
    /// every parent service (and any SQL Server Engine before co-located SQL BI/Agent services)
    /// completes strictly before its dependents, while independent siblings within the same layer
    /// can safely overlap their Stop/Start restart waits.
    /// </summary>
    public static List<List<ServiceItem>> BuildServerDependencyLayers(IEnumerable<ServiceItem> services)
    {
        var list = services
            .OrderByDescending(IsSqlEngineService)
            .ThenByDescending(s => s.DependentServices.Count)
            .ThenBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (list.Count == 0)
        {
            return new List<List<ServiceItem>>();
        }

        if (list.Count == 1)
        {
            return [list];
        }

        var byName = new Dictionary<string, int>(list.Count, StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < list.Count; i++)
        {
            byName.TryAdd(list[i].ServiceName, i);
        }

        var inDegree = new int[list.Count];
        var children = new HashSet<int>[list.Count];
        for (var i = 0; i < list.Count; i++)
        {
            children[i] = new HashSet<int>();
        }

        // 1. Explicit Windows SCM dependency edges
        for (var parentIdx = 0; parentIdx < list.Count; parentIdx++)
        {
            foreach (var depName in list[parentIdx].DependentServices)
            {
                if (byName.TryGetValue(depName, out var childIdx) &&
                    childIdx != parentIdx &&
                    children[parentIdx].Add(childIdx))
                {
                    inDegree[childIdx]++;
                }
            }
        }

        // 2. Implicit SQL Engine -> co-located SQL BI/Reporting/Agent ordering (e.g., SSRS/SSAS/SSIS
        // need MSSQLSERVER online before restarting even without a hard SCM dependency edge).
        var sqlEngineIndices = new List<int>();
        for (var i = 0; i < list.Count; i++)
        {
            if (IsSqlEngineService(list[i]))
            {
                sqlEngineIndices.Add(i);
            }
        }

        if (sqlEngineIndices.Count > 0)
        {
            foreach (var engineIdx in sqlEngineIndices)
            {
                for (var otherIdx = 0; otherIdx < list.Count; otherIdx++)
                {
                    if (otherIdx == engineIdx ||
                        IsSqlEngineService(list[otherIdx]) ||
                        list[otherIdx].Kind != ServiceKind.SqlServerService ||
                        children[otherIdx].Contains(engineIdx))
                    {
                        continue;
                    }

                    if (children[engineIdx].Add(otherIdx))
                    {
                        inDegree[otherIdx]++;
                    }
                }
            }
        }

        var layers = new List<List<ServiceItem>>();
        var visited = new bool[list.Count];
        var processedCount = 0;
        var currentQueue = new PriorityQueue<int, int>();

        for (var i = 0; i < list.Count; i++)
        {
            if (inDegree[i] == 0)
            {
                currentQueue.Enqueue(i, i);
            }
        }

        while (processedCount < list.Count)
        {
            if (currentQueue.Count == 0)
            {
                // Cycle fallback: pick highest-priority remaining node into its own layer
                for (var i = 0; i < list.Count; i++)
                {
                    if (!visited[i])
                    {
                        currentQueue.Enqueue(i, i);
                        break;
                    }
                }
            }

            var layer = new List<ServiceItem>(currentQueue.Count);
            var nextQueue = new PriorityQueue<int, int>();

            while (currentQueue.Count > 0)
            {
                var idx = currentQueue.Dequeue();
                if (visited[idx])
                {
                    continue;
                }

                visited[idx] = true;
                processedCount++;
                layer.Add(list[idx]);

                foreach (var childIdx in children[idx])
                {
                    if (visited[childIdx])
                    {
                        continue;
                    }

                    inDegree[childIdx] = Math.Max(0, inDegree[childIdx] - 1);
                    if (inDegree[childIdx] == 0)
                    {
                        nextQueue.Enqueue(childIdx, childIdx);
                    }
                }
            }

            if (layer.Count > 0)
            {
                layers.Add(layer);
            }

            currentQueue = nextQueue;
        }

        return layers;
    }

    private static bool IsSqlEngineService(ServiceItem svc)
    {
        var name = svc.ServiceName?.Trim() ?? string.Empty;
        return name.Equals("MSSQLSERVER", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("MSSQL$", StringComparison.OrdinalIgnoreCase);
    }
}
