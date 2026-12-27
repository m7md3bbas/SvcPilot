using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

public enum PreflightSeverity
{
    Pass = 0,
    Warning = 1,
    Fail = 2
}

public sealed record PreflightCheckItem(string Category, PreflightSeverity Severity, string Message);

public sealed class PreflightCheckReport
{
    public DateTime CheckedAt { get; init; } = DateTime.Now;
    public string TargetAccount { get; set; } = string.Empty;
    public List<PreflightCheckItem> Items { get; } = new();
    public List<NonServiceConsumerFinding> ConsumerFindings { get; } = new();

    public int FailCount => Items.Count(i => i.Severity == PreflightSeverity.Fail);
    public int WarningCount => Items.Count(i => i.Severity == PreflightSeverity.Warning);
    public int PassCount => Items.Count(i => i.Severity == PreflightSeverity.Pass);
    public bool Passed => FailCount == 0;
}

/// <summary>
/// Read-only end-to-end readiness validator (<c>SvcPilot.Service.exe --preflight-check</c>).
/// Verifies configuration, timezone, vault secrets, Active Directory health & credentials,
/// server WMI reachability, SQL Server WMI namespace availability, SMTP settings, and
/// non-service consumers (Scheduled Tasks & IIS App Pools) without changing any password or service.
/// </summary>
public sealed class PreflightCheckRunner
{
    private readonly IServiceScanner _scanner;
    private readonly IActiveDirectoryService _adService;
    private readonly IMachineVaultStore _vault;
    private readonly INonServiceConsumerScanner? _consumerScanner;

    public PreflightCheckRunner(
        IServiceScanner scanner,
        IActiveDirectoryService adService,
        IMachineVaultStore vault,
        INonServiceConsumerScanner? consumerScanner = null)
    {
        _scanner = scanner;
        _adService = adService;
        _vault = vault;
        _consumerScanner = consumerScanner;
    }

    public async Task<PreflightCheckReport> RunAsync(
        AutomationConfig config,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var report = new PreflightCheckReport
        {
            TargetAccount = config.TargetAccount?.Trim() ?? string.Empty
        };

        // 1. Config & TimeZone validation
        if (string.IsNullOrWhiteSpace(report.TargetAccount))
        {
            report.Items.Add(new PreflightCheckItem("Config", PreflightSeverity.Fail, "TargetAccount is empty in automation.json."));
            return report;
        }

        if (AccountMatcher.IsGmsaAccount(report.TargetAccount))
        {
            report.Items.Add(new PreflightCheckItem("Config", PreflightSeverity.Fail,
                $"TargetAccount '{report.TargetAccount}' is a gMSA account — Active Directory manages its password automatically; no rotation service needed."));
            return report;
        }

        report.Items.Add(new PreflightCheckItem("Config", PreflightSeverity.Pass,
            $"TargetAccount='{report.TargetAccount}', Enabled={config.Enabled}, PreferredDay={config.PreferredRotationDay} ({config.RotationWindowStartHour:D2}:00–{config.RotationWindowEndHour:D2}:00)."));

        if (!string.IsNullOrWhiteSpace(config.TimeZoneId))
        {
            try
            {
                var tz = TimeZoneInfo.FindSystemTimeZoneById(config.TimeZoneId.Trim());
                report.Items.Add(new PreflightCheckItem("Schedule", PreflightSeverity.Pass, $"TimeZoneId '{tz.Id}' ({tz.DisplayName}) resolved cleanly."));
            }
            catch (Exception ex)
            {
                report.Items.Add(new PreflightCheckItem("Schedule", PreflightSeverity.Fail, $"Invalid TimeZoneId '{config.TimeZoneId}': {ex.Message}"));
            }
        }

        // 2. Check for any incomplete active job checkpoint
        var activeJobPath = AutomationCycleRunner.ResolveCompanionPath(config.ActiveJobFilePath, "active-job.json", config.StateFilePath);
        var activeJob = RotationJobStore.LoadActiveJob(activeJobPath);
        if (activeJob is not null && activeJob.Phase != RotationJobPhase.Completed)
        {
            report.Items.Add(new PreflightCheckItem("Recovery", PreflightSeverity.Warning,
                $"Incomplete rotation job '{activeJob.JobId}' exists (Phase={activeJob.Phase}, Remaining={activeJob.PendingOrFailedCount}/{activeJob.Services.Count}). Next cycle will reconcile it automatically."));
        }

        // 3. Vault verification
        char[] currentAdPwd = Array.Empty<char>();
        using var remoteSession = new RemoteCredentialSession();

        try
        {
            if (!_vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out var vaultAdUser, out currentAdPwd) || currentAdPwd.Length == 0)
            {
                report.Items.Add(new PreflightCheckItem("Vault", PreflightSeverity.Fail,
                    $"No AD password stored in vault '{config.VaultFilePath}'. Run 'SvcPilot.Service.exe --set-ad-password' as Administrator."));
            }
            else
            {
                report.Items.Add(new PreflightCheckItem("Vault", PreflightSeverity.Pass,
                    $"Vault decrypted cleanly: slot '{MachineVaultStore.SlotAdAccount}' present for '{vaultAdUser}'."));
            }

            if (_vault.HasSecret(MachineVaultStore.SlotAdAccountPending))
            {
                report.Items.Add(new PreflightCheckItem("Vault", PreflightSeverity.Warning,
                    "Stale 'ad_account_pending' slot exists from an interrupted rotation; crash recovery will reconcile it on next cycle."));
            }

            if (_vault.TryGetSecret(MachineVaultStore.SlotConnectAs, out var caUser, out var caPwd) &&
                !string.IsNullOrWhiteSpace(caUser) && caPwd.Length > 0)
            {
                remoteSession.Set(caUser, caPwd);
                report.Items.Add(new PreflightCheckItem("Vault", PreflightSeverity.Pass,
                    $"Separate WMI Connect As credential configured ('{caUser}')."));
            }
            else if (currentAdPwd.Length > 0)
            {
                remoteSession.Set(report.TargetAccount, currentAdPwd.ToArray());
                report.Items.Add(new PreflightCheckItem("Security", PreflightSeverity.Warning,
                    "Rotating service account is also used for WMI connections. Consider using a dedicated non-rotating admin account for RDP/WMI (--set-connectas-password) to reduce lockout risk."));
            }

            // 4. Active Directory Health & Read-Only Credential Verification
            var dirUser = remoteSession.HasCredentials ? remoteSession.Username : null;
            var dirPwd = remoteSession.HasCredentials ? remoteSession.Password : ReadOnlyMemory<char>.Empty;

            progress?.Report($"[Preflight] Checking Active Directory health for '{report.TargetAccount}'...");
            var adHealth = await _adService.GetAccountHealthAsync(report.TargetAccount, dirUser, dirPwd, cancellationToken);

            if (!adHealth.IsFound)
            {
                report.Items.Add(new PreflightCheckItem("ActiveDirectory", PreflightSeverity.Fail, adHealth.StatusMessage));
            }
            else if (adHealth.IsLockedOut || !adHealth.IsEnabled || adHealth.PasswordMustChangeAtNextLogon)
            {
                report.Items.Add(new PreflightCheckItem("ActiveDirectory", PreflightSeverity.Fail, adHealth.StatusMessage));
            }
            else if (adHealth.PasswordNeverExpires)
            {
                report.Items.Add(new PreflightCheckItem("ActiveDirectory", PreflightSeverity.Warning,
                    "Account has 'Password Never Expires' enabled — automatic expiry schedule will never trigger unless you use --force-rotate or set an expiry policy."));
            }
            else if (adHealth.DaysUntilPasswordExpires is int daysLeft)
            {
                var sev = daysLeft <= 2 ? PreflightSeverity.Warning : PreflightSeverity.Pass;
                report.Items.Add(new PreflightCheckItem("ActiveDirectory", sev,
                    $"AD account active — expires {adHealth.PasswordExpiresOn:yyyy-MM-dd} ({daysLeft} day(s) left; BadLogonCount={adHealth.BadLogonCount})."));
            }
            else
            {
                report.Items.Add(new PreflightCheckItem("ActiveDirectory", PreflightSeverity.Warning,
                    "AD account found, but password expiration date could not be computed from Domain Controller."));
            }

            if (currentAdPwd.Length > 0)
            {
                progress?.Report($"[Preflight] Verifying vaulted password against Active Directory (read-only)...");
                var (valid, validMsg) = await _adService.ValidateCredentialsAsync(
                    report.TargetAccount,
                    currentAdPwd,
                    dirUser,
                    dirPwd,
                    cancellationToken);
                report.Items.Add(new PreflightCheckItem("ActiveDirectory", valid ? PreflightSeverity.Pass : PreflightSeverity.Fail, validMsg));
            }

            // 5. Server Inventory, WMI Reachability, SQL WMI Safety & Non-Service Consumer Audit
            var servers = new ServerInventoryStore(config.ServerInventoryPath).Load().Where(s => s.Enabled).ToList();
            if (servers.Count == 0)
            {
                report.Items.Add(new PreflightCheckItem("Inventory", PreflightSeverity.Fail,
                    $"No enabled servers found in '{config.ServerInventoryPath}'."));
            }
            else
            {
                progress?.Report($"[Preflight] Scanning {servers.Count} enabled server(s) for services, SQL WMI, Scheduled Tasks & IIS App Pools...");
                var scanParallelism = Math.Clamp(config.MaxParallelServers * 2, 6, 16);
                using var throttle = new SemaphoreSlim(scanParallelism);

                var scanTasks = servers.Select(async srv =>
                {
                    await throttle.WaitAsync(cancellationToken);
                    try
                    {
                        var (user, pwd) = remoteSession.ResolveForServer(srv.Hostname);
                        var svcScan = await _scanner.ScanServerAsync(srv, report.TargetAccount, false, user, pwd, cancellationToken);
                        ServerConsumerScanResult? consumers = null;
                        if (svcScan.Reachable && _consumerScanner is not null)
                        {
                            consumers = await _consumerScanner.ScanServerConsumersAsync(srv, report.TargetAccount, user, pwd, cancellationToken);
                        }

                        return (svcScan, consumers);
                    }
                    finally
                    {
                        throttle.Release();
                    }
                }).ToList();

                var results = await Task.WhenAll(scanTasks);
                var reachableCount = 0;
                var matchedCount = 0;
                var mustRunCount = 0;
                var passwordOnlyCount = 0;
                var excludedCount = 0;
                var sqlBlockedCount = 0;
                var allMatchedServices = new List<ServiceItem>();

                foreach (var (svcScan, consumers) in results)
                {
                    if (!svcScan.Reachable)
                    {
                        report.Items.Add(new PreflightCheckItem("ServerWmi", PreflightSeverity.Fail,
                            $"[Wave {svcScan.Server.ExecutionWave}] '{svcScan.Server.EffectiveLabel}' ({svcScan.Server.Hostname}) UNREACHABLE: {svcScan.ErrorMessage}"));
                        continue;
                    }

                    reachableCount++;
                    matchedCount += svcScan.Services.Count;
                    allMatchedServices.AddRange(svcScan.Services);

                    foreach (var svc in svcScan.Services)
                    {
                        var policy = ServicePolicyResolver.ResolveEffectivePolicy(svc, config.ServicePolicies);
                        switch (policy)
                        {
                            case ServiceAutomationPolicy.MustRun:
                                mustRunCount++;
                                break;
                            case ServiceAutomationPolicy.PasswordOnly:
                                passwordOnlyCount++;
                                break;
                            case ServiceAutomationPolicy.Excluded:
                                excludedCount++;
                                break;
                        }

                        if (policy == ServiceAutomationPolicy.MustRun &&
                            svc.IsStoppedAutoAlert &&
                            ServicePolicyResolver.FindConfiguredOverride(svc.ServerName, svc.ServerLabel, svc.ServiceName, config.ServicePolicies) is null)
                        {
                            report.Items.Add(new PreflightCheckItem("PolicyTip", PreflightSeverity.Warning,
                                $"Automatic service '{svc.ServiceName}' on '{svc.ServerName}' is currently {svc.State} and defaults to MustRun. " +
                                "If intentionally stopped, set its policy to 'PasswordOnly' or 'Excluded' under VM Automation -> Service Health & Rotation Policy to prevent alert loops."));
                        }

                        if (svc.Kind == ServiceKind.SqlServerService && string.IsNullOrWhiteSpace(svc.SqlWmiNamespace))
                        {
                            if (policy == ServiceAutomationPolicy.Excluded)
                            {
                                report.Items.Add(new PreflightCheckItem("Policy", PreflightSeverity.Warning,
                                    $"Excluded SQL service '{svc.ServiceName}' on '{svc.ServerName}' has no SQL WMI namespace (skipped by policy)."));
                            }
                            else
                            {
                                sqlBlockedCount++;
                                report.Items.Add(new PreflightCheckItem("SqlWmi", PreflightSeverity.Fail,
                                    $"SQL service '{svc.ServiceName}' on '{svc.ServerName}' has NO SQL WMI namespace — updates will be blocked for safety until SQL WMI is repaired."));
                            }
                        }
                    }

                    if (consumers is not null)
                    {
                        foreach (var finding in consumers.Findings)
                        {
                            report.ConsumerFindings.Add(finding);
                            report.Items.Add(new PreflightCheckItem("LockoutRisk", PreflightSeverity.Warning,
                                $"{finding.Kind} '{finding.Name}' on '{finding.ServerName}' uses '{finding.AccountName}' — SvcPilot does NOT update {finding.Kind}s; update or migrate it to prevent AD lockouts after rotation."));
                        }

                        foreach (var w in consumers.Warnings)
                        {
                            report.Items.Add(new PreflightCheckItem("ConsumerScan", PreflightSeverity.Warning, w));
                        }
                    }
                }

                // Audit Excluded Automatic services & parent/child dependency conflicts
                foreach (var conflict in ServicePolicyResolver.FindPolicyWarnings(allMatchedServices, config.ServicePolicies))
                {
                    report.Items.Add(new PreflightCheckItem(conflict.Category, PreflightSeverity.Warning, conflict.Message));
                }

                if (reachableCount == servers.Count)
                {
                    var policySummary = excludedCount > 0 || passwordOnlyCount > 0
                        ? $" [Policies: {mustRunCount} MustRun, {passwordOnlyCount} PasswordOnly, {excludedCount} Excluded]"
                        : string.Empty;
                    report.Items.Add(new PreflightCheckItem("ServerWmi", PreflightSeverity.Pass,
                        $"All {reachableCount}/{servers.Count} enabled server(s) reachable; {matchedCount} matching service(s) discovered ({sqlBlockedCount} SQL WMI safety blocker(s)).{policySummary}"));
                }

                if (matchedCount == 0 && reachableCount > 0)
                {
                    report.Items.Add(new PreflightCheckItem("Inventory", PreflightSeverity.Fail,
                        $"0 services matched '{report.TargetAccount}' across {reachableCount} reachable server(s)."));
                }
                else if (matchedCount > 0 && matchedCount == excludedCount)
                {
                    report.Items.Add(new PreflightCheckItem("Policy", PreflightSeverity.Fail,
                        $"All {matchedCount} matching service(s) are marked Excluded — automation would have 0 services to update."));
                }
            }

            // 6. SMTP Configuration Check
            if (!config.Email.Enabled)
            {
                report.Items.Add(new PreflightCheckItem("Email", PreflightSeverity.Warning,
                    "Email notifications are disabled in automation.json (IT will not receive automated alerts)."));
            }
            else if (string.IsNullOrWhiteSpace(config.Email.SmtpHost) ||
                     string.IsNullOrWhiteSpace(config.Email.FromAddress) ||
                     config.Email.ToAddresses.Count == 0)
            {
                report.Items.Add(new PreflightCheckItem("Email", PreflightSeverity.Fail,
                    "Email is enabled, but SmtpHost, FromAddress, or ToAddresses is missing."));
            }
            else if (!string.IsNullOrWhiteSpace(config.Email.SmtpUsername) && !_vault.HasSecret(MachineVaultStore.SlotSmtpAuth))
            {
                report.Items.Add(new PreflightCheckItem("Email", PreflightSeverity.Fail,
                    $"SmtpUsername '{config.Email.SmtpUsername}' is set, but no SMTP password is stored in vault. Run '--set-smtp-password'."));
            }
            else
            {
                report.Items.Add(new PreflightCheckItem("Email", PreflightSeverity.Pass,
                    $"SMTP configured: {config.Email.SmtpHost}:{config.Email.SmtpPort} (STARTTLS={config.Email.UseStartTls}, Recipients={config.Email.ToAddresses.Count}, IncludePassword={config.Email.IncludeNewPasswordInEmail})."));
            }

            // 7. Manual non-service consumer checklist reminder
            report.Items.Add(new PreflightCheckItem("ManualChecklist", PreflightSeverity.Warning,
                "Manual check before enabling auto-rotation: verify SSRS data sources, ERP/AX Business Connector proxy, SQL linked servers, mapped network drives, and disconnected RDP sessions do not hold this account's old password."));

            return report;
        }
        finally
        {
            if (currentAdPwd.Length > 0)
            {
                Array.Clear(currentAdPwd, 0, currentAdPwd.Length);
            }
        }
    }
}
