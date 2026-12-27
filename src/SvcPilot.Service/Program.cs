using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Service;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        var configPath = GetArgValue(args, "--config");
        var serviceName = GetArgValue(args, "--service-name") ?? WindowsEventAudit.DefaultSource;
        var configStore = new AutomationConfigStore(configPath);
        var baseLogDir = Path.Combine(
            Path.GetDirectoryName(configStore.FilePath) ?? AutomationConfig.DefaultBaseDirectory,
            "Logs");
        AppDiagnostics.ConfigureLogDirectory(baseLogDir);
        WindowsEventAudit.ConfigureSource(serviceName);

        if (HasFlag(args, "--help") || HasFlag(args, "-h"))
        {
            PrintUsage();
            return 0;
        }

        if (HasFlag(args, "--init-config"))
        {
            return RunInitConfig(configStore);
        }

        if (HasFlag(args, "--set-ad-password"))
        {
            return RunSetVaultSecret(configStore, MachineVaultStore.SlotAdAccount, "AD service account (e.g., DOMAIN\\svc_account)");
        }

        if (HasFlag(args, "--set-connectas-password"))
        {
            return RunSetVaultSecret(configStore, MachineVaultStore.SlotConnectAs, "Remote WMI admin account (optional override)");
        }

        if (HasFlag(args, "--set-smtp-password"))
        {
            return RunSetVaultSecret(configStore, MachineVaultStore.SlotSmtpAuth, "SMTP / Exchange / Microsoft 365 username");
        }

        if (HasFlag(args, "--reveal-ad-password"))
        {
            return RunRevealAdPassword(configStore);
        }

        if (HasFlag(args, "--test-email"))
        {
            return await RunTestEmailAsync(configStore);
        }

        if (HasFlag(args, "--send-batch-report"))
        {
            return await RunSendBatchReportAsync(configStore, GetArgValue(args, "--send-batch-report"));
        }

        if (HasFlag(args, "--verify-ad-auth"))
        {
            return await RunVerifyAdAuthAsync(configStore);
        }

        if (HasFlag(args, "--verify-smtp-auth"))
        {
            return await RunVerifySmtpAuthAsync(configStore);
        }

        if (HasFlag(args, "--preflight-check"))
        {
            return await RunPreflightCheckAsync(configStore, HasFlag(args, "--demo"));
        }

        if (HasFlag(args, "--health"))
        {
            return RunHealthCheck(configStore);
        }

        if (HasFlag(args, "--check-update"))
        {
            var sendNotify = HasFlag(args, "--notify");
            var noStage = HasFlag(args, "--no-stage");
            var forceStage = HasFlag(args, "--stage");
            bool? stageOverride = noStage ? false : (forceStage ? true : null);
            var sourceOverride = GetArgValue(args, "--source");
            return await RunCheckUpdateAsync(configStore, stageOverride, sendNotify, sourceOverride);
        }

        if (HasFlag(args, "--inspect-signature"))
        {
            return RunInspectSignature(GetArgValue(args, "--inspect-signature"), configStore);
        }

        if (HasFlag(args, "--dismiss-active-job"))
        {
            var excludeFailed = HasFlag(args, "--exclude-failed");
            var passwordOnlyFailed = HasFlag(args, "--password-only-failed");
            var reason = GetArgValue(args, "--reason");
            return RunDismissActiveJob(configStore, excludeFailed, passwordOnlyFailed, reason);
        }

        if (HasFlag(args, "--reconcile-only"))
        {
            return await RunReconcileOnlyAsync(configStore);
        }

        if (HasFlag(args, "--run-once") || HasFlag(args, "--force-rotate"))
        {
            var forceRotate = HasFlag(args, "--force-rotate");
            var demoFlag = HasFlag(args, "--demo");
            return await RunOnceInteractiveAsync(configStore, forceRotate, demoFlag);
        }

        // Default mode: run as Windows Service (or Ctrl+C interactive daemon)
        var builder = Host.CreateApplicationBuilder(args);
        builder.Services.AddWindowsService(options =>
        {
            options.ServiceName = serviceName;
        });
        builder.Services.AddSingleton(configStore);
        builder.Services.AddHostedService<RotationBackgroundService>();

        var host = builder.Build();
        await host.RunAsync();
        return 0;
    }

    private static int RunInitConfig(AutomationConfigStore configStore)
    {
        var config = configStore.LoadOrCreateDefault();
        var invStore = new ServerInventoryStore(config.ServerInventoryPath);
        if (!File.Exists(invStore.FilePath))
        {
            invStore.Save(Array.Empty<TargetServer>());
        }

        Console.WriteLine($"Automation config ready: {configStore.FilePath}");
        Console.WriteLine($"Server inventory ready : {invStore.FilePath}");
        return 0;
    }

    private static int RunSetVaultSecret(AutomationConfigStore configStore, string slotName, string promptLabel)
    {
        if (!IsAdministrator())
        {
            Console.Error.WriteLine("ERROR: Run this command in an elevated Administrator terminal so NTFS ACLs can lock vault.dpapi.");
            return 1;
        }

        var config = configStore.LoadOrCreateDefault();
        var defaultUser = slotName == MachineVaultStore.SlotAdAccount
            ? config.TargetAccount
            : slotName == MachineVaultStore.SlotSmtpAuth
                ? config.Email.SmtpUsername
                : string.Empty;

        Console.Write($"{promptLabel}{(string.IsNullOrWhiteSpace(defaultUser) ? "" : $" [{defaultUser}]")}: ");
        var userInput = Console.ReadLine()?.Trim();
        var username = string.IsNullOrWhiteSpace(userInput) ? defaultUser : userInput;

        if (string.IsNullOrWhiteSpace(username))
        {
            Console.Error.WriteLine("ERROR: Username is required.");
            return 1;
        }

        Console.Write("Password: ");
        var pwd = ReadPasswordMasked();
        Console.WriteLine();

        if (pwd.Length == 0)
        {
            Console.Error.WriteLine("ERROR: Password cannot be empty.");
            return 1;
        }

        try
        {
            var vault = new MachineVaultStore(config.VaultFilePath);
            vault.SetSecret(slotName, username, pwd);
            Console.WriteLine($"Saved encrypted secret slot '{slotName}' for '{username}' in {config.VaultFilePath} (DPAPI LocalMachine + flush + backup + SYSTEM/Administrators ACL).");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"ERROR: Could not save secret: {ex.Message}");
            return 1;
        }
        finally
        {
            Array.Clear(pwd, 0, pwd.Length);
        }
    }

    private static int RunRevealAdPassword(AutomationConfigStore configStore)
    {
        if (!IsAdministrator())
        {
            Console.Error.WriteLine("ERROR: Administrator privileges are required to reveal vaulted credentials.");
            return 1;
        }

        var config = configStore.LoadOrCreateDefault();
        var vault = new MachineVaultStore(config.VaultFilePath);
        if (!vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out var user, out var pwd))
        {
            Console.Error.WriteLine($"No AD service account password found in {config.VaultFilePath}.");
            return 1;
        }

        try
        {
            var caller = $"{Environment.UserDomainName}\\{Environment.UserName}";
            AppDiagnostics.Info(nameof(Program), $"[AUDIT] Vaulted AD password revealed by {caller} on {Environment.MachineName}.");
            WindowsEventAudit.WriteVaultReveal(user, caller, config.VaultFilePath);
            Console.WriteLine($"Account : {user}");
            Console.WriteLine($"Password: {new string(pwd)}");

            if (vault.TryGetSecret(MachineVaultStore.SlotAdAccountPending, out var pendingUser, out var pendingPwd))
            {
                try
                {
                    Console.WriteLine($"[NOTICE] Pending rotation slot also present for '{pendingUser}': {new string(pendingPwd)}");
                }
                finally
                {
                    Array.Clear(pendingPwd, 0, pendingPwd.Length);
                }
            }

            return 0;
        }
        finally
        {
            Array.Clear(pwd, 0, pwd.Length);
        }
    }

    private static async Task<int> RunVerifyAdAuthAsync(AutomationConfigStore configStore)
    {
        var config = configStore.LoadOrCreateDefault();
        var vault = new MachineVaultStore(config.VaultFilePath, applyStrictAdminAcls: false);

        if (!vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out var vaultedUser, out var pwdChars) || pwdChars.Length == 0)
        {
            Console.Error.WriteLine("FAILED: No AD service account password is saved in vault.dpapi. Set AD password first.");
            return 1;
        }

        try
        {
            var effectiveAccount = !string.IsNullOrWhiteSpace(config.TargetAccount) &&
                                   !config.TargetAccount.Equals(@"CONTOSO\svc_bi_prod", StringComparison.OrdinalIgnoreCase)
                ? config.TargetAccount.Trim()
                : vaultedUser.Trim();

            if (string.IsNullOrWhiteSpace(effectiveAccount))
            {
                Console.Error.WriteLine("FAILED: Target AD Service Account is empty.");
                return 1;
            }

            var ad = new ActiveDirectoryService(config.PreferredDomainController);
            var health = await ad.GetAccountHealthAsync(effectiveAccount, effectiveAccount, pwdChars);
            var (valid, validationMsg) = await ad.ValidateCredentialsAsync(effectiveAccount, pwdChars, effectiveAccount, pwdChars);

            if (!valid)
            {
                var statusExtra = health.IsLockedOut ? " (Account is LOCKED OUT in AD!)" :
                    (health.IsFound && !health.IsEnabled) ? " (Account is DISABLED in AD!)" : string.Empty;
                Console.Error.WriteLine($"FAILED: AD authentication failed for '{effectiveAccount}': {validationMsg}{statusExtra}");
                return 1;
            }

            var expirySummary = health.PasswordNeverExpires
                ? "Password never expires"
                : health.PasswordExpiresOn is DateTime exp
                    ? $"expires {exp:yyyy-MM-dd} ({health.DaysUntilPasswordExpires}d left)"
                    : "Active";

            Console.WriteLine($"VERIFIED: AD login succeeded for '{effectiveAccount}' — {expirySummary} (BadLogonCount={health.BadLogonCount}).");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"FAILED: AD verification error: {ex.Message}");
            return 1;
        }
        finally
        {
            Array.Clear(pwdChars, 0, pwdChars.Length);
        }
    }

    private static async Task<int> RunVerifySmtpAuthAsync(AutomationConfigStore configStore)
    {
        var config = configStore.LoadOrCreateDefault();
        var vault = new MachineVaultStore(config.VaultFilePath, applyStrictAdminAcls: false);
        var verifier = new SmtpAuthVerifier(vault);

        var (ok, message) = await verifier.VerifyAsync(config);
        if (ok)
        {
            Console.WriteLine($"VERIFIED: {message}");
            return 0;
        }

        Console.Error.WriteLine($"FAILED: {message}");
        return 1;
    }

    private static async Task<int> RunSendBatchReportAsync(AutomationConfigStore configStore, string? reportPath)
    {
        if (string.IsNullOrWhiteSpace(reportPath) || !File.Exists(reportPath))
        {
            Console.Error.WriteLine("FAILED: Batch report JSON file was not found.");
            return 1;
        }

        AutomationRunReport? report;
        try
        {
            var json = await File.ReadAllTextAsync(reportPath);
            report = JsonSerializer.Deserialize<AutomationRunReport>(json, new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true
            });
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"FAILED: Could not read batch report JSON: {ex.Message}");
            return 1;
        }

        if (report is null)
        {
            Console.Error.WriteLine("FAILED: Batch report JSON was empty.");
            return 1;
        }

        var config = configStore.LoadOrCreateDefault();
        var vault = new MachineVaultStore(config.VaultFilePath, applyStrictAdminAcls: false);
        var notifier = new SmtpEmailNotifier(vault);

        char[] pwdChars = Array.Empty<char>();
        try
        {
            if (EmailReportFormatter.ShouldIncludeVaultPasswordInManualReport(config, report) &&
                vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out var vaultedUser, out var candidatePwd) &&
                candidatePwd.Length > 0)
            {
                if (AccountMatcher.Matches(vaultedUser, report.TargetAccount))
                {
                    pwdChars = candidatePwd;
                }
                else
                {
                    Array.Clear(candidatePwd, 0, candidatePwd.Length);
                }
            }

            WindowsEventAudit.WriteCycleReport(report);

            if (!config.Email.Enabled)
            {
                Console.WriteLine("SKIPPED: Email notifications are disabled in automation.json.");
                return 0;
            }

            var (sent, message) = await notifier.SendReportAsync(
                config,
                report,
                pwdChars.Length > 0 ? pwdChars.AsMemory() : ReadOnlyMemory<char>.Empty);

            if (sent)
            {
                Console.WriteLine($"SENT: {message}");
                return 0;
            }

            Console.Error.WriteLine($"FAILED: {message}");
            return 1;
        }
        finally
        {
            if (pwdChars.Length > 0)
            {
                Array.Clear(pwdChars, 0, pwdChars.Length);
            }
        }
    }

    private static async Task<int> RunTestEmailAsync(AutomationConfigStore configStore)
    {
        var config = configStore.LoadOrCreateDefault();
        var vault = new MachineVaultStore(config.VaultFilePath);
        var notifier = new SmtpEmailNotifier(vault);

        var testReport = new AutomationRunReport
        {
            StartedAt = DateTime.Now,
            CompletedAt = DateTime.Now,
            Status = AutomationRunStatus.Succeeded,
            TargetAccount = string.IsNullOrWhiteSpace(config.TargetAccount) ? @"CONTOSO\svc_test" : config.TargetAccount,
            AdPasswordRotated = false,
            Summary = "Test email from SvcPilot Automation Service — SMTP configuration is working."
        };

        try
        {
            var (sent, msg) = await notifier.SendReportAsync(config, testReport, ReadOnlyMemory<char>.Empty);
            Console.WriteLine(msg);
            return sent ? 0 : 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Test email failed: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunPreflightCheckAsync(AutomationConfigStore configStore, bool demoFlag)
    {
        var config = configStore.LoadOrCreateDefault();
        if (demoFlag)
        {
            ApplyDemoOverrides(config);
        }

        var progress = new Progress<string>(msg => Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {msg}"));
        var report = await RotationBackgroundService.RunPreflightAsync(config, CancellationToken.None, progress);

        Console.WriteLine();
        Console.WriteLine($"=== SvcPilot Preflight Readiness Check ({report.TargetAccount}) ===");
        foreach (var item in report.Items)
        {
            var tag = item.Severity switch
            {
                PreflightSeverity.Pass => "[PASS]",
                PreflightSeverity.Warning => "[WARN]",
                _ => "[FAIL]"
            };
            Console.WriteLine($"{tag} [{item.Category}] {item.Message}");
        }

        Console.WriteLine();
        Console.WriteLine($"Summary: {report.PassCount} passed, {report.WarningCount} warning(s), {report.FailCount} failure(s).");
        if (report.ConsumerFindings.Count > 0)
        {
            Console.WriteLine($"Lockout Risk Warning: {report.ConsumerFindings.Count} Scheduled Task / IIS App Pool consumer(s) detected — review above before enabling rotation!");
        }

        return report.Passed ? 0 : 2;
    }

    private static int RunHealthCheck(AutomationConfigStore configStore)
    {
        var config = configStore.LoadOrCreateDefault();
        var healthPath = AutomationCycleRunner.ResolveCompanionPath(config.HealthFilePath, "health.json", config.StateFilePath);
        var activeJobPath = AutomationCycleRunner.ResolveCompanionPath(config.ActiveJobFilePath, "active-job.json", config.StateFilePath);
        var activeJob = RotationJobStore.LoadActiveJob(activeJobPath);
        var vault = new MachineVaultStore(config.VaultFilePath);

        Console.WriteLine($"Config Path       : {configStore.FilePath}");
        Console.WriteLine($"Target Account    : {(string.IsNullOrWhiteSpace(config.TargetAccount) ? "(not configured)" : config.TargetAccount)}");
        Console.WriteLine($"Automation Enabled: {config.Enabled}");
        Console.WriteLine($"Vault AD Secret   : {(vault.HasSecret(MachineVaultStore.SlotAdAccount) ? "Present" : "Missing")}");

        var healthy = true;

        if (activeJob is not null && activeJob.Phase != RotationJobPhase.Completed)
        {
            Console.WriteLine($"Active Job        : {activeJob.JobId} | Phase={activeJob.Phase} | Remaining={activeJob.PendingOrFailedCount}/{activeJob.Services.Count} | ReconcileAttempts={activeJob.ReconciliationAttempts}");
            if (activeJob.Phase == RotationJobPhase.EscalatedIncomplete)
            {
                healthy = false;
            }
        }
        else
        {
            Console.WriteLine("Active Job        : None (clean)");
        }

        if (!File.Exists(healthPath))
        {
            Console.WriteLine($"Worker Heartbeat  : Not found ({healthPath}) — service may not have started yet.");
            return 1;
        }

        try
        {
            var snap = JsonSerializer.Deserialize<WorkerHealthSnapshot>(
                File.ReadAllText(healthPath),
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

            if (snap is null)
            {
                Console.WriteLine("Worker Heartbeat  : Unreadable.");
                return 1;
            }

            var ageMinutes = (DateTime.UtcNow - snap.UpdatedUtc).TotalMinutes;
            var staleThresholdMinutes = Math.Max(60, Math.Clamp(config.CheckIntervalMinutes, 5, 1440) * 2 + 15);
            var isStale = ageMinutes > staleThresholdMinutes;

            Console.WriteLine($"Service Version   : v{snap.ServiceVersion}");
            Console.WriteLine($"Last Heartbeat    : {snap.UpdatedUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} ({ageMinutes:0.0} min ago){(isStale ? " [STALE]" : "")}");
            Console.WriteLine($"Last Status       : {snap.LastStatus} — {snap.LastSummary}");
            Console.WriteLine($"Next Check        : {snap.NextCheckUtc?.ToLocalTime():yyyy-MM-dd HH:mm:ss}");
            Console.WriteLine($"Consecutive Errors: {snap.ConsecutiveErrors}");

            if (isStale || snap.ConsecutiveErrors >= 3)
            {
                healthy = false;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Worker Heartbeat  : Error reading heartbeat ({ex.Message})");
            return 1;
        }

        Console.WriteLine($"Overall Health    : {(healthy ? "HEALTHY" : "DEGRADED")}");
        return healthy ? 0 : 1;
    }

    private static int RunInspectSignature(string? filePath, AutomationConfigStore configStore)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            Console.Error.WriteLine("Usage: SvcPilot.Service.exe --inspect-signature <installer.exe>");
            return 2;
        }

        var sig = InstallerSignatureVerifier.Inspect(filePath);
        var policy = configStore.LoadOrCreateDefault().UpdateCheck;
        var (allowed, policyMessage) = InstallerSignatureVerifier.EvaluatePolicy(sig, policy);

        Console.WriteLine($"File              : {filePath}");
        Console.WriteLine($"Signed            : {(sig.IsSigned ? "Yes" : "No")}");
        if (sig.IsSigned)
        {
            Console.WriteLine($"Trusted           : {(sig.IsTrusted ? "Yes" : "No")}");
            Console.WriteLine($"Signer            : {sig.SignerSubject}");
            Console.WriteLine($"Thumbprint SHA-1  : {sig.ThumbprintSha1}");
            Console.WriteLine($"Thumbprint SHA-256: {sig.ThumbprintSha256}");
        }

        Console.WriteLine($"Update Policy     : {(allowed ? "ALLOWED" : "REFUSED")} - {policyMessage}");
        return allowed ? 0 : 1;
    }

    private static async Task<int> RunCheckUpdateAsync(
        AutomationConfigStore configStore,
        bool? stageOverride,
        bool sendEmailIfAvailable,
        string? sourceOverride)
    {
        var config = configStore.LoadOrCreateDefault();
        var vault = new MachineVaultStore(config.VaultFilePath, applyStrictAdminAcls: false);
        var notifier = new SmtpEmailNotifier(vault);
        var checker = new ReleaseUpdateChecker();

        var (_, info, staged, emailSent, message) = await checker.CheckAndStageAsync(
            config,
            notifier,
            forceCheckNow: true,
            stageOverride: stageOverride,
            allowEmailNotification: sendEmailIfAvailable,
            sourceOverride: sourceOverride);

        if (info is null || !info.Succeeded)
        {
            Console.Error.WriteLine($"Update check failed: {info?.ErrorMessage ?? message}");
            return 1;
        }

        Console.WriteLine($"Installed Version : v{info.CurrentVersion}");
        Console.WriteLine($"Latest Release    : v{info.LatestVersion} ({info.ReleaseName})");
        Console.WriteLine($"Source            : {info.Source}");
        if (info.PublishedAtUtc is DateTime pub)
        {
            Console.WriteLine($"Published (UTC)   : {pub:yyyy-MM-dd HH:mm} UTC");
        }

        if (!string.IsNullOrWhiteSpace(info.ReleaseUrl))
        {
            Console.WriteLine($"Release Page      : {info.ReleaseUrl}");
        }

        if (!string.IsNullOrWhiteSpace(info.InstallerDownloadUrl))
        {
            Console.WriteLine($"Installer Asset   : {info.InstallerDownloadUrl}");
        }

        if (!string.IsNullOrWhiteSpace(info.InstallerSha256))
        {
            Console.WriteLine($"Installer SHA-256 : {info.InstallerSha256}");
        }

        Console.WriteLine();
        if (!info.IsUpdateAvailable)
        {
            Console.WriteLine("Status            : UP TO DATE");
        }
        else if (staged)
        {
            Console.WriteLine($"Status            : UPDATE DOWNLOADED & VERIFIED (v{info.CurrentVersion} -> v{info.LatestVersion})");
            Console.WriteLine("Next Step         : Click 'Restart to Update' in SvcPilot to apply silently and reload.");
        }
        else
        {
            Console.WriteLine($"Status            : UPDATE AVAILABLE (v{info.CurrentVersion} -> v{info.LatestVersion})");
            Console.WriteLine($"Detail            : {message}");
        }

        if (sendEmailIfAvailable && emailSent)
        {
            Console.WriteLine("Email Alert       : Sent to configured IT recipients.");
        }

        return 0;
    }

    private static int RunDismissActiveJob(AutomationConfigStore configStore, bool excludeFailed, bool passwordOnlyFailed, string? reason)
    {
        if (!IsAdministrator())
        {
            Console.Error.WriteLine("ERROR: Run this command as Administrator to dismiss an active job.");
            return 1;
        }

        var config = configStore.LoadOrCreateDefault();
        var activeJobPath = AutomationCycleRunner.ResolveCompanionPath(config.ActiveJobFilePath, "active-job.json", config.StateFilePath);
        var historyPath = AutomationCycleRunner.ResolveCompanionPath(config.JobHistoryFilePath, "job-history.jsonl", config.StateFilePath);
        var activeJob = RotationJobStore.LoadActiveJob(activeJobPath);

        if (activeJob is null)
        {
            Console.WriteLine("No active incomplete job found.");
            return 0;
        }

        var updatedPolicyCount = 0;
        var appliedPolicy = excludeFailed
            ? ServiceAutomationPolicy.Excluded
            : passwordOnlyFailed
                ? ServiceAutomationPolicy.PasswordOnly
                : ServiceAutomationPolicy.Auto;

        if (appliedPolicy != ServiceAutomationPolicy.Auto)
        {
            config.ServicePolicies ??= new List<ServicePolicyRule>();
            foreach (var failed in activeJob.Services.Where(s => s.Status is ServiceJobEntryStatus.Pending or ServiceJobEntryStatus.Failed))
            {
                ServicePolicyResolver.UpsertRule(
                    config.ServicePolicies,
                    failed.ServerName,
                    failed.ServiceName,
                    appliedPolicy,
                    note: $"Set to {appliedPolicy} while dismissing job {activeJob.JobId} on {DateTime.Now:yyyy-MM-dd}");
                updatedPolicyCount++;
            }

            if (updatedPolicyCount > 0)
            {
                configStore.Save(config);
            }
        }

        var caller = $"{Environment.UserDomainName}\\{Environment.UserName}";
        var effectiveReason = !string.IsNullOrWhiteSpace(reason)
            ? reason.Trim()
            : appliedPolicy != ServiceAutomationPolicy.Auto
                ? $"Marked {updatedPolicyCount} failed service(s) as {appliedPolicy} and dismissed manually."
                : "Marked resolved / dismissed manually.";

        RotationJobStore.DismissActiveJob(activeJobPath, historyPath, caller, effectiveReason);
        WindowsEventAudit.WriteJobDismissed(activeJob.JobId, activeJob.TargetAccount, caller, effectiveReason, updatedPolicyCount);

        var detail = appliedPolicy != ServiceAutomationPolicy.Auto
            ? $"{updatedPolicyCount} failed service(s) set to {appliedPolicy}"
            : "no policy changes";
        Console.WriteLine($"DISMISSED: Job '{activeJob.JobId}' cleared ({detail}).");
        return 0;
    }

    private static async Task<int> RunReconcileOnlyAsync(AutomationConfigStore configStore)
    {
        var config = configStore.LoadOrCreateDefault();
        var activeJobPath = AutomationCycleRunner.ResolveCompanionPath(config.ActiveJobFilePath, "active-job.json", config.StateFilePath);
        var activeJob = RotationJobStore.LoadActiveJob(activeJobPath);
        if (activeJob is null || activeJob.Phase == RotationJobPhase.Completed)
        {
            Console.WriteLine("No active incomplete job found — nothing to reconcile (AD untouched).");
            return 0;
        }

        return await RunOnceInteractiveAsync(configStore, forceRotate: true, demoFlag: false);
    }

    private static async Task<int> RunOnceInteractiveAsync(AutomationConfigStore configStore, bool forceRotate, bool demoFlag)
    {
        var config = configStore.LoadOrCreateDefault();
        if (demoFlag)
        {
            ApplyDemoOverrides(config);
        }

        var progress = new Progress<string>(msg => Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {msg}"));
        var report = await RotationBackgroundService.RunSingleCycleAsync(config, forceRotate, CancellationToken.None, progress);
        WindowsEventAudit.WriteCycleReport(report);

        Console.WriteLine();
        Console.WriteLine($"Result  : {report.Status}");
        if (!string.IsNullOrWhiteSpace(report.JobId))
        {
            Console.WriteLine($"JobId   : {report.JobId}{(report.WasReconciliationResume ? $" (Reconcile #{report.ReconciliationAttempt})" : string.Empty)}");
        }

        Console.WriteLine($"Summary : {report.Summary}");
        if (!string.IsNullOrWhiteSpace(report.AuditCsvPath))
        {
            Console.WriteLine($"AuditCSV: {report.AuditCsvPath}");
        }

        if (report.Failures.Count > 0)
        {
            Console.WriteLine("Failures:");
            foreach (var f in report.Failures)
            {
                Console.WriteLine($"  - [Wave {f.Wave}] {f.ServerName} / {f.ServiceName} ({f.CurrentState}): {f.ErrorMessage}");
            }
        }

        return report.Status is AutomationRunStatus.Succeeded or AutomationRunStatus.Skipped ? 0 : 2;
    }

    private static void ApplyDemoOverrides(AutomationConfig config)
    {
        // Isolate --demo into a dedicated temp sandbox so Demo runs NEVER touch or overwrite
        // real production servers.json, vault.dpapi, last-run.json, or active-job.json!
        var demoDir = Path.Combine(Path.GetTempPath(), "SvcPilot-Demo");
        Directory.CreateDirectory(demoDir);

        config.IsDemoMode = true;
        config.Enabled = true;
        config.TargetAccount = @"CONTOSO\svc_bi_prod";
        config.ServerInventoryPath = Path.Combine(demoDir, "servers.json");
        config.VaultFilePath = Path.Combine(demoDir, "vault.dpapi");
        config.StateFilePath = Path.Combine(demoDir, "last-run.json");
        config.ActiveJobFilePath = Path.Combine(demoDir, "active-job.json");
        config.JobHistoryFilePath = Path.Combine(demoDir, "job-history.jsonl");
        config.AuditLogDirectory = Path.Combine(demoDir, "AuditLogs");
        config.PostRotationVerificationDelaySeconds = 1;
        config.Email.Enabled = false;
        config.Resilience = new BatchResilienceOptions
        {
            EnableWaveOrdering = true,
            MaxTransientRetries = 2,
            BaseRetryDelayMs = 50,
            InterWaveStabilizationDelayMs = 200,
            PostAdChangeReplicationDelayMs = 150
        };

        new ServerInventoryStore(config.ServerInventoryPath).Save(DemoBackendProvider.CreateDemoServers());
        RotationJobStore.ClearActiveJob(config.ActiveJobFilePath);

        var vault = new MachineVaultStore(config.VaultFilePath, applyStrictAdminAcls: false);
        vault.SetSecret(MachineVaultStore.SlotAdAccount, config.TargetAccount, "CurrentDemoP@ss1!".AsSpan());
    }

    private static char[] ReadPasswordMasked()
    {
        var chars = new List<char>(32);
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                break;
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (chars.Count > 0)
                {
                    chars.RemoveAt(chars.Count - 1);
                    Console.Write("\b \b");
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                chars.Add(key.KeyChar);
                Console.Write('*');
            }
        }

        return chars.ToArray();
    }

    private static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static bool HasFlag(string[] args, string flag) =>
        args.Any(a => a.Equals(flag, StringComparison.OrdinalIgnoreCase));

    private static string? GetArgValue(string[] args, string key)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (args[i].Equals(key, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }

        return null;
    }

    private static void PrintUsage()
    {
        var sb = new StringBuilder();
        sb.AppendLine("SvcPilot Automation Service — Headless Windows Service & CLI");
        sb.AppendLine();
        sb.AppendLine("Usage:");
        sb.AppendLine("  SvcPilot.Service.exe                         Run as Windows Service (or interactive daemon)");
        sb.AppendLine("  SvcPilot.Service.exe --init-config           Create starter automation.json & servers.json");
        sb.AppendLine("  SvcPilot.Service.exe --set-ad-password       Store rotating AD account password in encrypted vault (Admin)");
        sb.AppendLine("  SvcPilot.Service.exe --set-connectas-password Store optional separate WMI admin credentials (Admin)");
        sb.AppendLine("  SvcPilot.Service.exe --set-smtp-password     Store SMTP / Exchange / Microsoft 365 password (Admin)");
        sb.AppendLine("  SvcPilot.Service.exe --reveal-ad-password    Event-Log audited reveal of vaulted AD password (Admin)");
        sb.AppendLine("  SvcPilot.Service.exe --preflight-check [--demo] Read-only AD, WMI, SQL WMI, Scheduled Task & IIS App Pool check");
        sb.AppendLine("  SvcPilot.Service.exe --health                Check worker heartbeat, vault status, and active jobs");
        sb.AppendLine("  SvcPilot.Service.exe --check-update [--stage|--no-stage] [--source <url|path>] Check & download verified update");
        sb.AppendLine("  SvcPilot.Service.exe --inspect-signature <file> Show installer signer, thumbprints, and update policy result");
        sb.AppendLine("  SvcPilot.Service.exe --verify-ad-auth        Read-only live AD login & password expiry verification");
        sb.AppendLine("  SvcPilot.Service.exe --verify-smtp-auth      Live SMTP TLS + AUTH LOGIN verification (sends no email)");
        sb.AppendLine("  SvcPilot.Service.exe --test-email            Send a test email using configured SMTP settings");
        sb.AppendLine("  SvcPilot.Service.exe --send-batch-report <json> Send IT email report for a completed manual desktop batch");
        sb.AppendLine("  SvcPilot.Service.exe --run-once [--demo]     Evaluate schedule (or reconcile active job) once and exit");
        sb.AppendLine("  SvcPilot.Service.exe --reconcile-only        Retry ONLY remaining failed services in active-job.json (never rotates AD)");
        sb.AppendLine("  SvcPilot.Service.exe --dismiss-active-job [--password-only-failed|--exclude-failed] Audit & clear stuck active-job.json (Admin)");
        sb.AppendLine("  SvcPilot.Service.exe --force-rotate [--demo] Execute full rotation (or force reconcile) immediately");
        sb.AppendLine("  --config <path>                              Custom automation.json path (for multi-AD instances)");
        sb.AppendLine("  --service-name <name>                        Custom Windows Service / Event Log source name");
        Console.WriteLine(sb.ToString());
    }
}
