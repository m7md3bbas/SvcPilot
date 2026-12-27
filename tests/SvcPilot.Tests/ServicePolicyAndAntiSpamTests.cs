using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class ServicePolicyAndAntiSpamTests
{
    [Fact]
    public void ServicePolicyResolver_SmartDefaults_KeepsStoppedAutomaticMustRun_AndManualDisabledPasswordOnly()
    {
        Assert.Equal(ServiceAutomationPolicy.MustRun, ServicePolicyResolver.ComputeSmartDefault("Auto", "Running"));
        Assert.Equal(ServiceAutomationPolicy.MustRun, ServicePolicyResolver.ComputeSmartDefault("Automatic", "Stopped"));
        Assert.Equal(ServiceAutomationPolicy.MustRun, ServicePolicyResolver.ComputeSmartDefault("Manual", "Running"));
        Assert.Equal(ServiceAutomationPolicy.PasswordOnly, ServicePolicyResolver.ComputeSmartDefault("Manual", "Stopped"));
        Assert.Equal(ServiceAutomationPolicy.PasswordOnly, ServicePolicyResolver.ComputeSmartDefault("Disabled", "Stopped"));
    }

    [Fact]
    public void ServicePolicyResolver_HostAliasAndPrecedence_MatchesLocalAliasesFqdnAndWildcard()
    {
        var rules = new List<ServicePolicyRule>
        {
            new() { ServerPattern = "*", ServiceName = "MSSQLServerOLAPService", Policy = ServiceAutomationPolicy.PasswordOnly },
            new() { ServerPattern = "SQL-PROD-01", ServiceName = "MSSQLServerOLAPService", Policy = ServiceAutomationPolicy.Excluded }
        };

        // Server-specific rule overrides wildcard, matching local aliases & FQDN
        Assert.Equal(
            ServiceAutomationPolicy.Excluded,
            ServicePolicyResolver.FindConfiguredOverride("localhost", "Local Machine", "MSSQLServerOLAPService", rules, localMachineName: "SQL-PROD-01"));
        Assert.Equal(
            ServiceAutomationPolicy.Excluded,
            ServicePolicyResolver.FindConfiguredOverride("sql-prod-01.contoso.local", null, "MSSQLServerOLAPService", rules, localMachineName: "OTHER-VM"));

        // Different server falls back to wildcard rule
        Assert.Equal(
            ServiceAutomationPolicy.PasswordOnly,
            ServicePolicyResolver.FindConfiguredOverride("SQL-PROD-02", null, "MSSQLServerOLAPService", rules, localMachineName: "OTHER-VM"));

        // Resetting to Auto removes the server-specific rule
        ServicePolicyResolver.UpsertRule(rules, "localhost", "MSSQLServerOLAPService", ServiceAutomationPolicy.Auto, localMachineName: "SQL-PROD-01");
        Assert.Equal(
            ServiceAutomationPolicy.PasswordOnly,
            ServicePolicyResolver.FindConfiguredOverride("SQL-PROD-01", null, "MSSQLServerOLAPService", rules, localMachineName: "SQL-PROD-01"));
    }

    [Fact]
    public void ServicePolicyResolver_FindPolicyWarnings_DetectsExcludedAutomaticLockoutAndDependentConflict()
    {
        var services = new List<ServiceItem>
        {
            new()
            {
                ServerName = "SQL-PROD-01",
                ServiceName = "MSSQLSERVER",
                AccountName = @"CONTOSO\svc_app",
                StartMode = "Auto",
                State = "Running",
                DependentServices = ["SQLSERVERAGENT"]
            },
            new()
            {
                ServerName = "SQL-PROD-01",
                ServiceName = "SQLSERVERAGENT",
                AccountName = @"CONTOSO\svc_app",
                StartMode = "Auto",
                State = "Running"
            }
        };

        var rules = new List<ServicePolicyRule>
        {
            new() { ServerPattern = "SQL-PROD-01", ServiceName = "SQLSERVERAGENT", Policy = ServiceAutomationPolicy.Excluded }
        };

        var warnings = ServicePolicyResolver.FindPolicyWarnings(services, rules);
        Assert.Contains(warnings, w => w.Category == "LockoutRisk" && w.ServiceName == "SQLSERVERAGENT");
        Assert.Contains(warnings, w => w.Category == "DependencyConflict" && w.ServiceName == "SQLSERVERAGENT");
    }

    [Fact]
    public void AlertThrottleService_AbortedDoesNotSilenceCriticalLockout_AndDifferentFailureBreaksThrough()
    {
        var state = new AutomationRunState();
        var t0 = new DateTime(2026, 12, 25, 2, 0, 0, DateTimeKind.Utc);
        var fpA = AlertThrottleService.BuildFingerprint("aborted", "offline", "srv-a");
        var fpB = AlertThrottleService.BuildFingerprint("aborted", "offline", "srv-a,srv-b");

        Assert.True(AlertThrottleService.ShouldSendAlert(state, AlertThrottleService.CategoryAborted, fpA, t0, 12));
        AlertThrottleService.RecordAlertSent(state, AlertThrottleService.CategoryAborted, fpA, t0);

        // Identical Aborted 30 minutes later -> suppressed!
        Assert.False(AlertThrottleService.ShouldSendAlert(state, AlertThrottleService.CategoryAborted, fpA, t0.AddMinutes(30), 12));

        // Different Aborted failure -> breaks through immediately!
        Assert.True(AlertThrottleService.ShouldSendAlert(state, AlertThrottleService.CategoryAborted, fpB, t0.AddMinutes(30), 12));

        // Critical AD Lockout 5 minutes after Aborted -> ALWAYS breaks through!
        var config = new AutomationConfig { Enabled = true, PreferredRotationDay = DayOfWeek.Friday };
        var lockedHealth = new AccountHealthInfo
        {
            AccountInput = @"CONTOSO\svc_app",
            IsFound = true,
            IsEnabled = true,
            IsLockedOut = true
        };
        var decision = RotationScheduleEvaluator.Evaluate(config, lockedHealth, state, t0.AddMinutes(5).ToLocalTime());
        Assert.Equal(ScheduleAction.SendAccountCriticalAlert, decision.Action);

        // Once Critical is recorded, repeat Critical is throttled for 24h (not 6h)
        var critFp = AlertThrottleService.BuildFingerprint("critical", lockedHealth.AccountInput, "LOCKED OUT");
        AlertThrottleService.RecordAlertSent(state, AlertThrottleService.CategoryCritical, critFp, t0.AddMinutes(5));
        var repeat10h = RotationScheduleEvaluator.Evaluate(config, lockedHealth, state, t0.AddHours(10).ToLocalTime());
        Assert.Equal(ScheduleAction.None, repeat10h.Action);
        var repeat25h = RotationScheduleEvaluator.Evaluate(config, lockedHealth, state, t0.AddHours(25).ToLocalTime());
        Assert.Equal(ScheduleAction.SendAccountCriticalAlert, repeat25h.Action);
    }

    [Fact]
    public async Task AutomationCycleRunner_AbortedRepeatedTicksInWindow_SendsOnlyOneEmailPerIdenticalFailure()
    {
        var tempDir = CreateTempDir();
        try
        {
            var demo = new DemoBackendProvider();
            var servers = DemoBackendProvider.CreateDemoServers();
            demo.SetSimulatedServerOffline(servers[1].Hostname, offline: true);

            var invPath = Path.Combine(tempDir, "servers.json");
            new ServerInventoryStore(invPath).Save(servers);

            var vault = new InMemoryVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_bi_prod", "OldValidP@ss1234!".AsSpan());

            var notifier = new CountingNotifier();
            var config = BuildBaseConfig(tempDir, invPath, @"CONTOSO\svc_bi_prod");

            var clock = new DateTime(2026, 12, 25, 2, 0, 0, DateTimeKind.Local);
            var runner = new AutomationCycleRunner(
                demo, demo, demo, vault, notifier,
                lockManagerOverride: new LocalMutexLockManager($"Local\\SvcPilot.Throttle.{Guid.NewGuid():N}"),
                nowLocalProvider: () => clock);

            // Tick 1 at 02:00 -> sends 1st ABORTED email
            var r1 = await runner.ExecuteCycleAsync(config, forceRotateNow: false);
            Assert.Equal(AutomationRunStatus.AbortedBeforeAdChange, r1.Status);
            Assert.True(r1.NotificationSent);
            Assert.False(r1.AlertSuppressedByThrottle);
            Assert.Equal(1, notifier.SendCount);

            // Tick 2 at 02:30 & Tick 3 at 03:00 with same offline server -> SUPPRESSED (0 extra emails!)
            clock = clock.AddMinutes(30);
            var r2 = await runner.ExecuteCycleAsync(config, forceRotateNow: false);
            Assert.Equal(AutomationRunStatus.AbortedBeforeAdChange, r2.Status);
            Assert.False(r2.NotificationSent);
            Assert.True(r2.AlertSuppressedByThrottle);
            Assert.Equal(1, notifier.SendCount);

            clock = clock.AddMinutes(30);
            var r3 = await runner.ExecuteCycleAsync(config, forceRotateNow: false);
            Assert.False(r3.NotificationSent);
            Assert.True(r3.AlertSuppressedByThrottle);
            Assert.Equal(1, notifier.SendCount);

            // Tick 4 at 03:30: a SECOND server also goes offline -> different fingerprint breaks through!
            demo.SetSimulatedServerOffline(servers[2].Hostname, offline: true);
            clock = clock.AddMinutes(30);
            var r4 = await runner.ExecuteCycleAsync(config, forceRotateNow: false);
            Assert.True(r4.NotificationSent);
            Assert.False(r4.AlertSuppressedByThrottle);
            Assert.Equal(2, notifier.SendCount);
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task AutomationCycleRunner_PasswordOnlyUpdatesWithoutRestart_AndExcludedIsSkippedCompletely()
    {
        var tempDir = CreateTempDir();
        try
        {
            const string acct = @"CONTOSO\svc_app";
            const string host = "SQL-PROD-01";
            var invPath = Path.Combine(tempDir, "servers.json");
            new ServerInventoryStore(invPath).Save([new TargetServer { Hostname = host, DisplayName = "Local Machine", ExecutionWave = 1, Enabled = true }]);

            var services = new List<ServiceItem>
            {
                new() { ServerName = host, ServerLabel = "Local Machine", ServiceName = "MSSQLSERVER", DisplayName = "SQL Engine", AccountName = acct, State = "Running", StartMode = "Auto", ServerExecutionWave = 1 },
                new() { ServerName = host, ServerLabel = "Local Machine", ServiceName = "MSSQLServerOLAPService", DisplayName = "SSAS", AccountName = acct, State = "Stopped", StartMode = "Auto", ServerExecutionWave = 1 },
                new() { ServerName = host, ServerLabel = "Local Machine", ServiceName = "LegacyBrokenSvc", DisplayName = "Legacy Broken", AccountName = acct, State = "Stopped", StartMode = "Disabled", ServerExecutionWave = 1 }
            };

            var scanner = new StubScanner(services);
            var updater = new RecordingUpdater();
            var ad = new StubAdService(daysLeft: 3);
            var vault = new InMemoryVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, acct, "OldPass!12345678".AsSpan());

            var notifier = new CountingNotifier();
            var config = BuildBaseConfig(tempDir, invPath, acct);
            config.ServicePolicies =
            [
                new() { ServerPattern = host, ServiceName = "MSSQLServerOLAPService", Policy = ServiceAutomationPolicy.PasswordOnly },
                new() { ServerPattern = host, ServiceName = "LegacyBrokenSvc", Policy = ServiceAutomationPolicy.Excluded }
            ];

            var runner = new AutomationCycleRunner(
                scanner, updater, ad, vault, notifier,
                lockManagerOverride: new LocalMutexLockManager($"Local\\SvcPilot.Pol.{Guid.NewGuid():N}"),
                nowLocalProvider: () => new DateTime(2026, 12, 25, 3, 0, 0, DateTimeKind.Local));

            var report = await runner.ExecuteCycleAsync(config, forceRotateNow: true);

            Assert.Equal(AutomationRunStatus.Succeeded, report.Status);
            Assert.Equal(1, report.ServicesExcludedByPolicy);
            Assert.Equal(1, report.ServicesPasswordOnly);
            Assert.Equal(0, report.ServicesFailed);
            Assert.False(File.Exists(Path.Combine(tempDir, "active-job.json")));

            // MSSQLSERVER updated WITH restart; SSAS updated WITHOUT restart; LegacyBrokenSvc NEVER touched!
            Assert.True(updater.Calls.TryGetValue("MSSQLSERVER", out var sqlCall));
            Assert.True(sqlCall.RestartRequested);
            Assert.True(updater.Calls.TryGetValue("MSSQLServerOLAPService", out var olapCall));
            Assert.False(olapCall.RestartRequested);
            Assert.False(updater.Calls.ContainsKey("LegacyBrokenSvc"));
            Assert.DoesNotContain("MSSQLServerOLAPService", updater.StartServiceCalls);
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task AutomationCycleRunner_PasswordOnlyCredentialFailure_WarnsOnceWithoutTrappingReconciliation()
    {
        var tempDir = CreateTempDir();
        try
        {
            const string acct = @"CONTOSO\svc_app";
            const string host = "SQL-PROD-01";
            var invPath = Path.Combine(tempDir, "servers.json");
            new ServerInventoryStore(invPath).Save([new TargetServer { Hostname = host, DisplayName = "Local Machine", ExecutionWave = 1, Enabled = true }]);

            var services = new List<ServiceItem>
            {
                new() { ServerName = host, ServiceName = "MSSQLSERVER", DisplayName = "SQL Engine", AccountName = acct, State = "Running", StartMode = "Auto", ServerExecutionWave = 1 },
                new() { ServerName = host, ServiceName = "MSSQLServerOLAPService", DisplayName = "SSAS", AccountName = acct, State = "Stopped", StartMode = "Auto", ServerExecutionWave = 1 }
            };

            var scanner = new StubScanner(services);
            var updater = new RecordingUpdater { FailingServices = ["MSSQLServerOLAPService"] };
            var ad = new StubAdService(daysLeft: 3);
            var vault = new InMemoryVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, acct, "OldPass!12345678".AsSpan());

            var notifier = new CountingNotifier();
            var config = BuildBaseConfig(tempDir, invPath, acct);
            config.ServicePolicies =
            [
                new() { ServerPattern = host, ServiceName = "MSSQLServerOLAPService", Policy = ServiceAutomationPolicy.PasswordOnly }
            ];

            var runner = new AutomationCycleRunner(
                scanner, updater, ad, vault, notifier,
                lockManagerOverride: new LocalMutexLockManager($"Local\\SvcPilot.PwOnlyFail.{Guid.NewGuid():N}"),
                nowLocalProvider: () => new DateTime(2026, 12, 25, 3, 0, 0, DateTimeKind.Local));

            var report = await runner.ExecuteCycleAsync(config, forceRotateNow: true);

            Assert.Equal(AutomationRunStatus.Succeeded, report.Status);
            Assert.Single(report.PolicyWarnings);
            Assert.Contains("MSSQLServerOLAPService", report.PolicyWarnings[0]);
            Assert.False(File.Exists(Path.Combine(tempDir, "active-job.json")));
            Assert.Equal(1, notifier.SendCount);
            Assert.Contains("Service Policy Warnings", notifier.LastHtmlBody);
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task AutomationCycleRunner_EscalatedIncompleteJob_CapsEmails_PopulatesServerWaves_AndNeverBlocksCriticalOrNextWindow()
    {
        var tempDir = CreateTempDir();
        try
        {
            const string acct = @"CONTOSO\svc_app";
            const string host = "SQL-PROD-01";
            var invPath = Path.Combine(tempDir, "servers.json");
            new ServerInventoryStore(invPath).Save([new TargetServer { Hostname = host, DisplayName = "Local Machine", ExecutionWave = 1, Enabled = true }]);

            var services = new List<ServiceItem>
            {
                new() { ServerName = host, ServerLabel = "Local Machine", ServiceName = "MSSQLSERVER", DisplayName = "SQL Engine", AccountName = acct, State = "Running", StartMode = "Auto", ServerExecutionWave = 1 },
                new() { ServerName = host, ServerLabel = "Local Machine", ServiceName = "MSSQLServerOLAPService", DisplayName = "SSAS", AccountName = acct, State = "Running", StartMode = "Auto", ServerExecutionWave = 1 }
            };

            var scanner = new StubScanner(services);
            var updater = new RecordingUpdater { FailingServices = ["MSSQLServerOLAPService"] };
            var ad = new StubAdService(daysLeft: 3);
            var vault = new InMemoryVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, acct, "OldPass!12345678".AsSpan());

            var notifier = new CountingNotifier();
            var config = BuildBaseConfig(tempDir, invPath, acct);
            config.MaxReconciliationAttempts = 2;
            config.MaxEscalationEmails = 2;
            config.EscalationReminderCooldownHours = 24;
            config.StaleEscalatedJobBypassHours = 24;
            config.MinimumHoursBetweenRotations = 24;

            var clock = new DateTime(2026, 12, 25, 3, 0, 0, DateTimeKind.Local); // Friday 03:00
            var runner = new AutomationCycleRunner(
                scanner, updater, ad, vault, notifier,
                lockManagerOverride: new LocalMutexLockManager($"Local\\SvcPilot.EscCap.{Guid.NewGuid():N}"),
                nowLocalProvider: () => clock);

            // 1. Initial rotation -> 1 MustRun failure -> Email #1 (ACTION REQUIRED)
            var r0 = await runner.ExecuteCycleAsync(config, forceRotateNow: false);
            Assert.Equal(AutomationRunStatus.PartialFailure, r0.Status);
            Assert.Equal(1, notifier.SendCount);

            // 2. Reconcile attempt #1 (30m later) -> silent retry (0 spam emails!)
            clock = clock.AddMinutes(30);
            var r1 = await runner.ExecuteCycleAsync(config, forceRotateNow: false);
            Assert.Equal(AutomationRunStatus.PartialFailure, r1.Status);
            Assert.Equal(1, notifier.SendCount);

            // 3. Reconcile attempt #2 (exhausted) -> Escalation email #1 (TotalEmails = 2), non-zero server/wave count!
            clock = clock.AddMinutes(30);
            var r2 = await runner.ExecuteCycleAsync(config, forceRotateNow: false);
            Assert.Equal(AutomationRunStatus.PartialFailure, r2.Status);
            Assert.Equal(1, r2.TotalServersChecked);
            Assert.Equal(1, r2.WavesExecuted);
            Assert.Equal(2, notifier.SendCount);
            Assert.DoesNotContain("across 0 server(s)", notifier.LastHtmlBody);

            // 4. 6 hours later (old code spammed here!) -> SUPPRESSED (0 extra emails!)
            clock = clock.AddHours(6);
            var r3 = await runner.ExecuteCycleAsync(config, forceRotateNow: false);
            Assert.True(r3.AlertSuppressedByThrottle);
            Assert.Equal(1, r3.TotalServersChecked);
            Assert.Equal(1, r3.WavesExecuted);
            Assert.Equal(2, notifier.SendCount);

            // 5. 25 hours after escalation -> Final reminder #2 (EscalationFinalNotice = true, TotalEmails = 3)
            clock = clock.AddHours(20);
            var r4 = await runner.ExecuteCycleAsync(config, forceRotateNow: false);
            Assert.True(r4.EscalationFinalNotice);
            Assert.Equal(3, notifier.SendCount);
            Assert.Contains("Alert cap reached", notifier.LastHtmlBody);

            // 6. 48 hours later -> CAP REACHED, 0 more emails forever!
            clock = clock.AddHours(48);
            var r5 = await runner.ExecuteCycleAsync(config, forceRotateNow: false);
            Assert.True(r5.AlertSuppressedByThrottle);
            Assert.Equal(3, notifier.SendCount);

            // 7. AD Account locks out while escalated job is still sitting on disk -> CRITICAL alert breaks through!
            ad.IsLockedOut = true;
            var rCrit = await runner.ExecuteCycleAsync(config, forceRotateNow: false);
            Assert.Equal(AutomationRunStatus.CriticalAlertSent, rCrit.Status);
            Assert.Equal(4, notifier.SendCount);

            // 8. AD unlocked + next Friday rotation window arrives (>24h stale) -> auto-supersedes & runs fresh rotation!
            ad.IsLockedOut = false;
            updater.FailingServices.Clear();
            clock = new DateTime(2027, 1, 1, 3, 0, 0, DateTimeKind.Local); // Next Friday 03:00
            var rNext = await runner.ExecuteCycleAsync(config, forceRotateNow: false);
            Assert.Equal(AutomationRunStatus.Succeeded, rNext.Status);
            Assert.True(rNext.AdPasswordRotated);
            Assert.Equal(2, ad.ChangePasswordCount);
            Assert.False(File.Exists(Path.Combine(tempDir, "active-job.json")));
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task AutomationCycleRunner_Reconciliation_AutoResolvesReassignedOrRemovedService()
    {
        var tempDir = CreateTempDir();
        try
        {
            const string acct = @"CONTOSO\svc_app";
            const string host = "SQL-PROD-01";
            var invPath = Path.Combine(tempDir, "servers.json");
            new ServerInventoryStore(invPath).Save([new TargetServer { Hostname = host, ExecutionWave = 1, Enabled = true }]);

            var services = new List<ServiceItem>
            {
                new() { ServerName = host, ServiceName = "MSSQLSERVER", AccountName = acct, State = "Running", StartMode = "Auto", ServerExecutionWave = 1 },
                new() { ServerName = host, ServiceName = "MSSQLServerOLAPService", AccountName = acct, State = "Running", StartMode = "Auto", ServerExecutionWave = 1 }
            };

            var scanner = new StubScanner(services);
            var updater = new RecordingUpdater { FailingServices = ["MSSQLServerOLAPService"] };
            var ad = new StubAdService(daysLeft: 3);
            var vault = new InMemoryVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, acct, "OldPass!12345678".AsSpan());

            var notifier = new CountingNotifier();
            var config = BuildBaseConfig(tempDir, invPath, acct);

            var runner = new AutomationCycleRunner(
                scanner, updater, ad, vault, notifier,
                lockManagerOverride: new LocalMutexLockManager($"Local\\SvcPilot.AutoResolve.{Guid.NewGuid():N}"),
                nowLocalProvider: () => new DateTime(2026, 12, 25, 3, 0, 0, DateTimeKind.Local));

            // Initial rotation fails SSAS
            var r1 = await runner.ExecuteCycleAsync(config, forceRotateNow: true);
            Assert.Equal(AutomationRunStatus.PartialFailure, r1.Status);
            Assert.True(File.Exists(Path.Combine(tempDir, "active-job.json")));

            // Admin changes SSAS Log On account away from CONTOSO\svc_app (so scan on reachable SQL-PROD-01 no longer returns SSAS)
            services.RemoveAll(s => s.ServiceName == "MSSQLServerOLAPService");
            updater.Calls.Clear();

            var r2 = await runner.ExecuteCycleAsync(config, forceRotateNow: false);
            Assert.Equal(AutomationRunStatus.Succeeded, r2.Status);
            Assert.True(r2.WasReconciliationResume);
            Assert.Equal(0, r2.RemainingIncompleteCount);
            Assert.False(updater.Calls.ContainsKey("MSSQLServerOLAPService")); // Did NOT retry stale metadata!
            Assert.False(File.Exists(Path.Combine(tempDir, "active-job.json")));
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public void RotationJobStore_DismissActiveJob_AuditsHistoryAndClearsCheckpoint()
    {
        var tempDir = CreateTempDir();
        try
        {
            var jobPath = Path.Combine(tempDir, "active-job.json");
            var historyPath = Path.Combine(tempDir, "job-history.jsonl");
            var job = RotationJobStore.CreateFromMatchedServices(
                @"CONTOSO\svc_app",
                [new ServiceItem { ServerName = "SQL-PROD-01", ServiceName = "MSSQLServerOLAPService", AccountName = @"CONTOSO\svc_app", State = "Stopped", StartMode = "Auto" }]);
            job.Services[0].Status = ServiceJobEntryStatus.Failed;
            RotationJobStore.SaveActiveJob(jobPath, job);

            var dismissed = RotationJobStore.DismissActiveJob(jobPath, historyPath, @"CONTOSO\admin", "Excluded manually");

            Assert.NotNull(dismissed);
            Assert.False(File.Exists(jobPath));
            Assert.True(File.Exists(historyPath));
            var historyText = File.ReadAllText(historyPath);
            Assert.Contains("SQL-PROD-01/MSSQLServerOLAPService", historyText);
            Assert.Contains("Excluded manually", historyText);
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task PreflightCheckRunner_ReportsExcludedAutomaticLockoutRisk_AndFailsWhenAllExcluded()
    {
        var tempDir = CreateTempDir();
        try
        {
            const string acct = @"CONTOSO\svc_app";
            const string host = "SQL-PROD-01";
            var invPath = Path.Combine(tempDir, "servers.json");
            new ServerInventoryStore(invPath).Save([new TargetServer { Hostname = host, ExecutionWave = 1, Enabled = true }]);

            var services = new List<ServiceItem>
            {
                new() { ServerName = host, ServiceName = "MSSQLServerOLAPService", AccountName = acct, State = "Stopped", StartMode = "Auto" }
            };

            var vault = new InMemoryVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, acct, "ValidPass!123456".AsSpan());

            var config = BuildBaseConfig(tempDir, invPath, acct);
            config.Email.Enabled = false;
            config.ServicePolicies =
            [
                new() { ServerPattern = host, ServiceName = "MSSQLServerOLAPService", Policy = ServiceAutomationPolicy.Excluded }
            ];

            var preflight = new PreflightCheckRunner(new StubScanner(services), new StubAdService(daysLeft: 10), vault);
            var report = await preflight.RunAsync(config);

            Assert.Contains(report.Items, i => i.Category == "LockoutRisk" && i.Severity == PreflightSeverity.Warning);
            Assert.Contains(report.Items, i => i.Category == "Policy" && i.Severity == PreflightSeverity.Fail);
            Assert.False(report.Passed);
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task PreflightCheckRunner_EmitsPolicyTipForStoppedAutomaticServiceOnDefaultMustRun()
    {
        var tempDir = CreateTempDir();
        try
        {
            const string acct = @"CONTOSO\svc_app";
            const string host = "SQL-PROD-01";
            var invPath = Path.Combine(tempDir, "servers.json");
            new ServerInventoryStore(invPath).Save([new TargetServer { Hostname = host, ExecutionWave = 1, Enabled = true }]);

            var services = new List<ServiceItem>
            {
                new() { ServerName = host, ServiceName = "MSSQLSERVER", AccountName = acct, State = "Running", StartMode = "Auto" },
                new() { ServerName = host, ServiceName = "MSSQLServerOLAPService", AccountName = acct, State = "Stopped", StartMode = "Auto" }
            };

            var vault = new InMemoryVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, acct, "ValidPass!123456".AsSpan());

            var config = BuildBaseConfig(tempDir, invPath, acct);
            config.Email.Enabled = false;

            var preflight = new PreflightCheckRunner(new StubScanner(services), new StubAdService(daysLeft: 10), vault);
            var report = await preflight.RunAsync(config);

            Assert.True(report.Passed);
            Assert.Contains(report.Items, i =>
                i.Category == "PolicyTip" &&
                i.Severity == PreflightSeverity.Warning &&
                i.Message.Contains("MSSQLServerOLAPService", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    private static string CreateTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"svcpilot_pol_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); } catch { }
    }

    private static AutomationConfig BuildBaseConfig(string tempDir, string invPath, string account) => new()
    {
        Enabled = true,
        TargetAccount = account,
        ServerInventoryPath = invPath,
        AuditLogDirectory = Path.Combine(tempDir, "AuditLogs"),
        StateFilePath = Path.Combine(tempDir, "last-run.json"),
        ActiveJobFilePath = Path.Combine(tempDir, "active-job.json"),
        JobHistoryFilePath = Path.Combine(tempDir, "job-history.jsonl"),
        PostRotationVerificationDelaySeconds = 0,
        RestartAffectedServices = true,
        Resilience = new BatchResilienceOptions
        {
            EnableWaveOrdering = true,
            MaxTransientRetries = 0,
            BaseRetryDelayMs = 1,
            InterWaveStabilizationDelayMs = 1,
            PostAdChangeReplicationDelayMs = 0
        },
        Email = new EmailNotificationConfig
        {
            Enabled = true,
            SmtpHost = "mail.contoso.local",
            FromAddress = "svcpilot@contoso.local",
            ToAddresses = ["it@contoso.local"]
        }
    };

    private sealed class StubScanner(List<ServiceItem> services) : IServiceScanner
    {
        public Task<ServerScanResult> ScanServerAsync(
            TargetServer server,
            string? targetAccountFilter = null,
            bool scanAllCustomDomainAccounts = false,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default)
        {
            var matched = services
                .Where(s => s.ServerName.Equals(server.Hostname, StringComparison.OrdinalIgnoreCase))
                .ToList();
            return Task.FromResult(new ServerScanResult { Server = server, Reachable = true, Services = matched });
        }
    }

    private sealed class RecordingUpdater : IServiceCredentialUpdater
    {
        public Dictionary<string, (bool RestartRequested, string Password)> Calls { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> StartServiceCalls { get; } = new();
        public HashSet<string> FailingServices { get; set; } = new(StringComparer.OrdinalIgnoreCase);

        public Task<(bool Reachable, string Message)> CheckServerReachableAsync(
            string serverName, string? remoteAuthAccount = null, ReadOnlyMemory<char> remoteAuthPassword = default, CancellationToken cancellationToken = default) =>
            Task.FromResult((true, "Reachable"));

        public Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
            ServiceItem service,
            string accountName,
            ReadOnlyMemory<char> password,
            bool restartService,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            UpdateServiceCredentialsAsync(service, accountName, password, restartService, null, remoteAuthAccount, remoteAuthPassword, cancellationToken);

        public Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
            ServiceItem service,
            string accountName,
            ReadOnlyMemory<char> password,
            bool restartService,
            ServiceRestartContext? restartContext,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default)
        {
            Calls[service.ServiceName] = (restartService, new string(password.Span));
            if (FailingServices.Contains(service.ServiceName))
            {
                return Task.FromResult((false, service.State, "Simulated SQL WMI failure (0x80041008)."));
            }

            return Task.FromResult((true, service.State, restartService ? "Updated and restarted." : "Updated (no restart)."));
        }

        public Task<(bool Success, string AfterState, string Message)> StartServiceAsync(
            ServiceItem service, string? remoteAuthAccount = null, ReadOnlyMemory<char> remoteAuthPassword = default, CancellationToken cancellationToken = default)
        {
            StartServiceCalls.Add(service.ServiceName);
            return Task.FromResult((true, "Running", "Started"));
        }
    }

    private sealed class StubAdService(int daysLeft) : IActiveDirectoryService
    {
        public bool IsLockedOut { get; set; }
        public int ChangePasswordCount { get; private set; }

        public Task<AccountHealthInfo> GetAccountHealthAsync(
            string accountName, string? directoryAuthAccount = null, ReadOnlyMemory<char> directoryAuthPassword = default, CancellationToken cancellationToken = default) =>
            Task.FromResult(new AccountHealthInfo
            {
                AccountInput = accountName,
                IsFound = true,
                IsEnabled = true,
                IsLockedOut = IsLockedOut,
                PasswordExpiresOn = DateTime.Now.AddDays(daysLeft + 0.5)
            });

        public Task<(bool IsValid, string Message)> ValidateCredentialsAsync(
            string accountName, ReadOnlyMemory<char> password, string? directoryAuthAccount = null, ReadOnlyMemory<char> directoryAuthPassword = default, CancellationToken cancellationToken = default) =>
            Task.FromResult((true, "Valid"));

        public Task<(bool Success, string Message)> ChangePasswordAsync(
            string accountName, ReadOnlyMemory<char> currentPassword, ReadOnlyMemory<char> newPassword, string? directoryAuthAccount = null, ReadOnlyMemory<char> directoryAuthPassword = default, CancellationToken cancellationToken = default)
        {
            ChangePasswordCount++;
            return Task.FromResult((true, "Changed"));
        }
    }

    private sealed class InMemoryVault : IMachineVaultStore
    {
        private readonly Dictionary<string, (string User, char[] Pwd)> _slots = new(StringComparer.OrdinalIgnoreCase);

        public void SetSecret(string slotName, string username, ReadOnlySpan<char> password) =>
            _slots[slotName] = (username, password.ToArray());

        public bool TryGetSecret(string slotName, out string username, out char[] passwordChars)
        {
            if (_slots.TryGetValue(slotName, out var v))
            {
                username = v.User;
                passwordChars = v.Pwd.ToArray();
                return true;
            }

            username = string.Empty;
            passwordChars = Array.Empty<char>();
            return false;
        }

        public bool HasSecret(string slotName) => _slots.ContainsKey(slotName);
        public void RemoveSecret(string slotName) => _slots.Remove(slotName);
    }

    private sealed class CountingNotifier : IAutomationNotifier
    {
        public int SendCount { get; private set; }
        public string LastSubject { get; private set; } = string.Empty;
        public string LastHtmlBody { get; private set; } = string.Empty;

        public Task<(bool Sent, string StatusMessage)> SendReportAsync(
            AutomationConfig config,
            AutomationRunReport report,
            ReadOnlyMemory<char> rotatedPasswordIfAllowed,
            CancellationToken cancellationToken = default)
        {
            SendCount++;
            LastSubject = EmailReportFormatter.BuildSubject(report);
            LastHtmlBody = EmailReportFormatter.BuildHtmlBody(config, report, rotatedPasswordIfAllowed.Span);
            return Task.FromResult((true, "Recorded"));
        }
    }
}
