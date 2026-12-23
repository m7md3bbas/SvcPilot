using System.Collections.Concurrent;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class CrashRecoveryAndReliabilityTests
{
    [Fact]
    public void MachineVaultStore_ConsecutiveWritesWithDefaultAcls_NeverLocksOutCurrentProcess()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_vacl_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var vaultPath = Path.Combine(tempDir, "vault.dpapi");

        try
        {
            // Uses default applyStrictAdminAcls: true (must never self-lockout under non-elevated UAC tokens!)
            var vault = new MachineVaultStore(vaultPath);
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_bi", "OldSecret!2026#1".AsSpan());
            vault.SetSecret(MachineVaultStore.SlotAdAccountPending, @"CONTOSO\svc_bi", "NewSecret!2026#2".AsSpan());
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_bi", "NewSecret!2026#2".AsSpan());
            vault.RemoveSecret(MachineVaultStore.SlotAdAccountPending);

            Assert.True(vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out var user, out var pwd));
            Assert.Equal(@"CONTOSO\svc_bi", user);
            Assert.Equal("NewSecret!2026#2", new string(pwd));
            Array.Clear(pwd);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void MachineVaultStore_CreatesBackupAndRecoversAutomaticallyWhenPrimaryCorrupted()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_vbak_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var vaultPath = Path.Combine(tempDir, "vault.dpapi");

        try
        {
            var vault = new MachineVaultStore(vaultPath, applyStrictAdminAcls: false);
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_bi", "FirstSecret!2026#A".AsSpan());
            vault.SetSecret(MachineVaultStore.SlotSmtpAuth, "noreply@contoso.local", "SmtpSecret!99".AsSpan());
            // Second write atomically rotates previous valid file into vault.dpapi.bak
            Assert.True(File.Exists(vault.BackupFilePath));

            // Simulate power-cut truncation (0-byte primary vault)
            File.WriteAllBytes(vaultPath, Array.Empty<byte>());

            // Must automatically recover ad_account from vault.dpapi.bak!
            Assert.True(vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out var user, out var pwd));
            Assert.Equal(@"CONTOSO\svc_bi", user);
            Assert.Equal("FirstSecret!2026#A", new string(pwd));
            Array.Clear(pwd);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void MachineVaultStore_FailsClosedWhenPrimaryAndBackupAreBothCorrupt_NeverWipesSilently()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_vcorrupt_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var vaultPath = Path.Combine(tempDir, "vault.dpapi");

        try
        {
            var vault = new MachineVaultStore(vaultPath, applyStrictAdminAcls: false);
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_bi", "Secret1!2026".AsSpan());
            vault.SetSecret(MachineVaultStore.SlotSmtpAuth, "noreply@contoso.local", "Smtp1!2026".AsSpan());

            // Corrupt BOTH primary and backup
            File.WriteAllBytes(vaultPath, [1, 2, 3, 4]);
            File.WriteAllBytes(vault.BackupFilePath, [5, 6, 7, 8]);

            // SetSecret MUST refuse to overwrite corrupt vault instead of silently wiping other slots!
            Assert.Throws<InvalidOperationException>(() =>
                vault.SetSecret(MachineVaultStore.SlotAdAccountPending, @"CONTOSO\svc_bi", "NewSecret!2026".AsSpan()));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task BatchOrchestrator_WriteAheadVaultFailure_AbortsBeforeTouchingActiveDirectory()
    {
        var ad = new TrackingAdService("CurrentValidP@ss!");
        var demo = new DemoBackendProvider();
        var scan = await demo.ScanServerAsync(DemoBackendProvider.CreateDemoServers()[0], @"CONTOSO\svc_bi_prod", false);

        var orchestrator = new BatchOrchestrator(ad, demo);
        using var req = new BatchUpdateRequest
        {
            SelectedServices = scan.Services,
            CurrentPasswordChars = "CurrentValidP@ss!".ToCharArray(),
            PasswordChars = "K9m#vQ4x-R2n?pT8wZ5+".ToCharArray(),
            ChangeAdPasswordFirst = true,
            Resilience = new BatchResilienceOptions { PostAdChangeReplicationDelayMs = 0 },
            OnBeforeAdPasswordChange = _ => throw new IOException("Simulated disk full writing vault.dpapi")
        };

        var report = await orchestrator.ExecuteBatchAsync(req);

        Assert.Equal(0, ad.ChangePasswordCallCount);
        Assert.False(report.AdPasswordChangePerformed);
        Assert.False(report.AdPasswordChangeSucceeded);
        Assert.Contains("Aborted BEFORE changing AD password", report.AdPasswordChangeMessage);
    }

    [Fact]
    public async Task AutomationCycleRunner_PartialFailureReconciliation_ResumesOnlyFailedServerWithSamePassword_NeverRotatesAdAgain()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_reconcile_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var servers = new List<TargetServer>
            {
                new() { Hostname = "SRV-01.contoso.local", DisplayName = "Server 1", ExecutionWave = 1, Enabled = true },
                new() { Hostname = "SRV-02.contoso.local", DisplayName = "Server 2", ExecutionWave = 1, Enabled = true },
                new() { Hostname = "SRV-03.contoso.local", DisplayName = "Server 3", ExecutionWave = 1, Enabled = true }
            };
            var invPath = Path.Combine(tempDir, "servers.json");
            new ServerInventoryStore(invPath).Save(servers);

            var ad = new TrackingAdService("InitialOldP@ss123!");
            var vault = new TestVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_bi_prod", "InitialOldP@ss123!".AsSpan());

            var srv3ShouldFail = true;
            var updatedCalls = new ConcurrentBag<(string Server, string Password)>();

            var scanner = new SimpleScanner(srv => new ServerScanResult
            {
                Server = srv,
                Reachable = true,
                Services =
                [
                    new ServiceItem
                    {
                        ServerName = srv.Hostname,
                        ServerLabel = srv.DisplayName,
                        ServerExecutionWave = srv.ExecutionWave,
                        ServiceName = "AppWorkerSvc",
                        DisplayName = "App Worker Service",
                        AccountName = @"CONTOSO\svc_bi_prod",
                        State = "Running",
                        StartMode = "Automatic"
                    }
                ]
            });

            var updater = new SimpleUpdater((svc, pwd) =>
            {
                updatedCalls.Add((svc.ServerName, pwd));
                if (svc.ServerName == "SRV-03.contoso.local" && srv3ShouldFail)
                {
                    return (false, "Stopped", "Error 1055: transient failure on SRV-03");
                }

                return (true, "Running", "Updated and restarted cleanly.");
            });

            var config = new AutomationConfig
            {
                Enabled = true,
                IsDemoMode = true,
                TargetAccount = @"CONTOSO\svc_bi_prod",
                ServerInventoryPath = invPath,
                AuditLogDirectory = Path.Combine(tempDir, "AuditLogs"),
                StateFilePath = Path.Combine(tempDir, "last-run.json"),
                PostRotationVerificationDelaySeconds = 0,
                MaxReconciliationAttempts = 4,
                Resilience = new BatchResilienceOptions
                {
                    MaxTransientRetries = 0,
                    PostAdChangeReplicationDelayMs = 0,
                    InterWaveStabilizationDelayMs = 0
                }
            };

            var runner = new AutomationCycleRunner(
                scanner, updater, ad, vault,
                lockManagerOverride: new LocalMutexLockManager($"Local\\SvcPilot.RecTest.{Guid.NewGuid():N}"));

            // RUN 1: AD changes ONCE, SRV-01 & SRV-02 succeed, SRV-03 fails -> active-job.json persisted!
            var run1 = await runner.ExecuteCycleAsync(config, forceRotateNow: true);
            Assert.Equal(AutomationRunStatus.PartialFailure, run1.Status);
            Assert.True(run1.AdPasswordRotated);
            Assert.Equal(1, ad.ChangePasswordCallCount);
            Assert.Equal(1, run1.RemainingIncompleteCount);

            var activeJobPath = Path.Combine(tempDir, "active-job.json");
            Assert.True(File.Exists(activeJobPath));
            var rotatedPassword = ad.CurrentPassword;
            Assert.NotEqual("InitialOldP@ss123!", rotatedPassword);

            // Verify zero plaintext password leakage in active-job.json & job-history.jsonl
            Assert.DoesNotContain(rotatedPassword, File.ReadAllText(activeJobPath));
            var historyPath = Path.Combine(tempDir, "job-history.jsonl");
            Assert.True(File.Exists(historyPath));
            Assert.DoesNotContain(rotatedPassword, File.ReadAllText(historyPath));

            // RUN 2 (next scheduled tick — NOT forced!): SRV-03 recovers!
            // MUST NOT rotate AD again, MUST touch ONLY SRV-03, and MUST pass the EXACT SAME vaulted password!
            updatedCalls.Clear();
            srv3ShouldFail = false;

            var run2 = await runner.ExecuteCycleAsync(config, forceRotateNow: false);

            Assert.Equal(AutomationRunStatus.Succeeded, run2.Status);
            Assert.True(run2.WasReconciliationResume);
            Assert.False(run2.AdPasswordRotated);
            Assert.Equal(1, ad.ChangePasswordCallCount); // AD STILL only changed ONCE!
            Assert.Equal(0, run2.RemainingIncompleteCount);
            Assert.False(File.Exists(activeJobPath)); // Cleared on completion!

            var call = Assert.Single(updatedCalls);
            Assert.Equal("SRV-03.contoso.local", call.Server);
            Assert.Equal(rotatedPassword, call.Password);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task AutomationCycleRunner_CrashMidStage3_PendingAdChange_PromotesPendingSecretAndFinishesServices()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_crash3_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var server = new TargetServer { Hostname = "SQL-01.contoso.local", DisplayName = "SQL 1", ExecutionWave = 1, Enabled = true };
            var invPath = Path.Combine(tempDir, "servers.json");
            new ServerInventoryStore(invPath).Save([server]);

            // Simulate crash right AFTER AD accepted PendingPass!2026#99X, BEFORE OnAdPasswordChanged ran!
            const string pendingSecret = "K9m#vQ4x-R2n?pT8wZ5+";
            var ad = new TrackingAdService(pendingSecret); // AD already holds the pending secret!
            var vault = new TestVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_bi_prod", "StaleOldP@ss123!".AsSpan());
            vault.SetSecret(MachineVaultStore.SlotAdAccountPending, @"CONTOSO\svc_bi_prod", pendingSecret.AsSpan());

            var activeJobPath = Path.Combine(tempDir, "active-job.json");
            var crashedJob = new RotationJobRecord
            {
                JobId = "crash-job-01",
                TargetAccount = @"CONTOSO\svc_bi_prod",
                Phase = RotationJobPhase.PendingAdChange,
                AdPasswordChanged = false,
                Services =
                [
                    new ServiceJobEntry
                    {
                        ServerName = server.Hostname,
                        ServerLabel = server.DisplayName,
                        ExecutionWave = 1,
                        ServiceName = "MSSQLSERVER",
                        DisplayName = "SQL Server",
                        AccountName = @"CONTOSO\svc_bi_prod",
                        OriginalState = "Running",
                        StartMode = "Automatic",
                        Status = ServiceJobEntryStatus.Pending
                    }
                ]
            };
            RotationJobStore.SaveActiveJob(activeJobPath, crashedJob);

            string? passwordSentToService = null;
            var scanner = new SimpleScanner(srv => new ServerScanResult
            {
                Server = srv,
                Reachable = true,
                Services = [crashedJob.Services[0].ToServiceItem()]
            });
            var updater = new SimpleUpdater((_, pwd) =>
            {
                passwordSentToService = pwd;
                return (true, "Running", "Recovered after crash.");
            });

            var config = new AutomationConfig
            {
                Enabled = true,
                IsDemoMode = true,
                TargetAccount = @"CONTOSO\svc_bi_prod",
                ServerInventoryPath = invPath,
                AuditLogDirectory = Path.Combine(tempDir, "AuditLogs"),
                StateFilePath = Path.Combine(tempDir, "last-run.json"),
                PostRotationVerificationDelaySeconds = 0,
                Resilience = new BatchResilienceOptions { PostAdChangeReplicationDelayMs = 0 }
            };

            var runner = new AutomationCycleRunner(
                scanner, updater, ad, vault,
                lockManagerOverride: new LocalMutexLockManager($"Local\\SvcPilot.CrashTest.{Guid.NewGuid():N}"));

            var report = await runner.ExecuteCycleAsync(config, forceRotateNow: false);

            Assert.Equal(AutomationRunStatus.Succeeded, report.Status);
            Assert.True(report.WasReconciliationResume);
            Assert.Equal(0, ad.ChangePasswordCallCount); // Never called ChangePassword again!
            Assert.Equal(pendingSecret, passwordSentToService);
            Assert.False(vault.HasSecret(MachineVaultStore.SlotAdAccountPending));
            Assert.True(vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out _, out var promoted));
            Assert.Equal(pendingSecret, new string(promoted));
            Assert.False(File.Exists(activeJobPath));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task PreflightCheckRunner_DetectsScheduledTasksIisAppPoolsAndSqlWmiBlockersReadOnly()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_preflight_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var server = new TargetServer { Hostname = "SQL-01.contoso.local", DisplayName = "SQL 1", ExecutionWave = 1, Enabled = true };
            var invPath = Path.Combine(tempDir, "servers.json");
            new ServerInventoryStore(invPath).Save([server]);

            var ad = new TrackingAdService("CurrentValidP@ss!");
            var vault = new TestVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_bi_prod", "CurrentValidP@ss!".AsSpan());

            var scanner = new SimpleScanner(srv => new ServerScanResult
            {
                Server = srv,
                Reachable = true,
                Services =
                [
                    new ServiceItem
                    {
                        ServerName = srv.Hostname,
                        ServiceName = "MSSQLSERVER",
                        DisplayName = "SQL Server",
                        AccountName = @"CONTOSO\svc_bi_prod",
                        State = "Running",
                        StartMode = "Automatic",
                        Kind = ServiceKind.SqlServerService,
                        SqlWmiNamespace = null // triggers SqlWmi safety blocker!
                    }
                ]
            });

            var consumerScanner = new FakeConsumerScanner(
            [
                new NonServiceConsumerFinding { ServerName = server.Hostname, Kind = "Scheduled Task", Name = @"\BI\NightlySync", AccountName = @"CONTOSO\svc_bi_prod" },
                new NonServiceConsumerFinding { ServerName = server.Hostname, Kind = "IIS App Pool", Name = "BiPortalPool", AccountName = @"CONTOSO\svc_bi_prod" }
            ]);

            var config = new AutomationConfig
            {
                TargetAccount = @"CONTOSO\svc_bi_prod",
                ServerInventoryPath = invPath,
                StateFilePath = Path.Combine(tempDir, "last-run.json")
            };

            var runner = new PreflightCheckRunner(scanner, ad, vault, consumerScanner);
            var report = await runner.RunAsync(config);

            Assert.Equal(0, ad.ChangePasswordCallCount); // Strictly read-only!
            Assert.False(report.Passed); // SqlWmi blocker is a Fail!
            Assert.Equal(2, report.ConsumerFindings.Count);
            Assert.Contains(report.Items, i => i.Category == "SqlWmi" && i.Severity == PreflightSeverity.Fail);
            Assert.Contains(report.Items, i => i.Category == "LockoutRisk" && i.Message.Contains("NightlySync"));
            Assert.Contains(report.Items, i => i.Category == "LockoutRisk" && i.Message.Contains("BiPortalPool"));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void RotationScheduleEvaluator_SupportsTimeZoneCrossMidnightWindowAndMissedWindowAlert()
    {
        // Cross-midnight window: Friday 22:00 -> Saturday 02:00
        Assert.True(RotationScheduleEvaluator.IsInsidePreferredWindow(new DateTime(2026, 12, 25, 23, 0, 0), DayOfWeek.Friday, 22, 2));
        Assert.True(RotationScheduleEvaluator.IsInsidePreferredWindow(new DateTime(2026, 12, 26, 1, 30, 0), DayOfWeek.Friday, 22, 2));
        Assert.False(RotationScheduleEvaluator.IsInsidePreferredWindow(new DateTime(2026, 12, 25, 1, 0, 0), DayOfWeek.Friday, 22, 2));
        Assert.False(RotationScheduleEvaluator.IsInsidePreferredWindow(new DateTime(2026, 12, 26, 2, 0, 0), DayOfWeek.Friday, 22, 2));

        // TimeZoneId test: Friday 01:30 UTC == Friday 03:30 UTC+2 (Egypt Standard Time) -> inside 02:00-05:00 window!
        var config = new AutomationConfig
        {
            Enabled = true,
            TimeZoneId = "Egypt Standard Time",
            PreferredRotationDay = DayOfWeek.Friday,
            RotationWindowStartHour = 2,
            RotationWindowEndHour = 5,
            RotateOnPreferredDayWhenDaysLeftAtMost = 7,
            EmergencyAlertDaysLeftThreshold = 2,
            NotifyOnMissedWindow = true
        };
        var health = new AccountHealthInfo
        {
            AccountInput = @"CONTOSO\svc_bi_prod",
            IsFound = true,
            IsEnabled = true,
            PasswordExpiresOn = DateTime.Now.AddDays(5.5)
        };

        var friday0130Utc = new DateTime(2026, 12, 25, 1, 30, 0, DateTimeKind.Utc);
        var inCairoWindow = RotationScheduleEvaluator.Evaluate(config, health, null, friday0130Utc);
        Assert.Equal(ScheduleAction.RunScheduledRotation, inCairoWindow.Action);

        // Missed window alert: Friday 06:00 Cairo (04:00 UTC), 1 hour after 02:00-05:00 closed with 5 days left
        var friday0400Utc = new DateTime(2026, 12, 25, 4, 0, 0, DateTimeKind.Utc);
        var missedDecision = RotationScheduleEvaluator.Evaluate(config, health, null, friday0400Utc);
        Assert.Equal(ScheduleAction.SendMissedWindowAlert, missedDecision.Action);
    }

    [Fact]
    public void BatchOrchestrator_ExponentialBackoff_ScalesAndCapsAt60Seconds()
    {
        Assert.Equal(0, BatchOrchestrator.ComputeExponentialBackoffMs(0, 1));
        var r1 = BatchOrchestrator.ComputeExponentialBackoffMs(5000, 1);
        var r2 = BatchOrchestrator.ComputeExponentialBackoffMs(5000, 2);
        var r3 = BatchOrchestrator.ComputeExponentialBackoffMs(5000, 3);
        var r6 = BatchOrchestrator.ComputeExponentialBackoffMs(5000, 6);

        Assert.InRange(r1, 5000, 6000);
        Assert.InRange(r2, 10000, 12000);
        Assert.InRange(r3, 20000, 24000);
        Assert.Equal(60000, r6);
    }

    [Fact]
    public void AuditLogger_PruneOldAuditFiles_RemovesOnlyExpiredAuditCsvs()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_prune_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var oldCsv = Path.Combine(tempDir, "svcpilot_batch_20250101_010101.csv");
            var recentCsv = Path.Combine(tempDir, "svcpilot_batch_20261223_010101.csv");
            var unrelated = Path.Combine(tempDir, "notes.txt");

            File.WriteAllText(oldCsv, "old");
            File.WriteAllText(recentCsv, "recent");
            File.WriteAllText(unrelated, "keep");
            File.SetLastWriteTimeUtc(oldCsv, DateTime.UtcNow.AddDays(-120));
            File.SetLastWriteTimeUtc(unrelated, DateTime.UtcNow.AddDays(-120));

            var pruned = AuditLogger.PruneOldAuditFiles(tempDir, retentionDays: 90);

            Assert.Equal(1, pruned);
            Assert.False(File.Exists(oldCsv));
            Assert.True(File.Exists(recentCsv));
            Assert.True(File.Exists(unrelated));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void AutomationConfigStore_ToleratesTrailingCommasAndWritesCleanReadableConfig()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_cfgstore_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var cfgPath = Path.Combine(tempDir, "automation.json");

        try
        {
            // Simulate a user leaving a trailing comma after editing ToAddresses in Notepad!
            File.WriteAllText(cfgPath, """
            {
              "TargetAccount": "CONTOSO\\svc_bi",
              "PreferredRotationDay": "Friday",
              "Email": {
                "Enabled": true,
                "ToAddresses": [
                  "admin@contoso.local",
                ],
              },
            }
            """);

            var store = new AutomationConfigStore(cfgPath);
            Assert.True(store.TryLoad(out var loaded, out var err), err);
            Assert.Equal(@"CONTOSO\svc_bi", loaded.TargetAccount);
            Assert.Equal(DayOfWeek.Friday, loaded.PreferredRotationDay);
            Assert.Single(loaded.Email.ToAddresses);
            Assert.Equal("admin@contoso.local", loaded.Email.ToAddresses[0]);

            store.Save(loaded);
            var cleanJson = File.ReadAllText(cfgPath);
            Assert.Contains("\"Friday\"", cleanJson);
            Assert.DoesNotContain("EffectiveMaxRetries", cleanJson);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void VmServiceController_ParsesImagePathAndMultilineRecipientsCleanly()
    {
        var (exe, cfg) = VmServiceController.ParseImagePath(
            "\"C:\\Tools\\SvcPilotService\\SvcPilot.Service.exe\" --config \"C:\\ProgramData\\SvcPilot-AD2\\automation.json\" --service-name \"SvcPilotService-AD2\"");
        Assert.Equal(@"C:\Tools\SvcPilotService\SvcPilot.Service.exe", exe);
        Assert.Equal(@"C:\ProgramData\SvcPilot-AD2\automation.json", cfg);

        var recipients = VmServiceController.ParseRecipientLines(
            "ops1@contoso.local\r\nops2@contoso.local, ops3@contoso.local;\nOPS1@contoso.local\n  ");
        Assert.Equal(3, recipients.Count);
        Assert.Equal(["ops1@contoso.local", "ops2@contoso.local", "ops3@contoso.local"], recipients);
    }

    private sealed class TrackingAdService : IActiveDirectoryService
    {
        public string CurrentPassword { get; private set; }
        public int ChangePasswordCallCount { get; private set; }

        public TrackingAdService(string initialPassword) => CurrentPassword = initialPassword;

        public Task<AccountHealthInfo> GetAccountHealthAsync(
            string accountName,
            string? directoryAuthAccount = null,
            ReadOnlyMemory<char> directoryAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new AccountHealthInfo
            {
                AccountInput = accountName,
                IsFound = true,
                IsEnabled = true,
                PasswordExpiresOn = DateTime.Now.AddDays(4)
            });

        public Task<(bool IsValid, string Message)> ValidateCredentialsAsync(
            string accountName,
            ReadOnlyMemory<char> password,
            string? directoryAuthAccount = null,
            ReadOnlyMemory<char> directoryAuthPassword = default,
            CancellationToken cancellationToken = default)
        {
            var valid = new string(password.Span) == CurrentPassword;
            return Task.FromResult((valid, valid ? "Valid." : "Invalid password."));
        }

        public Task<(bool Success, string Message)> ChangePasswordAsync(
            string accountName,
            ReadOnlyMemory<char> currentPassword,
            ReadOnlyMemory<char> newPassword,
            string? directoryAuthAccount = null,
            ReadOnlyMemory<char> directoryAuthPassword = default,
            CancellationToken cancellationToken = default)
        {
            ChangePasswordCallCount++;
            if (new string(currentPassword.Span) != CurrentPassword)
            {
                return Task.FromResult((false, "Old password mismatch."));
            }

            CurrentPassword = new string(newPassword.Span);
            return Task.FromResult((true, "Password changed."));
        }
    }

    private sealed class SimpleScanner : IServiceScanner
    {
        private readonly Func<TargetServer, ServerScanResult> _fn;
        public SimpleScanner(Func<TargetServer, ServerScanResult> fn) => _fn = fn;

        public Task<ServerScanResult> ScanServerAsync(
            TargetServer server,
            string? targetAccount,
            bool scanAllCustomDomainAccounts,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(_fn(server));
    }

    private sealed class SimpleUpdater : IServiceCredentialUpdater
    {
        private readonly Func<ServiceItem, string, (bool, string, string)> _fn;
        public SimpleUpdater(Func<ServiceItem, string, (bool, string, string)> fn) => _fn = fn;

        public Task<(bool Reachable, string Message)> CheckServerReachableAsync(
            string serverName,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            Task.FromResult((true, "OK"));

        public Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
            ServiceItem service,
            string accountName,
            ReadOnlyMemory<char> password,
            bool restartService,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(_fn(service, new string(password.Span)));

        public Task<(bool Success, string AfterState, string Message)> StartServiceAsync(
            ServiceItem service,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            Task.FromResult((true, "Running", "Started."));
    }

    private sealed class FakeConsumerScanner : INonServiceConsumerScanner
    {
        private readonly List<NonServiceConsumerFinding> _findings;
        public FakeConsumerScanner(List<NonServiceConsumerFinding> findings) => _findings = findings;

        public Task<ServerConsumerScanResult> ScanServerConsumersAsync(
            TargetServer server,
            string targetAccount,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new ServerConsumerScanResult
            {
                ServerName = server.Hostname,
                Findings = _findings
            });
    }

    private sealed class TestVault : IMachineVaultStore
    {
        private readonly Dictionary<string, (string User, char[] Pwd)> _slots = new(StringComparer.OrdinalIgnoreCase);
        public bool HasSecret(string slotName) => _slots.ContainsKey(slotName);
        public void RemoveSecret(string slotName) => _slots.Remove(slotName);
        public void SetSecret(string slotName, string username, ReadOnlySpan<char> passwordChars) =>
            _slots[slotName] = (username, passwordChars.ToArray());

        public bool TryGetSecret(string slotName, out string username, out char[] passwordChars)
        {
            if (_slots.TryGetValue(slotName, out var entry))
            {
                username = entry.User;
                passwordChars = entry.Pwd.ToArray();
                return true;
            }

            username = string.Empty;
            passwordChars = Array.Empty<char>();
            return false;
        }
    }
}
