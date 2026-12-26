using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class AutomationServiceTests
{
    [Fact]
    public void RotationScheduleEvaluator_TriggersOnFridayWindowWhenDaysLeftAtMost7_AndPreventsDoubleRotation()
    {
        var config = new AutomationConfig
        {
            Enabled = true,
            PreferredRotationDay = DayOfWeek.Friday,
            RotationWindowStartHour = 2,
            RotationWindowEndHour = 5,
            RotateOnPreferredDayWhenDaysLeftAtMost = 7,
            EmergencyAlertDaysLeftThreshold = 2,
            MinimumHoursBetweenRotations = 24
        };

        // Friday 03:15 AM, password expires in 4 days (Tuesday) -> MUST catch this Friday!
        var friday3Am = new DateTime(2026, 12, 25, 3, 15, 0, DateTimeKind.Local);
        var adHealth = new AccountHealthInfo
        {
            AccountInput = @"CONTOSO\svc_bi_prod",
            IsFound = true,
            IsEnabled = true,
            IsLockedOut = false,
            PasswordExpiresOn = DateTime.Now.AddDays(4.5)
        };

        var decision = RotationScheduleEvaluator.Evaluate(config, adHealth, lastRun: null, friday3Am);
        Assert.Equal(ScheduleAction.RunScheduledRotation, decision.Action);

        // Second check 30 minutes later after successful rotation -> idempotency guard skips!
        var stateAfterRotation = new AutomationRunState
        {
            LastSuccessfulRotationUtc = friday3Am.AddMinutes(-30).ToUniversalTime()
        };
        var repeatDecision = RotationScheduleEvaluator.Evaluate(config, adHealth, stateAfterRotation, friday3Am);
        Assert.Equal(ScheduleAction.None, repeatDecision.Action);
    }

    [Fact]
    public void RotationScheduleEvaluator_SupportsThresholdUpTo50DaysAndClampsAbove50()
    {
        var friday3Am = new DateTime(2026, 12, 25, 3, 15, 0, DateTimeKind.Local);
        var config = new AutomationConfig
        {
            Enabled = true,
            PreferredRotationDay = DayOfWeek.Friday,
            RotationWindowStartHour = 2,
            RotationWindowEndHour = 5,
            RotateOnPreferredDayWhenDaysLeftAtMost = 50
        };

        var health45Days = new AccountHealthInfo
        {
            AccountInput = @"CONTOSO\svc_bi_prod",
            IsFound = true,
            IsEnabled = true,
            PasswordExpiresOn = DateTime.Now.AddDays(45.5)
        };
        var decision45 = RotationScheduleEvaluator.Evaluate(config, health45Days, lastRun: null, friday3Am);
        Assert.Equal(ScheduleAction.RunScheduledRotation, decision45.Action);

        // Values above MaxRotateWhenDaysLeft (50) clamp to 50
        config.RotateOnPreferredDayWhenDaysLeftAtMost = 90;
        var health55Days = new AccountHealthInfo
        {
            AccountInput = @"CONTOSO\svc_bi_prod",
            IsFound = true,
            IsEnabled = true,
            PasswordExpiresOn = DateTime.Now.AddDays(55.5)
        };
        var decision55 = RotationScheduleEvaluator.Evaluate(config, health55Days, lastRun: null, friday3Am);
        Assert.Equal(ScheduleAction.None, decision55.Action);
        Assert.Contains("<= 50 days", decision55.Reason);
    }

    [Fact]
    public void RotationScheduleEvaluator_SendsEmergencyAlertOnNonFridayWhenExpiringWithin2Days_AndCriticalOnLockout()
    {
        var config = new AutomationConfig
        {
            Enabled = true,
            PreferredRotationDay = DayOfWeek.Friday,
            EmergencyAlertDaysLeftThreshold = 2
        };

        // Wednesday 10:00 AM with 1 day remaining -> emergency alert!
        var wednesday = new DateTime(2026, 12, 23, 10, 0, 0, DateTimeKind.Local);
        var expiring = new AccountHealthInfo
        {
            AccountInput = @"CONTOSO\svc_bi_prod",
            IsFound = true,
            IsEnabled = true,
            PasswordExpiresOn = DateTime.Now.AddDays(1.5)
        };

        var emergency = RotationScheduleEvaluator.Evaluate(config, expiring, lastRun: null, wednesday);
        Assert.Equal(ScheduleAction.SendEmergencyExpiryAlert, emergency.Action);

        // Cooldown prevents spamming within 12 hours
        var recentAlertState = new AutomationRunState { LastAlertSentUtc = wednesday.AddHours(-2).ToUniversalTime() };
        var throttled = RotationScheduleEvaluator.Evaluate(config, expiring, recentAlertState, wednesday);
        Assert.Equal(ScheduleAction.None, throttled.Action);

        // Locked out account -> immediate critical alert
        var lockedOut = new AccountHealthInfo
        {
            AccountInput = @"CONTOSO\svc_bi_prod",
            IsFound = true,
            IsEnabled = true,
            IsLockedOut = true
        };
        var critical = RotationScheduleEvaluator.Evaluate(config, lockedOut, lastRun: null, wednesday);
        Assert.Equal(ScheduleAction.SendAccountCriticalAlert, critical.Action);
    }

    [Fact]
    public void MachineVaultStore_EncryptsWithLocalMachineDpapi_NeverStoresPlaintext()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"svcpilot_mvault_{Guid.NewGuid():N}.dpapi");
        const string adSecret = "K9m#vQ4x-R2n?pT8wZ5+";
        const string smtpSecret = "SmtpRelaySecret!2026";

        try
        {
            var vault = new MachineVaultStore(tempFile, applyStrictAdminAcls: false);
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_bi_prod", adSecret.AsSpan());
            vault.SetSecret(MachineVaultStore.SlotSmtpAuth, "noreply@contoso.local", smtpSecret.AsSpan());

            var raw = File.ReadAllText(tempFile);
            Assert.DoesNotContain(adSecret, raw);
            Assert.DoesNotContain(smtpSecret, raw);
            Assert.DoesNotContain("svc_bi_prod", raw);

            Assert.True(vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out var adUser, out var adPwd));
            Assert.Equal(@"CONTOSO\svc_bi_prod", adUser);
            Assert.Equal(adSecret, new string(adPwd));
            Array.Clear(adPwd);

            Assert.True(vault.TryGetSecret(MachineVaultStore.SlotSmtpAuth, out var smtpUser, out var smtpPwd));
            Assert.Equal("noreply@contoso.local", smtpUser);
            Assert.Equal(smtpSecret, new string(smtpPwd));
            Array.Clear(smtpPwd);

            vault.RemoveSecret(MachineVaultStore.SlotAdAccount);
            vault.RemoveSecret(MachineVaultStore.SlotSmtpAuth);
            Assert.False(File.Exists(tempFile));
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public async Task AutomationCycleRunner_FullFridayRotation_UpdatesVaultVerifiesServicesAndNotifiesCleanly()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_auto_ok_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var demo = new DemoBackendProvider();
            var invPath = Path.Combine(tempDir, "servers.json");
            new ServerInventoryStore(invPath).Save(DemoBackendProvider.CreateDemoServers());

            var vault = new InMemoryMachineVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_bi_prod", "OldValidP@ss1234!".AsSpan());

            var notifier = new RecordingNotifier();
            var config = new AutomationConfig
            {
                Enabled = true,
                IsDemoMode = true,
                TargetAccount = @"CONTOSO\svc_bi_prod",
                ServerInventoryPath = invPath,
                AuditLogDirectory = Path.Combine(tempDir, "AuditLogs"),
                StateFilePath = Path.Combine(tempDir, "last-run.json"),
                PostRotationVerificationDelaySeconds = 0,
                RestartAffectedServices = true,
                Resilience = new BatchResilienceOptions
                {
                    EnableWaveOrdering = true,
                    BaseRetryDelayMs = 5,
                    InterWaveStabilizationDelayMs = 5,
                    PostAdChangeReplicationDelayMs = 0
                },
                Email = new EmailNotificationConfig
                {
                    Enabled = true,
                    SmtpHost = "mail.contoso.local",
                    FromAddress = "svcpilot@contoso.local",
                    ToAddresses = ["it-ops@contoso.local"],
                    IncludeNewPasswordInEmail = false
                }
            };

            var runner = new AutomationCycleRunner(
                demo, demo, demo, vault, notifier,
                lockManagerOverride: new LocalMutexLockManager($"Local\\SvcPilot.AutoTest.{Guid.NewGuid():N}"),
                nowLocalProvider: () => new DateTime(2026, 12, 25, 3, 0, 0, DateTimeKind.Local));

            var report = await runner.ExecuteCycleAsync(config, forceRotateNow: false);

            Assert.Equal(AutomationRunStatus.Succeeded, report.Status);
            Assert.True(report.AdPasswordRotated);
            Assert.True(report.VaultUpdatedAfterRotation);
            Assert.True(report.PostVerificationPerformed);
            Assert.True(report.PostVerificationPassed);
            Assert.Equal(3, report.WavesExecuted);
            Assert.Equal(7, report.ServicesSucceeded);
            Assert.Equal(0, report.ServicesFailed);
            Assert.True(report.NotificationSent);
            Assert.True(File.Exists(report.AuditCsvPath));

            // Vault MUST now hold a brand-new 20-char Strong password (NOT the old password)
            Assert.True(vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out _, out var updatedPwd));
            var newPwdString = new string(updatedPwd);
            Assert.NotEqual("OldValidP@ss1234!", newPwdString);
            Assert.Equal(StrongPasswordGenerator.DefaultLength, newPwdString.Length);
            Assert.Equal(PasswordStrengthLevel.Strong, StrongPasswordGenerator.EvaluateStrength(newPwdString.AsSpan()).Level);

            // Default IncludeNewPasswordInEmail=false must NOT leak password into HTML body
            Assert.DoesNotContain(newPwdString, notifier.LastHtmlBody);
            Assert.Contains("Rotation Complete", notifier.LastHtmlBody);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task AutomationCycleRunner_AbortsBeforeChangingAd_WhenAnyServerOffline_AndAlertsWithReason()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_auto_off_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var demo = new DemoBackendProvider();
            var servers = DemoBackendProvider.CreateDemoServers();
            demo.SetSimulatedServerOffline(servers[1].Hostname, offline: true);

            var invPath = Path.Combine(tempDir, "servers.json");
            new ServerInventoryStore(invPath).Save(servers);

            var vault = new InMemoryMachineVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_bi_prod", "OldValidP@ss1234!".AsSpan());

            var notifier = new RecordingNotifier();
            var config = new AutomationConfig
            {
                Enabled = true,
                IsDemoMode = true,
                TargetAccount = @"CONTOSO\svc_bi_prod",
                ServerInventoryPath = invPath,
                AuditLogDirectory = Path.Combine(tempDir, "AuditLogs"),
                StateFilePath = Path.Combine(tempDir, "last-run.json"),
                PostRotationVerificationDelaySeconds = 0,
                Email = new EmailNotificationConfig
                {
                    Enabled = true,
                    SmtpHost = "mail.contoso.local",
                    FromAddress = "svcpilot@contoso.local",
                    ToAddresses = ["it-ops@contoso.local"],
                    IncludeNewPasswordInEmail = true
                }
            };

            var runner = new AutomationCycleRunner(
                demo, demo, demo, vault, notifier,
                lockManagerOverride: new LocalMutexLockManager($"Local\\SvcPilot.AutoTest.{Guid.NewGuid():N}"));
            var report = await runner.ExecuteCycleAsync(config, forceRotateNow: true);

            Assert.Equal(AutomationRunStatus.AbortedBeforeAdChange, report.Status);
            Assert.False(report.AdPasswordRotated);
            Assert.False(report.VaultUpdatedAfterRotation);
            Assert.Single(report.Failures);
            Assert.Equal(servers[1].Hostname, report.Failures[0].ServerName);
            Assert.True(report.NotificationSent);
            Assert.Contains("Aborted Safely Before Changing Active Directory", notifier.LastHtmlBody);
            Assert.Contains(servers[1].Hostname, notifier.LastHtmlBody);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void EmailReportFormatter_IncludesPasswordOnlyWhenExplicitlyEnabledAndRotated()
    {
        var config = new AutomationConfig
        {
            TargetAccount = @"CONTOSO\svc_bi_prod",
            Email = new EmailNotificationConfig { IncludeNewPasswordInEmail = true }
        };
        var report = new AutomationRunReport
        {
            Status = AutomationRunStatus.Succeeded,
            TargetAccount = @"CONTOSO\svc_bi_prod",
            AdPasswordRotated = true,
            ServicesSucceeded = 10,
            Summary = "All services verified."
        };
        const string generated = "K9m#vQ4x-R2n?pT8wZ5+";

        var htmlWithPwd = EmailReportFormatter.BuildHtmlBody(config, report, generated.AsSpan());
        Assert.Contains(generated, htmlWithPwd);

        config.Email.IncludeNewPasswordInEmail = false;
        var htmlWithoutPwd = EmailReportFormatter.BuildHtmlBody(config, report, generated.AsSpan());
        Assert.DoesNotContain(generated, htmlWithoutPwd);

        // --test-email report must clearly show TEST instead of claiming a password rotated
        var testOnlyReport = new AutomationRunReport
        {
            Status = AutomationRunStatus.Succeeded,
            TargetAccount = @"CONTOSO\svc_bi_prod",
            AdPasswordRotated = false,
            TotalServicesTargeted = 0,
            Summary = "Test email"
        };
        Assert.StartsWith("[SvcPilot TEST]", EmailReportFormatter.BuildSubject(testOnlyReport));
        Assert.Contains("Email Notification Test Succeeded", EmailReportFormatter.BuildHtmlBody(config, testOnlyReport, ReadOnlySpan<char>.Empty));
    }

    private sealed class InMemoryMachineVault : IMachineVaultStore
    {
        private readonly Dictionary<string, (string User, char[] Pwd)> _slots = new(StringComparer.OrdinalIgnoreCase);

        public bool HasSecret(string slotName) => _slots.ContainsKey(slotName);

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

        public void SetSecret(string slotName, string username, ReadOnlySpan<char> passwordChars) =>
            _slots[slotName] = (username, passwordChars.ToArray());

        public void RemoveSecret(string slotName) => _slots.Remove(slotName);
    }

    private sealed class RecordingNotifier : IAutomationNotifier
    {
        public string LastSubject { get; private set; } = string.Empty;
        public string LastHtmlBody { get; private set; } = string.Empty;

        public Task<(bool Sent, string StatusMessage)> SendReportAsync(
            AutomationConfig config,
            AutomationRunReport report,
            ReadOnlyMemory<char> rotatedPasswordIfAllowed,
            CancellationToken cancellationToken = default)
        {
            LastSubject = EmailReportFormatter.BuildSubject(report);
            LastHtmlBody = EmailReportFormatter.BuildHtmlBody(config, report, rotatedPasswordIfAllowed.Span);
            return Task.FromResult((true, "Recorded in test notifier."));
        }
    }
}
