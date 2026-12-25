using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class ManualBatchAndConsumerFilterTests
{
    [Theory]
    [InlineData(1, 3, true)]   // Password + Ready
    [InlineData(6, 3, true)]   // InteractiveTokenOrPassword + Ready
    [InlineData(1, 4, true)]   // Password + Running
    [InlineData(3, 3, false)]  // InteractiveToken (OneDrive / User_Feed_Synchronization)
    [InlineData(2, 3, false)]  // S4U
    [InlineData(0, 3, false)]  // None
    [InlineData(4, 3, false)]  // Group
    [InlineData(5, 3, false)]  // ServiceAccount
    [InlineData(1, 1, false)]  // Password but Disabled
    [InlineData(6, 1, false)]  // InteractiveTokenOrPassword but Disabled
    [InlineData(99, 3, true)]  // Unknown logon type -> fail safe
    public void ShouldFlagScheduledTask_NumericWmiValues_FiltersNoiseAndPreservesLockoutRisks(
        int logonType,
        int state,
        bool expectedFlag)
    {
        Assert.Equal(expectedFlag, WmiNonServiceConsumerScanner.ShouldFlagScheduledTask((uint)logonType, (uint)state));
    }

    [Theory]
    [InlineData("Password", "Ready", true)]
    [InlineData("InteractiveTokenOrPassword", "Ready", true)]
    [InlineData("InteractiveToken", "Ready", false)]
    [InlineData("S4U", "Ready", false)]
    [InlineData("Password", "Disabled", false)]
    [InlineData(null, "Ready", true)]
    public void ShouldFlagScheduledTask_StringAndNullValues_BehavesConsistently(
        string? logonType,
        string? state,
        bool expectedFlag)
    {
        Assert.Equal(expectedFlag, WmiNonServiceConsumerScanner.ShouldFlagScheduledTask(logonType, state));
    }

    [Fact]
    public void BuildFromManualBatchReport_SucceededRotation_FormatsEmailCorrectly()
    {
        var batch = new BatchUpdateReport
        {
            StartedAt = new DateTime(2026, 12, 25, 13, 0, 0),
            CompletedAt = new DateTime(2026, 12, 25, 13, 1, 10),
            AdPasswordChangePerformed = true,
            AdPasswordChangeSucceeded = true,
            WavesExecuted = 2,
            Outcomes =
            [
                new ServiceUpdateOutcome
                {
                    ServerName = "SQL-01",
                    ServiceName = "MSSQLSERVER",
                    DisplayName = "SQL Server",
                    AccountUsed = @"CONTOSO\svc_app",
                    ExecutionWave = 1,
                    Success = true,
                    BeforeState = "Running",
                    AfterState = "Running"
                },
                new ServiceUpdateOutcome
                {
                    ServerName = "APP-01",
                    ServiceName = "AOS60$01",
                    DisplayName = "Dynamics AX AOS",
                    AccountUsed = @"CONTOSO\svc_app",
                    ExecutionWave = 2,
                    Success = true,
                    BeforeState = "Running",
                    AfterState = "Running"
                }
            ]
        };

        var servers = new List<TargetServer>
        {
            new() { Hostname = "SQL-01", DisplayName = "Primary SQL", ExecutionWave = 1 },
            new() { Hostname = "APP-01", DisplayName = "ERP App", ExecutionWave = 2 }
        };

        var adHealth = new AccountHealthInfo
        {
            IsFound = true,
            PasswordExpiresOn = DateTime.Now.AddDays(30)
        };

        var report = EmailReportFormatter.BuildFromManualBatchReport(
            batch,
            @"CONTOSO\svc_app",
            servers,
            @"C:\Audit\manual.csv",
            adHealth,
            vaultSynced: true);

        Assert.Equal(AutomationRunStatus.Succeeded, report.Status);
        Assert.True(report.AdPasswordRotated);
        Assert.True(report.VaultUpdatedAfterRotation);
        Assert.Equal(2, report.TotalServersChecked);
        Assert.Equal(2, report.ServicesSucceeded);
        Assert.Equal(0, report.ServicesFailed);
        Assert.NotNull(report.DaysUntilPasswordExpires);
        Assert.InRange(report.DaysUntilPasswordExpires!.Value, 29, 31);
        Assert.Contains("machine vault synced", report.Summary);

        var subject = EmailReportFormatter.BuildSubject(report);
        Assert.Contains("[SvcPilot OK]", subject);
        Assert.Contains("Password rotated", subject);

        var cfg = new AutomationConfig
        {
            Email = new EmailNotificationConfig { IncludeNewPasswordInEmail = true }
        };
        var samplePwd = "SampleRotatedPass!23";
        var htmlWithPwd = EmailReportFormatter.BuildHtmlBody(cfg, report, samplePwd.AsSpan());
        Assert.Contains(samplePwd, htmlWithPwd);

        cfg.Email.IncludeNewPasswordInEmail = false;
        var htmlWithoutPwd = EmailReportFormatter.BuildHtmlBody(cfg, report, samplePwd.AsSpan());
        Assert.DoesNotContain(samplePwd, htmlWithoutPwd);
    }

    [Fact]
    public void BuildFromManualBatchReport_CredentialOnlyUpdateAndFailures_MapStatusAccurately()
    {
        var credOnlyBatch = new BatchUpdateReport
        {
            StartedAt = DateTime.Now.AddSeconds(-10),
            CompletedAt = DateTime.Now,
            AdPasswordChangePerformed = false,
            AdValidationPerformed = true,
            WavesExecuted = 1,
            Outcomes =
            [
                new ServiceUpdateOutcome
                {
                    ServerName = "APP-01",
                    ServiceName = "AppWorker",
                    AccountUsed = @"CONTOSO\svc_app",
                    Success = true,
                    BeforeState = "Running",
                    AfterState = "Running"
                }
            ]
        };

        var okReport = EmailReportFormatter.BuildFromManualBatchReport(
            credOnlyBatch,
            @"CONTOSO\svc_app",
            Array.Empty<TargetServer>(),
            null,
            null,
            vaultSynced: false);

        Assert.Equal(AutomationRunStatus.Succeeded, okReport.Status);
        Assert.False(okReport.AdPasswordRotated);
        var subject = EmailReportFormatter.BuildSubject(okReport);
        Assert.Contains("[SvcPilot OK] 1 service(s) updated", subject);
        Assert.DoesNotContain("Password rotated", subject);

        var partialBatch = new BatchUpdateReport
        {
            StartedAt = DateTime.Now.AddSeconds(-10),
            CompletedAt = DateTime.Now,
            AdPasswordChangePerformed = true,
            AdPasswordChangeSucceeded = true,
            Outcomes =
            [
                new ServiceUpdateOutcome
                {
                    ServerName = "SQL-01",
                    ServiceName = "MSSQLSERVER",
                    DisplayName = "SQL Server",
                    ExecutionWave = 1,
                    Success = false,
                    AfterState = "Stopped",
                    Attempts = 2,
                    Message = "Access denied"
                }
            ]
        };

        var failReport = EmailReportFormatter.BuildFromManualBatchReport(
            partialBatch,
            @"CONTOSO\svc_app",
            new[] { new TargetServer { Hostname = "SQL-01", DisplayName = "Primary SQL", ExecutionWave = 1 } },
            null,
            null,
            vaultSynced: true);

        Assert.Equal(AutomationRunStatus.PartialFailure, failReport.Status);
        Assert.Single(failReport.Failures);
        Assert.Equal("Primary SQL (SQL-01)", failReport.Failures[0].ServerLabel);
        Assert.False(string.IsNullOrWhiteSpace(failReport.Failures[0].SuggestedAction));
        Assert.Contains("[SvcPilot ACTION REQUIRED]", EmailReportFormatter.BuildSubject(failReport));
    }

    [Theory]
    [InlineData(true, true, true, true)]    // All three confirmed -> safe to include new vaulted password
    [InlineData(true, true, false, false)]  // Vault NOT updated (e.g. non-admin desktop) -> MUST NOT email stale vaulted password
    [InlineData(false, true, true, false)]  // IncludeNewPasswordInEmail disabled -> never include
    [InlineData(true, false, true, false)]  // AD did not rotate -> never include
    public void ShouldIncludeVaultPasswordInManualReport_BlocksStalePasswordWhenVaultNotSynced(
        bool includeInEmail,
        bool adRotated,
        bool vaultUpdated,
        bool expectedAllow)
    {
        var config = new AutomationConfig
        {
            Email = new EmailNotificationConfig { IncludeNewPasswordInEmail = includeInEmail }
        };
        var report = new AutomationRunReport
        {
            AdPasswordRotated = adRotated,
            VaultUpdatedAfterRotation = vaultUpdated
        };

        Assert.Equal(expectedAllow, EmailReportFormatter.ShouldIncludeVaultPasswordInManualReport(config, report));
    }
}
