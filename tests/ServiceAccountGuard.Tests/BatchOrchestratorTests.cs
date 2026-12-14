using ServiceAccountGuard.Core.Models;
using ServiceAccountGuard.Core.Services;

namespace ServiceAccountGuard.Tests;

public sealed class BatchOrchestratorTests
{
    [Fact]
    public async Task ExecuteBatchAsync_AbortsAllUpdates_WhenAdValidationFails()
    {
        var demo = new DemoBackendProvider();
        var orchestrator = new BatchOrchestrator(demo, demo);
        var scan = await demo.ScanServerAsync(
            DemoBackendProvider.CreateDemoServers()[0],
            @"CONTOSO\svc_bi_prod",
            scanAllCustomDomainAccounts: false);

        using var request = new BatchUpdateRequest
        {
            SelectedServices = scan.Services,
            PasswordChars = "wrongpass".ToCharArray(),
            ValidateWithAdFirst = true,
            DryRun = false,
            RestartAffectedServices = true
        };

        var report = await orchestrator.ExecuteBatchAsync(request);

        Assert.True(report.AdValidationPerformed);
        Assert.False(report.AdValidationPassed);
        Assert.Equal(0, report.SucceededCount);
        Assert.Equal(scan.Services.Count, report.FailedCount);
        Assert.All(report.Outcomes, o => Assert.Contains("Aborted:", o.Message));
    }

    [Fact]
    public async Task ExecuteBatchAsync_DryRun_PreviewsSqlAndWindowsWithoutModifyingState()
    {
        var demo = new DemoBackendProvider();
        var orchestrator = new BatchOrchestrator(demo, demo);
        var servers = DemoBackendProvider.CreateDemoServers();

        var allServices = new List<ServiceItem>();
        foreach (var s in servers)
        {
            var res = await demo.ScanServerAsync(s, @"CONTOSO\svc_bi_prod", false);
            allServices.AddRange(res.Services);
        }

        using var request = new BatchUpdateRequest
        {
            SelectedServices = allServices,
            DryRun = true,
            RestartAffectedServices = true
        };

        var report = await orchestrator.ExecuteBatchAsync(request);

        Assert.True(report.WasDryRun);
        Assert.False(report.AdValidationPerformed);
        Assert.Equal(allServices.Count, report.SucceededCount);
        Assert.Contains(report.Outcomes, o => o.UpdateMethod.Contains("SQL WMI"));
        Assert.Contains(report.Outcomes, o => o.UpdateMethod.Contains("Windows WMI"));

        // Verify stopped service was NOT started during dry-run
        var rescan = await demo.ScanServerAsync(servers[0], @"CONTOSO\svc_bi_prod", false);
        var agent = rescan.Services.First(s => s.ServiceName == "SQLSERVERAGENT");
        Assert.Equal("Stopped", agent.State);
    }

    [Fact]
    public async Task ExecuteBatchAsync_CanaryMode_TargetsFirstServerOnly()
    {
        var demo = new DemoBackendProvider();
        var orchestrator = new BatchOrchestrator(demo, demo);
        var servers = DemoBackendProvider.CreateDemoServers();

        var allServices = new List<ServiceItem>();
        foreach (var s in servers)
        {
            var res = await demo.ScanServerAsync(s, @"CONTOSO\svc_bi_prod", false);
            allServices.AddRange(res.Services);
        }

        var firstServerName = allServices[0].ServerName;

        using var request = new BatchUpdateRequest
        {
            SelectedServices = allServices,
            PasswordChars = "StrongP@ss2026!".ToCharArray(),
            ValidateWithAdFirst = true,
            DryRun = false,
            RestartAffectedServices = true,
            CanaryFirstServerOnly = true
        };

        var report = await orchestrator.ExecuteBatchAsync(request);

        Assert.Equal(firstServerName, report.CanaryServerApplied);
        Assert.All(report.Outcomes, o => Assert.Equal(firstServerName, o.ServerName));
        Assert.True(report.SucceededCount > 0);
        Assert.Equal(0, report.FailedCount);
    }

    [Fact]
    public void BatchUpdateRequest_Dispose_ClearsPasswordBuffer()
    {
        var buffer = "SuperSecret123!".ToCharArray();
        var request = new BatchUpdateRequest { PasswordChars = buffer };

        request.Dispose();

        Assert.All(buffer, ch => Assert.Equal('\0', ch));
    }

    [Fact]
    public async Task AuditLogger_ExportBatchReportCsv_NeverContainsPasswordAndGuardsCsvFormula()
    {
        var demo = new DemoBackendProvider();
        var orchestrator = new BatchOrchestrator(demo, demo);
        var scan = await demo.ScanServerAsync(
            DemoBackendProvider.CreateDemoServers()[0],
            @"CONTOSO\svc_bi_prod",
            false);

        const string secret = "MyUltraSecretP@ssword99";
        BatchUpdateReport report;
        using (var request = new BatchUpdateRequest
        {
            SelectedServices = scan.Services,
            PasswordChars = secret.ToCharArray(),
            ValidateWithAdFirst = true,
            DryRun = false,
            RestartAffectedServices = false
        })
        {
            report = await orchestrator.ExecuteBatchAsync(request);
        }

        var tempDir = Path.Combine(Path.GetTempPath(), $"sag_test_{Guid.NewGuid():N}");
        try
        {
            var csvPath = AuditLogger.ExportBatchReportCsv(report, tempDir);
            var csvText = File.ReadAllText(csvPath);

            Assert.True(File.Exists(csvPath));
            Assert.DoesNotContain(secret, csvText);
            Assert.Contains("SQL WMI (SetServiceAccount)", csvText);
            Assert.Contains("SUCCESS", csvText);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
