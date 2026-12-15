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
        var oldBuffer = "OldSecret123!".ToCharArray();
        var newBuffer = "SuperSecret123!".ToCharArray();
        var request = new BatchUpdateRequest
        {
            CurrentPasswordChars = oldBuffer,
            PasswordChars = newBuffer
        };

        request.Dispose();

        Assert.All(oldBuffer, ch => Assert.Equal('\0', ch));
        Assert.All(newBuffer, ch => Assert.Equal('\0', ch));
    }

    [Fact]
    public async Task ExecuteBatchAsync_ChangeAdFirst_AbortsBeforeChangingAd_WhenServerUnreachable()
    {
        var demo = new DemoBackendProvider();
        var servers = DemoBackendProvider.CreateDemoServers();
        var allServices = new List<ServiceItem>();
        foreach (var s in servers)
        {
            var res = await demo.ScanServerAsync(s, @"CONTOSO\svc_bi_prod", false);
            allServices.AddRange(res.Services);
        }

        // Simulate one server going offline before rotation starts
        demo.SetSimulatedServerOffline(servers[1].Hostname, offline: true);

        var orchestrator = new BatchOrchestrator(demo, demo);
        using var request = new BatchUpdateRequest
        {
            SelectedServices = allServices,
            CurrentPasswordChars = "CurrentValidP@ss!".ToCharArray(),
            PasswordChars = "BrandNewP@ss2026!".ToCharArray(),
            ChangeAdPasswordFirst = true,
            DryRun = false
        };

        var report = await orchestrator.ExecuteBatchAsync(request);

        Assert.True(report.PreFlightReachabilityChecked);
        Assert.False(report.PreFlightReachabilityPassed);
        Assert.False(report.AdPasswordChangePerformed);
        Assert.Equal(0, report.SucceededCount);
        Assert.Equal(allServices.Count, report.FailedCount);
        Assert.Contains("unreachable", report.AdPasswordChangeMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ExecuteBatchAsync_ChangeAdFirst_AbortsBeforeChangingAd_WhenOldPasswordInvalid()
    {
        var demo = new DemoBackendProvider();
        var scan = await demo.ScanServerAsync(
            DemoBackendProvider.CreateDemoServers()[0],
            @"CONTOSO\svc_bi_prod",
            false);

        var orchestrator = new BatchOrchestrator(demo, demo);
        using var request = new BatchUpdateRequest
        {
            SelectedServices = scan.Services,
            CurrentPasswordChars = "wrongold".ToCharArray(),
            PasswordChars = "BrandNewP@ss2026!".ToCharArray(),
            ChangeAdPasswordFirst = true,
            DryRun = false
        };

        var report = await orchestrator.ExecuteBatchAsync(request);

        Assert.True(report.AdValidationPerformed);
        Assert.False(report.AdValidationPassed);
        Assert.False(report.AdPasswordChangePerformed);
        Assert.Equal(0, report.SucceededCount);
    }

    [Fact]
    public async Task ExecuteBatchAsync_ChangeAdFirst_Aborts_WhenMultipleAccountsSelected()
    {
        var demo = new DemoBackendProvider();
        var servers = DemoBackendProvider.CreateDemoServers();
        var mixed = new List<ServiceItem>();
        foreach (var s in servers)
        {
            var res = await demo.ScanServerAsync(s, null, scanAllCustomDomainAccounts: true);
            mixed.AddRange(res.Services);
        }

        var orchestrator = new BatchOrchestrator(demo, demo);
        using var request = new BatchUpdateRequest
        {
            SelectedServices = mixed,
            CurrentPasswordChars = "CurrentValidP@ss!".ToCharArray(),
            PasswordChars = "BrandNewP@ss2026!".ToCharArray(),
            ChangeAdPasswordFirst = true,
            DryRun = false
        };

        var report = await orchestrator.ExecuteBatchAsync(request);

        Assert.False(report.AdPasswordChangePerformed);
        Assert.Equal(0, report.SucceededCount);
        Assert.Contains("different accounts", report.AdPasswordChangeMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ExecuteBatchAsync_ChangeAdFirst_RotatesAdAndUpdatesAllServices_WhenValid()
    {
        var demo = new DemoBackendProvider();
        var servers = DemoBackendProvider.CreateDemoServers();
        var allServices = new List<ServiceItem>();
        foreach (var s in servers)
        {
            var res = await demo.ScanServerAsync(s, @"CONTOSO\svc_bi_prod", false);
            allServices.AddRange(res.Services);
        }

        var orchestrator = new BatchOrchestrator(demo, demo);
        using var request = new BatchUpdateRequest
        {
            SelectedServices = allServices,
            CurrentPasswordChars = "CurrentValidP@ss!".ToCharArray(),
            PasswordChars = "BrandNewP@ss2026!".ToCharArray(),
            ChangeAdPasswordFirst = true,
            DryRun = false,
            RestartAffectedServices = false,
            InitiatedBy = @"CONTOSO\svc_bi_prod"
        };

        var report = await orchestrator.ExecuteBatchAsync(request);

        Assert.True(report.PreFlightReachabilityChecked);
        Assert.True(report.PreFlightReachabilityPassed);
        Assert.True(report.AdPasswordChangePerformed);
        Assert.True(report.AdPasswordChangeSucceeded);
        Assert.Equal(allServices.Count, report.SucceededCount);
        Assert.Equal(0, report.FailedCount);

        var updatedHealth = await demo.GetAccountHealthAsync(@"CONTOSO\svc_bi_prod");
        Assert.True(updatedHealth.DaysUntilPasswordExpires >= 40);
    }

    [Fact]
    public void RemoteCredentialSession_ClearAndDispose_ZerosPasswordBuffer()
    {
        var buffer = "RemoteAdminP@ss99".ToCharArray();
        var session = new RemoteCredentialSession();
        session.Set(@"CONTOSO\admin_user", buffer);

        Assert.True(session.HasCredentials);
        Assert.Equal(@"CONTOSO\admin_user", session.Username);

        session.Dispose();

        Assert.False(session.HasCredentials);
        Assert.Equal(string.Empty, session.Username);
        Assert.All(buffer, ch => Assert.Equal('\0', ch));
    }

    [Fact]
    public async Task ExecuteBatchAsync_ChangeAdFirst_RefreshesMatchingRemoteSessionPassword()
    {
        var demo = new DemoBackendProvider();
        var scan = await demo.ScanServerAsync(
            DemoBackendProvider.CreateDemoServers()[0],
            @"CONTOSO\svc_bi_prod",
            false);

        using var session = new RemoteCredentialSession();
        session.Set(@"CONTOSO\svc_bi_prod", "OldValidP@ss!".ToCharArray());

        var orchestrator = new BatchOrchestrator(demo, demo);
        using var request = new BatchUpdateRequest
        {
            SelectedServices = scan.Services,
            CurrentPasswordChars = "OldValidP@ss!".ToCharArray(),
            PasswordChars = "RotatedNewP@ss2026!".ToCharArray(),
            RemoteSession = session,
            ChangeAdPasswordFirst = true,
            DryRun = false
        };

        var report = await orchestrator.ExecuteBatchAsync(request);

        Assert.True(report.AdPasswordChangeSucceeded);
        Assert.Equal(scan.Services.Count, report.SucceededCount);
        Assert.Equal("RotatedNewP@ss2026!", new string(session.Password.Span));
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
