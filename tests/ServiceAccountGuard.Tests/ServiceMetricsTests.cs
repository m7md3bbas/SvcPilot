using ServiceAccountGuard.Core.Models;
using ServiceAccountGuard.Core.Services;

namespace ServiceAccountGuard.Tests;

public sealed class ServiceMetricsTests
{
    [Theory]
    [InlineData("10.0.0.15", "Primary DB", "Primary DB")]
    [InlineData("10.0.0.15", "", "10.0.0.15")]
    [InlineData("SQL-SRV-01.contoso.local", "", "SQL-SRV-01")]
    [InlineData("SQL-SRV-01.contoso.local", "SQL Node 1", "SQL Node 1")]
    public void EffectiveServerTitle_ShowsLabelOrPreservesFullIpAddress(
        string serverName,
        string serverLabel,
        string expected)
    {
        var item = new ServiceItem
        {
            ServerName = serverName,
            ServerLabel = serverLabel
        };

        Assert.Equal(expected, item.EffectiveServerTitle);
    }

    [Fact]
    public void ComputeSummary_ComputesAllCountsAndPrimaryAccountInSinglePass()
    {
        var items = new List<ServiceItem>
        {
            new()
            {
                ServerName = "10.0.0.10",
                ServerLabel = "SQL Primary",
                ServiceName = "MSSQLSERVER",
                AccountName = @"CONTOSO\svc_app",
                State = "Running",
                StartMode = "Automatic",
                Kind = ServiceKind.SqlServerService
            },
            new()
            {
                ServerName = "10.0.0.10",
                ServerLabel = "SQL Primary",
                ServiceName = "SQLSERVERAGENT",
                AccountName = @"CONTOSO\svc_app",
                State = "Stopped",
                StartMode = "Automatic",
                Kind = ServiceKind.SqlServerService
            },
            new()
            {
                ServerName = "10.0.0.11",
                ServerLabel = "App Node",
                ServiceName = "AppWorker",
                AccountName = @"CONTOSO\svc_other",
                State = "Running",
                StartMode = "Automatic",
                Kind = ServiceKind.WindowsService
            },
            new()
            {
                ServerName = "10.0.0.12",
                ServerLabel = "Analytics",
                ServiceName = "MSSQL$BI",
                AccountName = @"CONTOSO\gmsa_bi$",
                IsGmsaAccount = true,
                State = "Running",
                StartMode = "Automatic",
                Kind = ServiceKind.SqlServerService
            }
        };

        var summary = ServiceMetrics.ComputeSummary(items);

        Assert.Equal(4, summary.Total);
        Assert.Equal(3, summary.Running);
        Assert.Equal(3, summary.SqlServices);
        Assert.Equal(1, summary.StoppedAutoAlerts);
        Assert.Equal(@"CONTOSO\svc_app", summary.PrimaryDomainAccount);
    }

    [Fact]
    public void MatchesFilter_MatchesByServerLabelOrIpOrFilterMode()
    {
        var svc = new ServiceItem
        {
            ServerName = "10.0.0.50",
            ServerLabel = "Tax Engine",
            ServiceName = "TaxSyncSvc",
            DisplayName = "Tax Sync Service",
            AccountName = @"CONTOSO\svc_app",
            State = "Stopped",
            StartMode = "Automatic",
            Kind = ServiceKind.WindowsService
        };

        Assert.True(ServiceMetrics.MatchesFilter(svc, ServiceFilterMode.All, "Tax Engine"));
        Assert.True(ServiceMetrics.MatchesFilter(svc, ServiceFilterMode.All, "10.0.0.50"));
        Assert.True(ServiceMetrics.MatchesFilter(svc, ServiceFilterMode.All, "Agent, TaxSync"));
        Assert.False(ServiceMetrics.MatchesFilter(svc, ServiceFilterMode.All, "Agent, SQL"));
        Assert.True(ServiceMetrics.MatchesFilter(svc, ServiceFilterMode.All, "Tax", serverFilter: "10.0.0.50"));
        Assert.False(ServiceMetrics.MatchesFilter(svc, ServiceFilterMode.All, "Tax", serverFilter: "10.0.0.99"));
        Assert.True(ServiceMetrics.MatchesFilter(svc, ServiceFilterMode.StoppedAlerts, null));
        Assert.False(ServiceMetrics.MatchesFilter(svc, ServiceFilterMode.Sql, null));
        Assert.False(ServiceMetrics.MatchesFilter(svc, ServiceFilterMode.Running, null));
    }

    [Fact]
    public void ImportFromFile_DeduplicatesHostnamesCaseInsensitively()
    {
        var tempCsv = Path.Combine(Path.GetTempPath(), $"sag_dedup_{Guid.NewGuid():N}.csv");
        try
        {
            File.WriteAllText(tempCsv, """
                Hostname,DisplayName,EnvironmentTag
                10.0.0.10,"Primary, Node",Production
                10.0.0.10,Duplicate,Production
                SRV-01,App Server,Staging
                srv-01,App Server Dup,Staging
                """);

            var imported = ServerInventoryStore.ImportFromFile(tempCsv);

            Assert.Equal(2, imported.Count);
            Assert.Equal("Primary, Node", imported[0].DisplayName);
            Assert.Equal("SRV-01", imported[1].Hostname);
        }
        finally
        {
            if (File.Exists(tempCsv))
            {
                File.Delete(tempCsv);
            }
        }
    }
}
