using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class WaveAutoClassifierTests
{
    [Fact]
    public void AssignWaves_ClassifiesDbAppEdgeAndSkipsUnscannedServers()
    {
        var servers = new List<TargetServer>
        {
            new() { Hostname = "DB-01", ExecutionWave = 3 },
            new() { Hostname = "ERP-01", ExecutionWave = 1 },
            new() { Hostname = "BI-01", ExecutionWave = 1 },
            new() { Hostname = "WEB-01", ExecutionWave = 1 },
            new() { Hostname = "HYBRID-DB-APP", ExecutionWave = 2 },
            new() { Hostname = "UNSCANNED-01", ExecutionWave = 2 }
        };

        var services = new List<ServiceItem>
        {
            new() { ServerName = "DB-01", ServiceName = "MSSQLSERVER", DisplayName = "SQL Server (MSSQLSERVER)", Kind = ServiceKind.SqlServerService, SqlServiceTypeName = "SQL Server Engine" },
            new() { ServerName = "ERP-01", ServiceName = "AOS60$01", DisplayName = "Microsoft Dynamics AX Object Server 6.3$01", Kind = ServiceKind.WindowsService },
            new() { ServerName = "BI-01", ServiceName = "ReportServer", DisplayName = "SQL Server Reporting Services", Kind = ServiceKind.SqlServerService, SqlServiceTypeName = "SQL Server Reporting Services (SSRS)" },
            new() { ServerName = "WEB-01", ServiceName = "CustomTaxSync", DisplayName = "Tax Sync Connector", Kind = ServiceKind.WindowsService },
            // Mixed DB + App on the same host MUST stay Wave 1 so DB starts first
            new() { ServerName = "HYBRID-DB-APP", ServiceName = "MSSQL$PROD", DisplayName = "SQL Server (PROD)", Kind = ServiceKind.SqlServerService, SqlServiceTypeName = "SQL Server Engine" },
            new() { ServerName = "HYBRID-DB-APP", ServiceName = "AOS60$02", DisplayName = "Microsoft Dynamics AX Object Server", Kind = ServiceKind.WindowsService }
        };

        var result = WaveAutoClassifier.AssignWaves(servers, services);

        Assert.Equal(1, servers.First(s => s.Hostname == "DB-01").ExecutionWave);
        Assert.Equal(2, servers.First(s => s.Hostname == "ERP-01").ExecutionWave);
        Assert.Equal(2, servers.First(s => s.Hostname == "BI-01").ExecutionWave);
        Assert.Equal(3, servers.First(s => s.Hostname == "WEB-01").ExecutionWave);
        Assert.Equal(1, servers.First(s => s.Hostname == "HYBRID-DB-APP").ExecutionWave);
        // Unscanned server remains untouched
        Assert.Equal(2, servers.First(s => s.Hostname == "UNSCANNED-01").ExecutionWave);

        Assert.Equal(5, result.ServersUpdated);
        Assert.Equal(2, result.Wave1DbCount);
        Assert.Equal(2, result.Wave2AppCount);
        Assert.Equal(1, result.Wave3EdgeCount);
        Assert.Equal(1, result.UnscannedSkippedCount);
    }

    [Fact]
    public void AssignWaves_ReturnsHelpfulMessageWhenNothingScannedYet()
    {
        var servers = new List<TargetServer> { new() { Hostname = "SRV-01", ExecutionWave = 1 } };
        var result = WaveAutoClassifier.AssignWaves(servers, Array.Empty<ServiceItem>());

        Assert.Equal(0, result.ServersUpdated);
        Assert.Equal(1, result.UnscannedSkippedCount);
        Assert.Contains("Scan your servers first", result.Summary);
    }
}
