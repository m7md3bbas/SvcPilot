using System.Management;
using System.Runtime.Versioning;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

/// <summary>
/// Safe, read-only real Windows OS integration tests (no mocks) exercising live WMI
/// (<c>root\cimv2</c>, <c>Win32_Service</c>, <c>ASSOCIATORS OF Win32_DependentService</c>,
/// <c>root\Microsoft\Windows\TaskScheduler</c>) against the local Windows machine.
/// </summary>
[SupportedOSPlatform("windows")]
[Trait("Category", "Integration")]
public sealed class WindowsRealIntegrationTests
{
    [Fact]
    public async Task RealWindowsWmi_CheckServerReachable_ConnectsToLocalhost()
    {
        var updater = new WmiServiceUpdater();
        var (reachable, message) = await updater.CheckServerReachableAsync("localhost");

        Assert.True(reachable, message);
    }

    [Fact]
    public async Task RealWindowsWmi_ServiceScanner_ScansLocalWindowsServicesWithoutError()
    {
        var scanner = new WmiServiceScanner();
        var localhost = new TargetServer
        {
            Hostname = "localhost",
            DisplayName = "Local Test Host",
            ExecutionWave = 1,
            Enabled = true
        };

        var result = await scanner.ScanServerAsync(localhost, targetAccount: null, scanAllCustomDomainAccounts: true);

        Assert.True(result.Reachable, result.ErrorMessage);
    }

    [Fact]
    public async Task RealWindowsWmi_StateOnlyScan_QueriesTargetedServicesFastWithoutSqlOrDependentOverhead()
    {
        var scanner = new WmiServiceScanner();
        var localhost = new TargetServer
        {
            Hostname = "localhost",
            DisplayName = "Local Test Host",
            ExecutionWave = 1,
            Enabled = true
        };

        var result = await scanner.ScanServerStatesOnlyAsync(
            localhost,
            targetAccount: null,
            targetServiceNames: ["RpcSs", "EventLog"]);

        Assert.True(result.Reachable, result.ErrorMessage);
        Assert.Equal(2, result.Services.Count);
        Assert.Contains(result.Services, s => s.ServiceName.Equals("RpcSs", StringComparison.OrdinalIgnoreCase) && s.IsRunning);
        Assert.Contains(result.Services, s => s.ServiceName.Equals("EventLog", StringComparison.OrdinalIgnoreCase) && s.IsRunning);
    }

    [Fact]
    public async Task RealWindowsWmi_NonServiceConsumerScanner_QueriesLocalTaskSchedulerCleanly()
    {
        var consumerScanner = new WmiNonServiceConsumerScanner();
        var localhost = new TargetServer { Hostname = "localhost", DisplayName = "Local Host" };

        var result = await consumerScanner.ScanServerConsumersAsync(localhost, @"NONEXISTENT_DOMAIN\nonexistent_test_acct");

        Assert.Equal("localhost", result.ServerName);
        Assert.Empty(result.Findings);
    }

    [Fact]
    public void RealWindowsWmi_AssociatorsOfDependentServices_ReturnsLiveRpcSsDependents()
    {
        var scope = WmiConnectionFactory.CreateScope("localhost", @"root\cimv2");
        scope.Connect();

        using var searcher = new ManagementObjectSearcher(
            scope,
            new ObjectQuery("ASSOCIATORS OF {Win32_Service.Name='RpcSs'} WHERE AssocClass=Win32_DependentService Role=Antecedent"),
            WmiConnectionFactory.CreateQueryOptions());
        using var results = searcher.Get();

        var names = new List<string>();
        foreach (ManagementObject obj in results)
        {
            using (obj)
            {
                var name = obj["Name"]?.ToString();
                if (!string.IsNullOrWhiteSpace(name))
                {
                    names.Add(name);
                }
            }
        }

        Assert.NotEmpty(names);
    }
}
