using System.Collections.Concurrent;
using System.Diagnostics;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;
using Xunit.Abstractions;

namespace SvcPilot.Tests;

public sealed class ScaleAndStressTests
{
    private readonly ITestOutputHelper _output;

    public ScaleAndStressTests(ITestOutputHelper output) => _output = output;

    [Fact]
    public async Task ScaleTest_50Servers_20ServicesEach_ScanFilterMetricsDryRunAndCsvAudit()
    {
        var demo = new DemoBackendProvider();
        demo.LoadScaleTestDataset(serverCount: 50, servicesPerServer: 20);
        var servers = demo.GetActiveDemoServers();
        Assert.Equal(50, servers.Count);

        // 1. Parallel 50-server scan (SemaphoreSlim(6), matching MainViewModel)
        var swScan = Stopwatch.StartNew();
        using var scanThrottle = new SemaphoreSlim(6);
        var activeScans = 0;
        var peakScanConcurrency = 0;

        var scanTasks = servers.Select(async srv =>
        {
            await scanThrottle.WaitAsync();
            var cur = Interlocked.Increment(ref activeScans);
            UpdatePeak(ref peakScanConcurrency, cur);
            try
            {
                return await demo.ScanServerAsync(srv, null, scanAllCustomDomainAccounts: true);
            }
            finally
            {
                Interlocked.Decrement(ref activeScans);
                scanThrottle.Release();
            }
        }).ToList();

        var scanResults = await Task.WhenAll(scanTasks);
        swScan.Stop();

        var allServices = scanResults.SelectMany(r => r.Services).ToList();
        Assert.Equal(50, scanResults.Count(r => r.Reachable));
        Assert.Equal(1000, allServices.Count);
        Assert.InRange(peakScanConcurrency, 2, 6);

        // 2. Summary counters + multi-keyword filtering across 1,000 services
        var swFilter = Stopwatch.StartNew();
        var summary = ServiceMetrics.ComputeSummary(allServices);
        var sqlAgentMatches = allServices
            .Where(s => ServiceMetrics.MatchesFilter(s, ServiceFilterMode.All, "SQL, Agent", null))
            .ToList();
        var singleServerMatches = allServices
            .Where(s => ServiceMetrics.MatchesFilter(s, ServiceFilterMode.All, string.Empty, servers[0].Hostname))
            .ToList();
        swFilter.Stop();

        Assert.Equal(1000, summary.Total);
        Assert.Equal(120, summary.SqlServices); // 20 SQL hosts * 6 SQL services
        Assert.Equal(20, singleServerMatches.Count);
        Assert.True(sqlAgentMatches.Count >= 120);
        Assert.True(swFilter.ElapsedMilliseconds < 250, $"Filtering 1,000 services took {swFilter.ElapsedMilliseconds} ms");

        // 3. Dry-Run across all 1,000 services + CSV Audit Export
        var orchestrator = new BatchOrchestrator(demo, demo, maxParallelServers: 4);
        var swDry = Stopwatch.StartNew();
        BatchUpdateReport dryReport;
        using (var req = new BatchUpdateRequest
        {
            SelectedServices = allServices,
            DryRun = true,
            RestartAffectedServices = true
        })
        {
            dryReport = await orchestrator.ExecuteBatchAsync(req);
        }
        swDry.Stop();

        Assert.Equal(1000, dryReport.TotalTargeted);
        Assert.Equal(950, dryReport.SucceededCount); // 950 regular AD services eligible
        Assert.Equal(50, dryReport.SkippedCount);    // 50 gMSA accounts skipped safely
        Assert.Equal(0, dryReport.FailedCount);

        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_scale_csv_{Guid.NewGuid():N}");
        try
        {
            var swCsv = Stopwatch.StartNew();
            var csvPath = AuditLogger.ExportBatchReportCsv(dryReport, tempDir);
            swCsv.Stop();

            var lines = File.ReadAllLines(csvPath);
            Assert.Equal(1001, lines.Length); // header + 1,000 rows

            _output.WriteLine(
                $"[50x20=1000 BENCHMARK] Scan(6-parallel): {swScan.ElapsedMilliseconds} ms (peak={peakScanConcurrency}) | " +
                $"Summary+Filter(1000 rows): {swFilter.ElapsedMilliseconds} ms | " +
                $"Dry-Run(1000 svcs): {swDry.ElapsedMilliseconds} ms | " +
                $"CSV Export(1000 rows): {swCsv.ElapsedMilliseconds} ms ({new FileInfo(csvPath).Length / 1024} KB)");
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task ScaleTest_50Servers_1000Services_HybridBatchWith50ServerWmiLockingAndFaultIsolation()
    {
        var demo = new DemoBackendProvider();
        demo.LoadScaleTestDataset(serverCount: 50, servicesPerServer: 20);
        var servers = demo.GetActiveDemoServers();

        // Build 1,000 non-gMSA services across 50 servers for a full live-simulated batch update
        var services = new List<ServiceItem>(1000);
        for (var srvIdx = 1; srvIdx <= 50; srvIdx++)
        {
            var host = servers[srvIdx - 1].Hostname;
            for (var svcIdx = 1; svcIdx <= 20; svcIdx++)
            {
                services.Add(new ServiceItem
                {
                    ServerName = host,
                    ServerLabel = servers[srvIdx - 1].DisplayName,
                    ServiceName = $"Svc_{svcIdx:D2}",
                    DisplayName = $"Service {svcIdx:D2}",
                    AccountName = @"CONTOSO\svc_bi_prod",
                    State = "Running",
                    StartMode = "Automatic",
                    Kind = svcIdx <= 4 ? ServiceKind.SqlServerService : ServiceKind.WindowsService,
                    SqlWmiNamespace = svcIdx <= 4 ? @"root\Microsoft\SqlServer\ComputerManagement16" : null
                });
            }
        }

        var leaseStore = new ConcurrentRegistryLeaseStore();
        // Use real 50ms fencing delay to prove batched single-fencing scales smoothly across 50 servers
        var lockManager = new WmiTargetServerLockManager(
            leaseStore,
            coordinatorServer: "MGMT-01.contoso.local",
            leaseTtl: TimeSpan.FromMinutes(10),
            localMutexName: $"Local\\SvcPilot.Scale50.{Guid.NewGuid():N}",
            fencingDelayMs: 50);

        var failKey1 = ServiceItem.BuildUniqueKey(servers[9].Hostname, "Svc_05");
        var failKey2 = ServiceItem.BuildUniqueKey(servers[34].Hostname, "Svc_12");

        var trackingUpdater = new FastScaleTrackingUpdater(
            failKeys: new HashSet<string>(StringComparer.OrdinalIgnoreCase) { failKey1, failKey2 });

        var orchestrator = new BatchOrchestrator(
            demo,
            trackingUpdater,
            maxParallelServers: 4,
            lockManager: lockManager);

        var sw = Stopwatch.StartNew();
        BatchUpdateReport report;
        using (var req = new BatchUpdateRequest
        {
            SelectedServices = services,
            PasswordChars = "ScaleTestP@ss2026!".ToCharArray(),
            ValidateWithAdFirst = true,
            DryRun = false,
            RestartAffectedServices = true,
            Resilience = new BatchResilienceOptions
            {
                BaseRetryDelayMs = 5,
                InterWaveStabilizationDelayMs = 5
            }
        })
        {
            report = await orchestrator.ExecuteBatchAsync(req);
        }
        sw.Stop();

        Assert.False(report.LockBlocked);
        Assert.Equal(1000, report.TotalTargeted);
        Assert.Equal(998, report.SucceededCount);
        Assert.Equal(2, report.FailedCount);

        // Verify hybrid concurrency invariants across all 50 servers / 1,000 services:
        Assert.InRange(trackingUpdater.PeakGlobalConcurrency, 2, 4);
        Assert.Equal(1, trackingUpdater.PeakPerServerConcurrency);

        // Verify ALL 50 server locks + coordinator account lock were cleanly released (0 leaked locks!)
        Assert.Equal(0, leaseStore.TotalRemainingValues);

        _output.WriteLine(
            $"[50x20=1000 LIVE BATCH + 50-SERVER WMI LOCKS] Total: {sw.ElapsedMilliseconds} ms | " +
            $"Succeeded: {report.SucceededCount}/1000 (2 isolated faults) | " +
            $"PeakGlobalServers={trackingUpdater.PeakGlobalConcurrency}/4 | " +
            $"PeakPerServer={trackingUpdater.PeakPerServerConcurrency}/1 | " +
            $"RemainingLeakedLocks={leaseStore.TotalRemainingValues}");
    }

    [Fact]
    public void ScaleTest_50ServerImportMerge_ParallelDnsPreResolution()
    {
        var incoming = Enumerable.Range(1, 50)
            .Select(i => new TargetServer
            {
                Hostname = $"10.20.0.{i}",
                DisplayName = $"Server {i:D2}",
                EnvironmentTag = "Production"
            })
            .ToList();

        // Simulate 80ms slow DNS lookup per server -> sequential would take ~4,000 ms;
        // verify genuine parallel execution (peak concurrency >= 2) plus faster-than-sequential completion
        // (generous 3,500 ms ceiling avoids false flakes on loaded 2-vCPU CI runners).
        var active = 0;
        var peakConcurrency = 0;
        var merger = new ServerInventoryMerger(host =>
        {
            var current = Interlocked.Increment(ref active);
            UpdatePeak(ref peakConcurrency, current);
            try
            {
                Thread.Sleep(80);
                return [host];
            }
            finally
            {
                Interlocked.Decrement(ref active);
            }
        });

        var sw = Stopwatch.StartNew();
        var merged = merger.ApplyImport(Array.Empty<TargetServer>(), incoming, ServerImportMode.ReplaceAll);
        sw.Stop();

        Assert.Equal(50, merged.ResultingServers.Count);
        Assert.True(peakConcurrency >= 2, $"Expected parallel DNS pre-resolution (peakConcurrency >= 2), observed {peakConcurrency}.");
        Assert.True(sw.ElapsedMilliseconds < 3500, $"Parallel 50-server import took {sw.ElapsedMilliseconds} ms (expected < 3500 ms vs ~4000 ms sequential)");

        _output.WriteLine($"[50-SERVER IMPORT WITH 80ms DNS EACH] Completed in {sw.ElapsedMilliseconds} ms (peakConcurrency={peakConcurrency}, vs ~4000 ms sequential).");
    }

    private static void UpdatePeak(ref int peak, int current)
    {
        int observed;
        while (current > (observed = Volatile.Read(ref peak)))
        {
            if (Interlocked.CompareExchange(ref peak, current, observed) == observed)
            {
                break;
            }
        }
    }

    private sealed class FastScaleTrackingUpdater : IServiceCredentialUpdater
    {
        private readonly HashSet<string> _failKeys;
        private readonly object _sync = new();
        private readonly Dictionary<string, int> _activePerServer = new(StringComparer.OrdinalIgnoreCase);
        private int _activeGlobal;

        public int PeakGlobalConcurrency { get; private set; }
        public int PeakPerServerConcurrency { get; private set; }

        public FastScaleTrackingUpdater(HashSet<string> failKeys) => _failKeys = failKeys;

        public Task<(bool Reachable, string Message)> CheckServerReachableAsync(
            string serverName,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            Task.FromResult((true, "OK"));

        public async Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
            ServiceItem service,
            string accountName,
            ReadOnlyMemory<char> password,
            bool restartService,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default)
        {
            lock (_sync)
            {
                _activeGlobal++;
                if (_activeGlobal > PeakGlobalConcurrency) PeakGlobalConcurrency = _activeGlobal;

                var srvCur = _activePerServer.TryGetValue(service.ServerName, out var c) ? c + 1 : 1;
                _activePerServer[service.ServerName] = srvCur;
                if (srvCur > PeakPerServerConcurrency) PeakPerServerConcurrency = srvCur;
            }

            try
            {
                await Task.Delay(2, cancellationToken);
                if (_failKeys.Contains(service.UniqueKey))
                {
                    throw new InvalidOperationException("Simulated transient WMI fault");
                }

                return (true, "Running", "Updated");
            }
            finally
            {
                lock (_sync)
                {
                    _activeGlobal--;
                    _activePerServer[service.ServerName]--;
                }
            }
        }

        public Task<(bool Success, string AfterState, string Message)> StartServiceAsync(
            ServiceItem service,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            Task.FromResult((true, "Running", "Started"));
    }

    private sealed class ConcurrentRegistryLeaseStore : IRemoteRegistryLeaseStore
    {
        private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, string>> _hosts =
            new(StringComparer.OrdinalIgnoreCase);

        public int TotalRemainingValues => _hosts.Values.Sum(d => d.Count);

        public Task<string?> ReadLeaseJsonAsync(string host, string valueName, string? remoteAuthAccount, ReadOnlyMemory<char> remoteAuthPassword, CancellationToken cancellationToken = default) =>
            Task.FromResult(_hosts.TryGetValue(host, out var dict) && dict.TryGetValue(valueName, out var v) ? v : null);

        public Task WriteLeaseJsonAsync(string host, string valueName, string json, string? remoteAuthAccount, ReadOnlyMemory<char> remoteAuthPassword, CancellationToken cancellationToken = default)
        {
            _hosts.GetOrAdd(host, _ => new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase))[valueName] = json;
            return Task.CompletedTask;
        }

        public Task DeleteLeaseValueAsync(string host, string valueName, string? remoteAuthAccount, ReadOnlyMemory<char> remoteAuthPassword, CancellationToken cancellationToken = default)
        {
            if (_hosts.TryGetValue(host, out var dict))
            {
                dict.TryRemove(valueName, out _);
            }

            return Task.CompletedTask;
        }

        public Task<IReadOnlyDictionary<string, string>> ListAllLeaseValuesAsync(string host, string? remoteAuthAccount, ReadOnlyMemory<char> remoteAuthPassword, CancellationToken cancellationToken = default)
        {
            IReadOnlyDictionary<string, string> copy = _hosts.TryGetValue(host, out var dict)
                ? new Dictionary<string, string>(dict, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            return Task.FromResult(copy);
        }
    }
}
