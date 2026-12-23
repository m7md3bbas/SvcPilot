using System.Collections.Concurrent;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class ResilienceAndWavesTests
{
    [Theory]
    [InlineData("Error 1069: The service did not start due to a logon failure.", FailureCategory.AuthenticationOrLockout, false)]
    [InlineData("Access Denied connecting to remote WMI.", FailureCategory.AuthenticationOrLockout, false)]
    [InlineData("The RPC server is unavailable (0x800706BA).", FailureCategory.ServerUnreachable, false)]
    [InlineData("Connection timed out after 25s.", FailureCategory.ServerUnreachable, false)]
    [InlineData("Blocked for safety: SQL Server WMI namespace unavailable.", FailureCategory.SafetyBlocked, false)]
    [InlineData("Skipped: gMSA account is AD-managed.", FailureCategory.SafetyBlocked, false)]
    [InlineData("Error 1055: The service database is locked.", FailureCategory.Transient, true)]
    [InlineData("Service start timed out waiting for SQL recovery.", FailureCategory.Transient, true)]
    [InlineData("Timed out after 120s waiting for service to reach Running state.", FailureCategory.Transient, true)]
    [InlineData("WMI timeout connecting to 'SQL-01': Timed out", FailureCategory.ServerUnreachable, false)]
    [InlineData("Transient WMI service restart busy.", FailureCategory.Transient, true)]
    public void ResilienceClassifier_CategorizesErrorsAndRetryEligibilityAccurately(
        string message,
        FailureCategory expectedCategory,
        bool expectedRetry)
    {
        var category = ResilienceClassifier.Classify(message);
        Assert.Equal(expectedCategory, category);
        Assert.Equal(expectedRetry, ResilienceClassifier.ShouldRetry(category));
    }

    [Fact]
    public async Task ExecuteBatchAsync_ExecutesWavesInStrictOrder_Wave1BeforeWave2BeforeWave3()
    {
        var demo = new DemoBackendProvider();
        var log = new ConcurrentQueue<(int Wave, string Server, string Phase)>();

        var updater = new ScriptedUpdater(async (svc, _) =>
        {
            log.Enqueue((svc.ServerExecutionWave, svc.ServerName, "START"));
            await Task.Delay(20);
            log.Enqueue((svc.ServerExecutionWave, svc.ServerName, "END"));
            return (true, "Running", "Updated");
        });

        var services = new List<ServiceItem>
        {
            MakeService("EDGE-01", "TaxWorker", wave: 3),
            MakeService("APP-01", "AOS60$01", wave: 2),
            MakeService("DB-01", "MSSQLSERVER", wave: 1),
            MakeService("DB-02", "MSSQLSERVER", wave: 1),
            MakeService("APP-02", "AOS60$02", wave: 2)
        };

        var orchestrator = new BatchOrchestrator(demo, updater, maxParallelServers: 4);
        using var req = new BatchUpdateRequest
        {
            SelectedServices = services,
            PasswordChars = "K9m#vQ4x-R2n?pT8wZ5+".ToCharArray(),
            ValidateWithAdFirst = false,
            RestartAffectedServices = true,
            Resilience = new BatchResilienceOptions
            {
                EnableWaveOrdering = true,
                BaseRetryDelayMs = 5,
                InterWaveStabilizationDelayMs = 15
            }
        };

        var report = await orchestrator.ExecuteBatchAsync(req);

        Assert.Equal(3, report.WavesExecuted);
        Assert.Equal(5, report.SucceededCount);
        Assert.Equal(0, report.FailedCount);
        Assert.False(report.CircuitBreakerTripped);

        var events = log.ToList();
        var lastWave1End = events.FindLastIndex(e => e.Wave == 1 && e.Phase == "END");
        var firstWave2Start = events.FindIndex(e => e.Wave == 2 && e.Phase == "START");
        var lastWave2End = events.FindLastIndex(e => e.Wave == 2 && e.Phase == "END");
        var firstWave3Start = events.FindIndex(e => e.Wave == 3 && e.Phase == "START");

        Assert.True(lastWave1End < firstWave2Start, "All Wave 1 servers must complete before Wave 2 starts.");
        Assert.True(lastWave2End < firstWave3Start, "All Wave 2 servers must complete before Wave 3 starts.");
    }

    [Fact]
    public async Task ExecuteBatchAsync_RetriesTransientFailuresWithBackoff_AndSucceedsOnThirdAttempt()
    {
        var demo = new DemoBackendProvider();
        var attempts = 0;

        var updater = new ScriptedUpdater((_, _) =>
        {
            var cur = Interlocked.Increment(ref attempts);
            return Task.FromResult(cur < 3
                ? (false, "Stopped", "Error 1055: Service database is temporarily locked.")
                : (true, "Running", "Updated and started cleanly."));
        });

        var orchestrator = new BatchOrchestrator(demo, updater);
        using var req = new BatchUpdateRequest
        {
            SelectedServices = [MakeService("APP-01", "AOS60$01", wave: 2)],
            PasswordChars = "K9m#vQ4x-R2n?pT8wZ5+".ToCharArray(),
            ValidateWithAdFirst = false,
            RestartAffectedServices = true,
            Resilience = new BatchResilienceOptions
            {
                MaxTransientRetries = 2,
                BaseRetryDelayMs = 10
            }
        };

        var report = await orchestrator.ExecuteBatchAsync(req);

        Assert.Equal(3, attempts);
        Assert.Equal(1, report.SucceededCount);
        Assert.Equal(0, report.FailedCount);
        Assert.Equal(2, report.TotalRetryCount);
        Assert.Equal(3, report.Outcomes[0].Attempts);
        Assert.False(report.CircuitBreakerTripped);
    }

    [Fact]
    public async Task ExecuteBatchAsync_AuthCircuitBreaker_NeverRetriesLogonFailuresAndHaltsRemainingServices()
    {
        var demo = new DemoBackendProvider();
        var calls = 0;

        var updater = new ScriptedUpdater((_, _) =>
        {
            Interlocked.Increment(ref calls);
            return Task.FromResult((false, "Stopped", "Error 1069: The service did not start due to a logon failure."));
        });

        // 5 sequential services on one server so ordering is deterministic
        var services = Enumerable.Range(1, 5)
            .Select(i => MakeService("SRV-01", $"Svc_{i:D2}", wave: 1))
            .ToList();

        var orchestrator = new BatchOrchestrator(demo, updater, maxParallelServers: 1);
        using var req = new BatchUpdateRequest
        {
            SelectedServices = services,
            PasswordChars = "K9m#vQ4x-R2n?pT8wZ5+".ToCharArray(),
            ValidateWithAdFirst = false,
            Resilience = new BatchResilienceOptions
            {
                MaxTransientRetries = 3,
                BaseRetryDelayMs = 5,
                AuthCircuitBreakerThreshold = 2
            }
        };

        var report = await orchestrator.ExecuteBatchAsync(req);

        // Must NEVER retry auth errors, and must halt services #3, #4, #5 after threshold=2!
        Assert.Equal(2, calls);
        Assert.True(report.CircuitBreakerTripped);
        Assert.Contains("Auth/Lockout Circuit Breaker", report.CircuitBreakerReason);
        Assert.Equal(3, report.CircuitBreakerHaltedCount);
        Assert.Equal(0, report.TotalRetryCount);
        Assert.Equal(5, report.FailedCount);
    }

    [Fact]
    public async Task ExecuteBatchAsync_ServerUnreachableBreaker_HaltsOfflineServerWhileHealthyServerSucceeds()
    {
        var demo = new DemoBackendProvider();
        var callsByServer = new ConcurrentDictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        var updater = new ScriptedUpdater((svc, _) =>
        {
            callsByServer.AddOrUpdate(svc.ServerName, 1, (_, c) => c + 1);
            if (svc.ServerName.Equals("DEAD-SRV", StringComparison.OrdinalIgnoreCase))
            {
                return Task.FromResult((false, "Unknown", "The RPC server is unavailable (0x800706BA)."));
            }

            return Task.FromResult((true, "Running", "Updated cleanly."));
        });

        var services = new List<ServiceItem>
        {
            MakeService("DEAD-SRV", "Svc_01", wave: 1),
            MakeService("DEAD-SRV", "Svc_02", wave: 1),
            MakeService("DEAD-SRV", "Svc_03", wave: 1),
            MakeService("DEAD-SRV", "Svc_04", wave: 1),
            MakeService("GOOD-SRV", "Svc_01", wave: 1),
            MakeService("GOOD-SRV", "Svc_02", wave: 1)
        };

        var orchestrator = new BatchOrchestrator(demo, updater, maxParallelServers: 2);
        using var req = new BatchUpdateRequest
        {
            SelectedServices = services,
            PasswordChars = "K9m#vQ4x-R2n?pT8wZ5+".ToCharArray(),
            ValidateWithAdFirst = false,
            Resilience = new BatchResilienceOptions
            {
                MaxTransientRetries = 2,
                BaseRetryDelayMs = 5,
                EnableServerUnreachableBreaker = true
            }
        };

        var report = await orchestrator.ExecuteBatchAsync(req);

        // DEAD-SRV must be called ONCE (not 4 times, not retried), while GOOD-SRV finishes both services!
        Assert.Equal(1, callsByServer["DEAD-SRV"]);
        Assert.Equal(2, callsByServer["GOOD-SRV"]);
        Assert.Equal(2, report.SucceededCount);
        Assert.Equal(4, report.FailedCount);
        Assert.Equal(3, report.CircuitBreakerHaltedCount);
        Assert.True(report.CircuitBreakerTripped);
        Assert.Contains("DEAD-SRV", report.CircuitBreakerReason);
    }

    [Fact]
    public async Task ExecuteBatchAsync_WaveDependencyBreaker_HaltsWave2AxWhenWave1SqlFails()
    {
        var demo = new DemoBackendProvider();
        var wave2Called = 0;

        var updater = new ScriptedUpdater((svc, _) =>
        {
            if (svc.ServerExecutionWave == 2)
            {
                Interlocked.Increment(ref wave2Called);
            }

            if (svc.ServerName == "SQL-DB-01")
            {
                return Task.FromResult((false, "Stopped", "SQL Server Engine failed to restart after update."));
            }

            return Task.FromResult((true, "Running", "Updated cleanly."));
        });

        var services = new List<ServiceItem>
        {
            MakeService("SQL-DB-01", "MSSQLSERVER", wave: 1),
            MakeService("ERP-APP-01", "AOS60$01", wave: 2),
            MakeService("ERP-APP-01", "AOS60$02", wave: 2)
        };

        var orchestrator = new BatchOrchestrator(demo, updater, maxParallelServers: 4);
        using var req = new BatchUpdateRequest
        {
            SelectedServices = services,
            PasswordChars = "K9m#vQ4x-R2n?pT8wZ5+".ToCharArray(),
            ValidateWithAdFirst = false,
            RestartAffectedServices = true,
            Resilience = new BatchResilienceOptions
            {
                EnableWaveOrdering = true,
                EnableWaveDependencyBreaker = true,
                MaxTransientRetries = 1,
                BaseRetryDelayMs = 5,
                InterWaveStabilizationDelayMs = 5
            }
        };

        var report = await orchestrator.ExecuteBatchAsync(req);

        Assert.Equal(0, wave2Called);
        Assert.Equal(1, report.WavesExecuted);
        Assert.True(report.CircuitBreakerTripped);
        Assert.Contains("Wave 1 Dependency Circuit Breaker", report.CircuitBreakerReason);
        Assert.Contains("SQL-DB-01/MSSQLSERVER", report.CircuitBreakerReason);
        Assert.Equal(2, report.CircuitBreakerHaltedCount);
        Assert.Equal(3, report.FailedCount);
    }

    [Fact]
    public void ServerInventoryStore_ImportCsv_ParsesOptionalWaveColumnAndDefaultsLegacyCsvToWave1()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"svcpilot_waves_{Guid.NewGuid():N}.csv");
        try
        {
            File.WriteAllText(tempFile,
                "Hostname,DisplayName,Environment,Wave\n" +
                "10.0.0.10,Primary DB,Production,1\n" +
                "10.0.0.20,ERP App,Production,Wave 2\n" +
                "10.0.0.30,Edge Worker,Staging,3\n" +
                "10.0.0.40,Legacy Row,Production\n");

            var servers = ServerInventoryStore.ImportFromFile(tempFile);

            Assert.Equal(4, servers.Count);
            Assert.Equal(1, servers[0].ExecutionWave);
            Assert.Equal(2, servers[1].ExecutionWave);
            Assert.Equal(3, servers[2].ExecutionWave);
            Assert.Equal(1, servers[3].ExecutionWave);
        }
        finally
        {
            if (File.Exists(tempFile))
            {
                File.Delete(tempFile);
            }
        }
    }

    private static ServiceItem MakeService(string server, string serviceName, int wave) => new()
    {
        ServerName = server,
        ServerLabel = server,
        ServerExecutionWave = wave,
        ServiceName = serviceName,
        DisplayName = serviceName,
        AccountName = @"CONTOSO\svc_bi_prod",
        State = "Running",
        StartMode = "Automatic"
    };

    private sealed class ScriptedUpdater : IServiceCredentialUpdater
    {
        private readonly Func<ServiceItem, CancellationToken, Task<(bool, string, string)>> _handler;

        public ScriptedUpdater(Func<ServiceItem, CancellationToken, Task<(bool, string, string)>> handler) =>
            _handler = handler;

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
            _handler(service, cancellationToken);

        public Task<(bool Success, string AfterState, string Message)> StartServiceAsync(
            ServiceItem service,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            Task.FromResult((true, "Running", "Started"));
    }
}
