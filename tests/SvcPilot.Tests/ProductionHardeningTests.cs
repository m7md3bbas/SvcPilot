using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class ProductionHardeningTests
{
    [Theory]
    [InlineData("Stopped", "Disabled", false, RestartAction.Skip)]
    [InlineData("Stopped", "Disabled", true, RestartAction.Skip)]
    [InlineData("Running", "Disabled", false, RestartAction.Skip)]
    [InlineData("Stopped", "Manual", false, RestartAction.Skip)]
    [InlineData("Stopped", "Automatic", false, RestartAction.Skip)]
    [InlineData("Stopped", "Automatic", true, RestartAction.StartOnly)]
    [InlineData("Stopped", "Manual", true, RestartAction.StartOnly)]
    [InlineData("Running", "Automatic", false, RestartAction.StopAndStart)]
    [InlineData("Running", "Manual", false, RestartAction.StopAndStart)]
    public void WmiServiceUpdater_EvaluateRestartDecision_HandlesDisabledPreStoppedAndParentStoppedSafely(
        string liveState,
        string startMode,
        bool wasStoppedByBatchParent,
        RestartAction expected)
    {
        var (action, reason) = WmiServiceUpdater.EvaluateRestartDecision(liveState, startMode, wasStoppedByBatchParent);
        Assert.Equal(expected, action);
        if (expected == RestartAction.Skip)
        {
            Assert.False(string.IsNullOrWhiteSpace(reason));
        }
    }

    [Fact]
    public void ResilienceClassifier_ClassifiesServiceStartTimeoutsAsTransient_AndNetworkTimeoutsAsUnreachable()
    {
        // Slow service start/stop on an ONLINE server -> Transient (retryable, never trips unreachable breaker)
        Assert.Equal(
            FailureCategory.Transient,
            ResilienceClassifier.Classify("Timed out after 120s waiting for service to reach Running state."));
        Assert.Equal(
            FailureCategory.Transient,
            ResilienceClassifier.Classify("Time out has expired and the operation has not been completed."));
        Assert.Equal(
            FailureCategory.Transient,
            ResilienceClassifier.Classify("Remote WMI StartService failed: Service Request Timeout (code 7)."));
        Assert.Equal(
            FailureCategory.Transient,
            ResilienceClassifier.Classify(null, new System.ServiceProcess.TimeoutException("Timed out")));

        // Actual network/WMI unreachable failures -> ServerUnreachable
        Assert.Equal(
            FailureCategory.ServerUnreachable,
            ResilienceClassifier.Classify("WMI timeout connecting to 'SQL-01': Timed out"));
        Assert.Equal(
            FailureCategory.ServerUnreachable,
            ResilienceClassifier.Classify("The RPC server is unavailable (0x800706BA)."));
        Assert.Equal(
            FailureCategory.ServerUnreachable,
            ResilienceClassifier.Classify(null, new SocketException(10060)));
    }

    [Fact]
    public async Task BatchOrchestrator_SlowServiceStartTimeout_RetriesCleanlyWithoutTrippingUnreachableBreaker()
    {
        var demo = new DemoBackendProvider();
        var attemptsByService = new ConcurrentDictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        var updater = new ContextAwareScriptedUpdater((svc, _, _, _) =>
        {
            var attempt = attemptsByService.AddOrUpdate(svc.ServiceName, 1, (_, c) => c + 1);
            if (svc.ServiceName == "AOS60$01" && attempt == 1)
            {
                return Task.FromResult((false, "Start Pending", "Timed out after 120s waiting for service to reach Running state."));
            }

            return Task.FromResult((true, "Running", "Updated and started cleanly."));
        });

        var services = new List<ServiceItem>
        {
            MakeService("AX-APP-01", "AOS60$01", wave: 2),
            MakeService("AX-APP-01", "AOS60$02", wave: 2),
            MakeService("AX-APP-01", "AOS60$03", wave: 2)
        };

        var orchestrator = new BatchOrchestrator(demo, updater, maxParallelServers: 1);
        using var req = new BatchUpdateRequest
        {
            SelectedServices = services,
            PasswordChars = "K9m#vQ4x-R2n?pT8wZ5+".ToCharArray(),
            ValidateWithAdFirst = false,
            RestartAffectedServices = true,
            Resilience = new BatchResilienceOptions
            {
                MaxTransientRetries = 2,
                BaseRetryDelayMs = 5,
                EnableServerUnreachableBreaker = true
            }
        };

        var report = await orchestrator.ExecuteBatchAsync(req);

        Assert.Equal(3, report.SucceededCount);
        Assert.Equal(0, report.FailedCount);
        Assert.Equal(1, report.TotalRetryCount);
        Assert.False(report.CircuitBreakerTripped);
        Assert.Equal(2, attemptsByService["AOS60$01"]);
        Assert.Equal(1, attemptsByService["AOS60$02"]);
        Assert.Equal(1, attemptsByService["AOS60$03"]);
    }

    [Fact]
    public async Task BatchOrchestrator_SharedAccountSqlAndSqlAgent_DefersDependentRestartUntilChildGetsNewPassword()
    {
        var demo = new DemoBackendProvider();
        var executionOrder = new List<string>();
        var agentPasswordUpdated = false;
        var agentWasStoppedByParentFlag = false;
        var sqlDeferredContainedAgent = false;

        var updater = new ContextAwareScriptedUpdater((svc, _, restart, ctx) =>
        {
            executionOrder.Add(svc.ServiceName);

            if (svc.ServiceName == "MSSQLSERVER")
            {
                // Verify MSSQLSERVER knows SQLSERVERAGENT is queued next in the batch!
                sqlDeferredContainedAgent = ctx?.DeferredDependentServices?.Contains("SQLSERVERAGENT") == true;
                Assert.True(sqlDeferredContainedAgent, "MSSQLSERVER must receive SQLSERVERAGENT in DeferredDependentServices.");

                // Simulate stopping running dependent SQLSERVERAGENT and deferring its restart (never starting with old password!)
                ctx!.OnDeferredDependentStopped?.Invoke("SQLSERVERAGENT");
                Assert.False(agentPasswordUpdated);
                return Task.FromResult((true, "Running", "SQL restarted; deferred SQLSERVERAGENT to batch."));
            }

            if (svc.ServiceName == "SQLSERVERAGENT")
            {
                agentPasswordUpdated = true;
                agentWasStoppedByParentFlag = ctx?.WasStoppedByBatchParent == true;
                Assert.True(agentWasStoppedByParentFlag, "SQLSERVERAGENT must receive WasStoppedByBatchParent=true so it starts cleanly after password update.");
                return Task.FromResult((true, "Running", "SQLSERVERAGENT updated and started with new password."));
            }

            return Task.FromResult((true, "Running", "Updated."));
        });

        // Deliberately pass child (SQLSERVERAGENT) BEFORE parent (MSSQLSERVER) to prove topological parent-first ordering!
        var sqlAgent = MakeService("SQL-DB-01", "SQLSERVERAGENT", wave: 1);
        var sqlEngine = MakeService("SQL-DB-01", "MSSQLSERVER", wave: 1);
        sqlEngine.DependentServices = ["SQLSERVERAGENT"];

        var orchestrator = new BatchOrchestrator(demo, updater, maxParallelServers: 1);
        using var req = new BatchUpdateRequest
        {
            SelectedServices = [sqlAgent, sqlEngine],
            CurrentPasswordChars = "CurrentValidP@ss!".ToCharArray(),
            PasswordChars = "K9m#vQ4x-R2n?pT8wZ5+".ToCharArray(),
            ChangeAdPasswordFirst = true,
            RestartAffectedServices = true,
            Resilience = new BatchResilienceOptions
            {
                PostAdChangeReplicationDelayMs = 0,
                BaseRetryDelayMs = 5
            }
        };

        var report = await orchestrator.ExecuteBatchAsync(req);

        Assert.Equal(["MSSQLSERVER", "SQLSERVERAGENT"], executionOrder);
        Assert.True(sqlDeferredContainedAgent);
        Assert.True(agentWasStoppedByParentFlag);
        Assert.Equal(2, report.SucceededCount);
        Assert.Equal(0, report.FailedCount);
        Assert.False(report.CircuitBreakerTripped);
    }

    [Fact]
    public async Task BatchOrchestrator_PostAdChangeReplicationDelay_WaitsBeforeStage4()
    {
        var demo = new DemoBackendProvider();
        var progressLines = new ConcurrentQueue<string>();
        var progress = new SynchronousProgress(msg => progressLines.Enqueue(msg));

        var scan = await demo.ScanServerAsync(DemoBackendProvider.CreateDemoServers()[0], @"CONTOSO\svc_bi_prod", false);
        var orchestrator = new BatchOrchestrator(demo, demo);

        using var req = new BatchUpdateRequest
        {
            SelectedServices = [scan.Services[0]],
            CurrentPasswordChars = "CurrentValidP@ss!".ToCharArray(),
            PasswordChars = "K9m#vQ4x-R2n?pT8wZ5+".ToCharArray(),
            ChangeAdPasswordFirst = true,
            RestartAffectedServices = false,
            Resilience = new BatchResilienceOptions { PostAdChangeReplicationDelayMs = 60 }
        };

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var report = await orchestrator.ExecuteBatchAsync(req, progress);
        sw.Stop();

        Assert.True(report.AdPasswordChangeSucceeded);
        Assert.True(sw.ElapsedMilliseconds >= 45, $"Expected replication wait >= 45ms, got {sw.ElapsedMilliseconds}ms");
        Assert.Contains(progressLines, line => line.Contains("domain controller replication", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task AutomationCycleRunner_PostRotationVerification_OnlyRetriesServicesSuccessfullyUpdatedAndExpectedRunning()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_postguard_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var server = new TargetServer
            {
                Hostname = "APP-SRV-01.contoso.local",
                DisplayName = "App Server",
                ExecutionWave = 1,
                Enabled = true
            };
            var invPath = Path.Combine(tempDir, "servers.json");
            new ServerInventoryStore(invPath).Save([server]);

            var startedServices = new ConcurrentBag<string>();
            var scanCount = 0;

            var scanner = new DelegateScanner((_, _) =>
            {
                var call = Interlocked.Increment(ref scanCount);
                // Scan #1 (pre-rotation): SvcCrashedAfter=Running, SvcFailedStage4=Running, SvcPreStoppedMaint=Stopped(Auto)
                // Scan #2 (post-rotation): ALL three are Stopped(Auto) — only SvcCrashedAfter should be auto-retried!
                var list = new List<ServiceItem>
                {
                    new()
                    {
                        ServerName = server.Hostname,
                        ServerLabel = server.DisplayName,
                        ServerExecutionWave = 1,
                        ServiceName = "SvcCrashedAfter",
                        DisplayName = "Service Crashed After Rotation",
                        AccountName = @"CONTOSO\svc_bi_prod",
                        State = call == 1 ? "Running" : "Stopped",
                        StartMode = "Automatic"
                    },
                    new()
                    {
                        ServerName = server.Hostname,
                        ServerLabel = server.DisplayName,
                        ServerExecutionWave = 1,
                        ServiceName = "SvcFailedStage4",
                        DisplayName = "Service Failed Stage 4",
                        AccountName = @"CONTOSO\svc_bi_prod",
                        State = call == 1 ? "Running" : "Stopped",
                        StartMode = "Automatic"
                    },
                    new()
                    {
                        ServerName = server.Hostname,
                        ServerLabel = server.DisplayName,
                        ServerExecutionWave = 1,
                        ServiceName = "SvcPreStoppedMaint",
                        DisplayName = "Pre-Stopped Maintenance Service",
                        AccountName = @"CONTOSO\svc_bi_prod",
                        State = "Stopped",
                        StartMode = "Automatic"
                    }
                };

                return Task.FromResult(new ServerScanResult { Server = server, Reachable = true, Services = list });
            });

            var updater = new ContextAwareScriptedUpdater(
                onUpdate: (svc, _, _, _) => svc.ServiceName switch
                {
                    "SvcCrashedAfter" => Task.FromResult((true, "Running", "Updated & restarted cleanly.")),
                    "SvcFailedStage4" => Task.FromResult((false, "Stopped", "Error 1055: failed updating credentials.")),
                    "SvcPreStoppedMaint" => Task.FromResult((true, "Stopped", "Restart skipped: service was already Stopped.")),
                    _ => Task.FromResult((true, "Running", "OK"))
                },
                onStart: svc =>
                {
                    startedServices.Add(svc.ServiceName);
                    return Task.FromResult((true, "Running", "Started cleanly."));
                });

            var demoAd = new DemoBackendProvider();
            var vault = new SimpleVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_bi_prod", "OldValidP@ss1234!".AsSpan());

            var config = new AutomationConfig
            {
                Enabled = true,
                IsDemoMode = true,
                TargetAccount = @"CONTOSO\svc_bi_prod",
                ServerInventoryPath = invPath,
                AuditLogDirectory = Path.Combine(tempDir, "AuditLogs"),
                StateFilePath = Path.Combine(tempDir, "last-run.json"),
                PostRotationVerificationDelaySeconds = 0,
                RetryStoppedAutoServicesAfterVerification = true,
                Resilience = new BatchResilienceOptions
                {
                    MaxTransientRetries = 0,
                    PostAdChangeReplicationDelayMs = 0
                }
            };

            var runner = new AutomationCycleRunner(
                scanner,
                updater,
                demoAd,
                vault,
                lockManagerOverride: new LocalMutexLockManager($"Local\\SvcPilot.HardeningTest.{Guid.NewGuid():N}"));
            var report = await runner.ExecuteCycleAsync(config, forceRotateNow: true);

            Assert.Equal(AutomationRunStatus.PartialFailure, report.Status);
            Assert.True(report.AdPasswordRotated, report.Summary);

            // ONLY SvcCrashedAfter should be retried via StartServiceAsync!
            Assert.Single(startedServices);
            Assert.Contains("SvcCrashedAfter", startedServices);
            Assert.DoesNotContain("SvcFailedStage4", startedServices);
            Assert.DoesNotContain("SvcPreStoppedMaint", startedServices);

            // SvcCrashedAfter recovered, SvcPreStoppedMaint stayed cleanly skipped, only SvcFailedStage4 remains failed!
            Assert.Equal(1, report.ServicesRecoveredOnPostCheck);
            Assert.Single(report.Failures);
            Assert.Equal("SvcFailedStage4", report.Failures[0].ServiceName);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void AutomationConfig_JsonSerialization_WritesReadableEnumsAndOmitsComputedEffectiveProperties()
    {
        var options = new JsonSerializerOptions
        {
            WriteIndented = true,
            PropertyNameCaseInsensitive = true,
            Converters = { new JsonStringEnumConverter(allowIntegerValues: true) }
        };

        var config = new AutomationConfig
        {
            PreferredRotationDay = DayOfWeek.Friday,
            TeamLockMode = TeamLockMode.TargetServerWmi,
            MaxParallelServers = 8
        };

        var json = JsonSerializer.Serialize(config, options);

        Assert.Contains("\"Friday\"", json);
        Assert.Contains("\"TargetServerWmi\"", json);
        Assert.Contains("\"MaxParallelServers\": 8", json);
        Assert.DoesNotContain("EffectiveMaxRetries", json);
        Assert.DoesNotContain("EffectiveBaseRetryDelayMs", json);
        Assert.DoesNotContain("EffectiveInterWaveDelayMs", json);
        Assert.DoesNotContain("EffectivePostAdChangeDelayMs", json);
        Assert.DoesNotContain("EffectiveAuthThreshold", json);

        // Must remain 100% backward-compatible with legacy numeric enum values (5 = Friday, 1 = TargetServerWmi)
        var legacyJson = """{"PreferredRotationDay": 5, "TeamLockMode": 1}""";
        var parsed = JsonSerializer.Deserialize<AutomationConfig>(legacyJson, options);
        Assert.NotNull(parsed);
        Assert.Equal(DayOfWeek.Friday, parsed!.PreferredRotationDay);
        Assert.Equal(TeamLockMode.TargetServerWmi, parsed.TeamLockMode);
    }

    [Fact]
    public void AppDiagnostics_ConfigureLogDirectory_WritesToConfiguredFolder()
    {
        var originalDir = Path.GetDirectoryName(AppDiagnostics.LogFilePath)!;
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_diag_{Guid.NewGuid():N}");

        try
        {
            AppDiagnostics.ConfigureLogDirectory(tempDir);
            AppDiagnostics.Info("HardeningTest", "Diagnostic routing check");

            var expectedFile = Path.Combine(tempDir, "diagnostics.log");
            Assert.Equal(expectedFile, AppDiagnostics.LogFilePath);
            Assert.True(File.Exists(expectedFile));
            Assert.Contains("Diagnostic routing check", File.ReadAllText(expectedFile));
        }
        finally
        {
            AppDiagnostics.ConfigureLogDirectory(originalDir);
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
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

    private sealed class SynchronousProgress : IProgress<string>
    {
        private readonly Action<string> _onReport;
        public SynchronousProgress(Action<string> onReport) => _onReport = onReport;
        public void Report(string value) => _onReport(value);
    }

    private sealed class DelegateScanner : IServiceScanner
    {
        private readonly Func<TargetServer, CancellationToken, Task<ServerScanResult>> _handler;
        public DelegateScanner(Func<TargetServer, CancellationToken, Task<ServerScanResult>> handler) => _handler = handler;

        public Task<ServerScanResult> ScanServerAsync(
            TargetServer server,
            string? targetAccount,
            bool scanAllCustomDomainAccounts,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            _handler(server, cancellationToken);
    }

    private sealed class ContextAwareScriptedUpdater : IServiceCredentialUpdater
    {
        private readonly Func<ServiceItem, string, bool, ServiceRestartContext?, Task<(bool, string, string)>> _onUpdate;
        private readonly Func<ServiceItem, Task<(bool, string, string)>>? _onStart;

        public ContextAwareScriptedUpdater(
            Func<ServiceItem, string, bool, ServiceRestartContext?, Task<(bool, string, string)>> onUpdate,
            Func<ServiceItem, Task<(bool, string, string)>>? onStart = null)
        {
            _onUpdate = onUpdate;
            _onStart = onStart;
        }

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
            _onUpdate(service, accountName, restartService, null);

        public Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
            ServiceItem service,
            string accountName,
            ReadOnlyMemory<char> password,
            bool restartService,
            ServiceRestartContext? restartContext,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            _onUpdate(service, accountName, restartService, restartContext);

        public Task<(bool Success, string AfterState, string Message)> StartServiceAsync(
            ServiceItem service,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            _onStart is not null
                ? _onStart(service)
                : Task.FromResult((true, "Running", "Started"));
    }

    private sealed class SimpleVault : IMachineVaultStore
    {
        private readonly Dictionary<string, (string User, char[] Pwd)> _map = new(StringComparer.OrdinalIgnoreCase);
        public bool HasSecret(string slotName) => _map.ContainsKey(slotName);
        public void RemoveSecret(string slotName) => _map.Remove(slotName);
        public void SetSecret(string slotName, string username, ReadOnlySpan<char> passwordChars) =>
            _map[slotName] = (username, passwordChars.ToArray());

        public bool TryGetSecret(string slotName, out string username, out char[] passwordChars)
        {
            if (_map.TryGetValue(slotName, out var v))
            {
                username = v.User;
                passwordChars = v.Pwd.ToArray();
                return true;
            }

            username = string.Empty;
            passwordChars = Array.Empty<char>();
            return false;
        }
    }
}
