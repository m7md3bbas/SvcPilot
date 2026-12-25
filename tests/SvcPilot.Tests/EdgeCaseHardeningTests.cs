using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class EdgeCaseHardeningTests
{
    [Theory]
    [InlineData(2147942405u, "Access Denied", FailureCategory.AuthenticationOrLockout)]       // 0x80070005
    [InlineData(2147943469u, "1069", FailureCategory.AuthenticationOrLockout)]                // 0x8007042D
    [InlineData(2147943726u, "1326", FailureCategory.AuthenticationOrLockout)]                // 0x8007052E
    [InlineData(2147944309u, "1909", FailureCategory.AuthenticationOrLockout)]                // 0x80070775 (locked out)
    [InlineData(2147943731u, "1331", FailureCategory.AuthenticationOrLockout)]                // 0x80070533 (disabled)
    [InlineData(2147943730u, "1330", FailureCategory.AuthenticationOrLockout)]                // 0x80070532 (expired)
    [InlineData(1053u, "Service Request Timeout", FailureCategory.Transient)]                 // Slow start/stop -> retryable
    [InlineData(1722u, "RPC Server Is Unavailable", FailureCategory.ServerUnreachable)]       // RPC unreachable
    public void DescribeSqlWmiReturnCode_DecodesWin32HresultsAndClassifiesCorrectly(
        uint code,
        string expectedToken,
        FailureCategory expectedCategory)
    {
        var desc = WmiServiceUpdater.DescribeSqlWmiReturnCode(code);
        Assert.Contains(expectedToken, desc, StringComparison.OrdinalIgnoreCase);

        var msg = $"SQL Server WMI SetServiceAccount failed: {desc}.";
        var category = ResilienceClassifier.Classify(msg);
        Assert.Equal(expectedCategory, category);
        Assert.Equal(expectedCategory == FailureCategory.Transient, ResilienceClassifier.ShouldRetry(category));
    }

    [Fact]
    public void BuildRecursiveDependentStopOrder_StopsGrandchildrenFirstAndHandlesCycles()
    {
        // MSSQLSERVER -> SQLSERVERAGENT -> CustomAgentWatcher
        //             -> AOS60$01 -> CustomPortal (and a cycle back to MSSQLSERVER)
        var graph = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["MSSQLSERVER"] = ["SQLSERVERAGENT", "AOS60$01"],
            ["SQLSERVERAGENT"] = ["CustomAgentWatcher"],
            ["AOS60$01"] = ["CustomPortal", "MSSQLSERVER"],
            ["CustomPortal"] = ["AOS60$01"]
        };

        var order = WmiServiceUpdater.BuildRecursiveDependentStopOrder(
            "MSSQLSERVER",
            parent => graph.TryGetValue(parent, out var children) ? children : Array.Empty<string>());

        Assert.Equal(4, order.Count);
        Assert.True(order.IndexOf("CustomAgentWatcher") < order.IndexOf("SQLSERVERAGENT"));
        Assert.True(order.IndexOf("CustomPortal") < order.IndexOf("AOS60$01"));
    }

    [Theory]
    [InlineData("Start Pending", true)]
    [InlineData("StopPending", true)]
    [InlineData("Running", false)]
    [InlineData("Stopped", false)]
    [InlineData(null, false)]
    public void IsPendingState_IdentifiesTransitionalServiceStates(string? state, bool expected)
    {
        Assert.Equal(expected, WmiServiceUpdater.IsPendingState(state));
    }

    [Fact]
    public void WaveAutoClassifier_PlacesTestAndDevSqlServersInWave3ToProtectProdWave1()
    {
        var servers = new List<TargetServer>
        {
            new() { Hostname = "SQL-PROD-01", DisplayName = "Primary SQL", EnvironmentTag = "Production", ExecutionWave = 1 },
            new() { Hostname = "SQL-TEST-01", DisplayName = "ERP Test", EnvironmentTag = "Production", ExecutionWave = 1 },
            new() { Hostname = "SQL-UAT-01", DisplayName = "Staging Box", EnvironmentTag = "UAT", ExecutionWave = 1 }
        };

        var services = servers.Select(s => new ServiceItem
        {
            ServerName = s.Hostname,
            ServiceName = "MSSQLSERVER",
            DisplayName = "SQL Server (MSSQLSERVER)",
            Kind = ServiceKind.SqlServerService,
            SqlServiceTypeName = "SQL Server Engine"
        }).ToList();

        WaveAutoClassifier.AssignWaves(servers, services);

        Assert.Equal(1, servers.First(s => s.Hostname == "SQL-PROD-01").ExecutionWave);
        Assert.Equal(3, servers.First(s => s.Hostname == "SQL-TEST-01").ExecutionWave);
        Assert.Equal(3, servers.First(s => s.Hostname == "SQL-UAT-01").ExecutionWave);
    }

    [Fact]
    public void PasswordMustChangeAtNextLogon_TriggersCriticalSeverityAndAlert()
    {
        var health = new AccountHealthInfo
        {
            AccountInput = @"CONTOSO\svc_app",
            IsFound = true,
            IsEnabled = true,
            IsLockedOut = false,
            PasswordMustChangeAtNextLogon = true,
            StatusMessage = "CRITICAL: pwdLastSet=0"
        };

        Assert.Equal(HealthSeverity.Critical, health.GetSeverity());

        var cfg = new AutomationConfig { Enabled = true, TargetAccount = @"CONTOSO\svc_app" };
        var decision = RotationScheduleEvaluator.Evaluate(cfg, health, lastRun: null, nowLocal: DateTime.Now);

        Assert.Equal(ScheduleAction.SendAccountCriticalAlert, decision.Action);
        Assert.Contains("pwdLastSet=0", decision.Reason);
    }

    [Fact]
    public void BuildApplyScript_StopsPrimaryAndExtraInstancesAndWaitsForStopped()
    {
        var script = StagedUpdateManager.BuildApplyScript(
            @"C:\ProgramData\SvcPilot\Updates\SvcPilot-Setup-v2.5.1-win-x64.exe",
            new string('a', 64),
            @"C:\ProgramData\SvcPilot\Updates\staged-update.json",
            waitForPid: 42,
            relaunchUi: true,
            targetUiExe: @"C:\Program Files\SvcPilot\SvcPilot.exe");

        Assert.Contains("'SvcPilotService','SvcPilotService-*'", script);
        Assert.Contains("SvcPilot.Service", script);
        Assert.Contains("AddSeconds(20)", script);
    }

    [Fact]
    public async Task AmbiguousAdChangeFailure_WhenPendingPasswordActuallyCommitted_NeverDeletesPendingSecret()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"SvcPilot-AmbigAd-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var invPath = Path.Combine(dir, "servers.json");
            var statePath = Path.Combine(dir, "last-run.json");
            var activeJobPath = Path.Combine(dir, "active-job.json");
            var historyPath = Path.Combine(dir, "job-history.jsonl");
            new ServerInventoryStore(invPath).Save([new TargetServer { Hostname = "SRV-01", ExecutionWave = 1, Enabled = true }]);

            var vault = new TestInMemoryVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_app", "OldPass!1234567890Aa".AsSpan());

            // Simulate DC #1 committing the new password, then throwing a transient connection error!
            var ad = new AmbiguousCommitAdService("OldPass!1234567890Aa");
            var scanner = new FixedSingleServiceScanner("SRV-01", @"CONTOSO\svc_app");
            var updater = new AlwaysSucceedUpdater();

            var runner = new AutomationCycleRunner(scanner, updater, ad, vault, lockManagerOverride: new LocalMutexLockManager());
            var cfg = new AutomationConfig
            {
                Enabled = true,
                TargetAccount = @"CONTOSO\svc_app",
                ServerInventoryPath = invPath,
                StateFilePath = statePath,
                ActiveJobFilePath = activeJobPath,
                JobHistoryFilePath = historyPath,
                AuditLogDirectory = Path.Combine(dir, "AuditLogs"),
                PostRotationVerificationDelaySeconds = 0,
                Resilience = new BatchResilienceOptions
                {
                    MaxTransientRetries = 0,
                    InterWaveStabilizationDelayMs = 0,
                    PostAdChangeReplicationDelayMs = 0
                }
            };

            var report = await runner.ExecuteCycleAsync(cfg, forceRotateNow: true);

            Assert.Equal(AutomationRunStatus.Succeeded, report.Status);
            Assert.True(vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out _, out var promotedPwd));
            Assert.Equal(ad.CommittedNewPassword, new string(promotedPwd));
            Assert.False(vault.HasSecret(MachineVaultStore.SlotAdAccountPending));
            Assert.Equal(1, updater.UpdatedCount);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task ReconciliationPass_ContinuesWave2EvenWhenWave1ServiceStaysFailed()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"SvcPilot-ReconcileWave-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var invPath = Path.Combine(dir, "servers.json");
            var statePath = Path.Combine(dir, "last-run.json");
            var activeJobPath = Path.Combine(dir, "active-job.json");
            var historyPath = Path.Combine(dir, "job-history.jsonl");
            new ServerInventoryStore(invPath).Save([
                new TargetServer { Hostname = "WAVE1-SRV", ExecutionWave = 1, Enabled = true },
                new TargetServer { Hostname = "WAVE2-SRV", ExecutionWave = 2, Enabled = true }
            ]);

            var vault = new TestInMemoryVault();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, @"CONTOSO\svc_app", "CurrentNewPass!12345".AsSpan());

            // Pre-existing job where Wave 1 failed and Wave 2 was halted by Wave 1 breaker
            var existingJob = new RotationJobRecord
            {
                JobId = "job-w1-block",
                TargetAccount = @"CONTOSO\svc_app",
                Phase = RotationJobPhase.PropagatingServices,
                AdPasswordChanged = true,
                Services =
                [
                    new ServiceJobEntry { ServerName = "WAVE1-SRV", ExecutionWave = 1, ServiceName = "BrokenSvc", DisplayName = "BrokenSvc", AccountName = @"CONTOSO\svc_app", Status = ServiceJobEntryStatus.Failed },
                    new ServiceJobEntry { ServerName = "WAVE2-SRV", ExecutionWave = 2, ServiceName = "ProdAos", DisplayName = "ProdAos", AccountName = @"CONTOSO\svc_app", Status = ServiceJobEntryStatus.Pending }
                ]
            };
            RotationJobStore.SaveActiveJob(activeJobPath, existingJob);

            var ad = new AlwaysValidAdService();
            var scanner = new MultiServerFixedScanner(
                ("WAVE1-SRV", 1, "BrokenSvc", @"CONTOSO\svc_app"),
                ("WAVE2-SRV", 2, "ProdAos", @"CONTOSO\svc_app"));
            var updater = new FailOneServerUpdater("WAVE1-SRV");

            var runner = new AutomationCycleRunner(scanner, updater, ad, vault, lockManagerOverride: new LocalMutexLockManager());
            var cfg = new AutomationConfig
            {
                Enabled = true,
                TargetAccount = @"CONTOSO\svc_app",
                ServerInventoryPath = invPath,
                StateFilePath = statePath,
                ActiveJobFilePath = activeJobPath,
                JobHistoryFilePath = historyPath,
                AuditLogDirectory = Path.Combine(dir, "AuditLogs"),
                PostRotationVerificationDelaySeconds = 0,
                Resilience = new BatchResilienceOptions
                {
                    EnableWaveOrdering = true,
                    EnableWaveDependencyBreaker = true,
                    MaxTransientRetries = 0,
                    InterWaveStabilizationDelayMs = 0,
                    PostAdChangeReplicationDelayMs = 0
                }
            };

            var report = await runner.ExecuteCycleAsync(cfg, forceRotateNow: false);

            // Wave 1 still failed, BUT Wave 2 (ProdAos) MUST have received the new password instead of being halted forever!
            Assert.Contains("WAVE2-SRV/ProdAos", updater.SucceededTargets);
            Assert.Equal(1, report.ServicesSucceeded);
            Assert.Equal(1, report.RemainingIncompleteCount);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    private sealed class TestInMemoryVault : IMachineVaultStore
    {
        private readonly Dictionary<string, (string User, char[] Pwd)> _slots = new(StringComparer.OrdinalIgnoreCase);
        public bool HasSecret(string slotName) => _slots.ContainsKey(slotName);
        public bool TryGetSecret(string slotName, out string username, out char[] passwordChars)
        {
            if (_slots.TryGetValue(slotName, out var e)) { username = e.User; passwordChars = e.Pwd.ToArray(); return true; }
            username = string.Empty; passwordChars = Array.Empty<char>(); return false;
        }
        public void SetSecret(string slotName, string username, ReadOnlySpan<char> passwordChars) => _slots[slotName] = (username, passwordChars.ToArray());
        public void RemoveSecret(string slotName) => _slots.Remove(slotName);
    }

    private sealed class AmbiguousCommitAdService : IActiveDirectoryService
    {
        private readonly string _oldPwd;
        public string? CommittedNewPassword { get; private set; }
        public AmbiguousCommitAdService(string oldPwd) => _oldPwd = oldPwd;

        public Task<AccountHealthInfo> GetAccountHealthAsync(string accountName, string? u = null, ReadOnlyMemory<char> p = default, CancellationToken ct = default) =>
            Task.FromResult(new AccountHealthInfo { AccountInput = accountName, IsFound = true, IsEnabled = true, PasswordExpiresOn = DateTime.Now.AddDays(3) });

        public Task<(bool IsValid, string Message)> ValidateCredentialsAsync(string accountName, ReadOnlyMemory<char> password, string? u = null, ReadOnlyMemory<char> p = default, CancellationToken ct = default)
        {
            var active = CommittedNewPassword ?? _oldPwd;
            var ok = password.Span.SequenceEqual(active.AsSpan());
            return Task.FromResult((ok, ok ? "OK" : "Invalid"));
        }

        public Task<(bool Success, string Message)> ChangePasswordAsync(string accountName, ReadOnlyMemory<char> currentPassword, ReadOnlyMemory<char> newPassword, string? u = null, ReadOnlyMemory<char> p = default, CancellationToken ct = default)
        {
            // Commit the new password, then report a transient drop!
            CommittedNewPassword = new string(newPassword.Span);
            return Task.FromResult((false, "Transient DC drop after commit."));
        }
    }

    private sealed class AlwaysValidAdService : IActiveDirectoryService
    {
        public Task<AccountHealthInfo> GetAccountHealthAsync(string accountName, string? u = null, ReadOnlyMemory<char> p = default, CancellationToken ct = default) =>
            Task.FromResult(new AccountHealthInfo { AccountInput = accountName, IsFound = true, IsEnabled = true, PasswordExpiresOn = DateTime.Now.AddDays(25) });
        public Task<(bool IsValid, string Message)> ValidateCredentialsAsync(string accountName, ReadOnlyMemory<char> password, string? u = null, ReadOnlyMemory<char> p = default, CancellationToken ct = default) =>
            Task.FromResult((true, "OK"));
        public Task<(bool Success, string Message)> ChangePasswordAsync(string accountName, ReadOnlyMemory<char> oldP, ReadOnlyMemory<char> newP, string? u = null, ReadOnlyMemory<char> p = default, CancellationToken ct = default) =>
            Task.FromResult((false, "Should not rotate AD during reconciliation"));
    }

    private sealed class FixedSingleServiceScanner(string host, string acct) : IServiceScanner
    {
        public Task<ServerScanResult> ScanServerAsync(TargetServer server, string? t, bool all, string? u = null, ReadOnlyMemory<char> p = default, CancellationToken ct = default) =>
            Task.FromResult(new ServerScanResult
            {
                Server = server,
                Reachable = true,
                Services =
                [
                    new ServiceItem { ServerName = host, ServerExecutionWave = server.ExecutionWave, ServiceName = "SvcA", DisplayName = "SvcA", AccountName = acct, State = "Running", StartMode = "Automatic" }
                ]
            });
    }

    private sealed class MultiServerFixedScanner(params (string Host, int Wave, string Svc, string Acct)[] items) : IServiceScanner
    {
        public Task<ServerScanResult> ScanServerAsync(TargetServer server, string? t, bool all, string? u = null, ReadOnlyMemory<char> p = default, CancellationToken ct = default) =>
            Task.FromResult(new ServerScanResult
            {
                Server = server,
                Reachable = true,
                Services = items
                    .Where(i => i.Host.Equals(server.Hostname, StringComparison.OrdinalIgnoreCase))
                    .Select(i => new ServiceItem { ServerName = i.Host, ServerExecutionWave = i.Wave, ServiceName = i.Svc, DisplayName = i.Svc, AccountName = i.Acct, State = "Running", StartMode = "Automatic" })
                    .ToList()
            });
    }

    private sealed class AlwaysSucceedUpdater : IServiceCredentialUpdater
    {
        public int UpdatedCount { get; private set; }
        public Task<(bool Reachable, string Message)> CheckServerReachableAsync(string s, string? u = null, ReadOnlyMemory<char> p = default, CancellationToken ct = default) => Task.FromResult((true, "OK"));
        public Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(ServiceItem svc, string a, ReadOnlyMemory<char> pwd, bool r, string? u = null, ReadOnlyMemory<char> rp = default, CancellationToken ct = default) { UpdatedCount++; return Task.FromResult((true, "Running", "OK")); }
        public Task<(bool Success, string AfterState, string Message)> StartServiceAsync(ServiceItem svc, string? u = null, ReadOnlyMemory<char> rp = default, CancellationToken ct = default) => Task.FromResult((true, "Running", "OK"));
    }

    private sealed class FailOneServerUpdater(string failHost) : IServiceCredentialUpdater
    {
        public List<string> SucceededTargets { get; } = new();
        public Task<(bool Reachable, string Message)> CheckServerReachableAsync(string s, string? u = null, ReadOnlyMemory<char> p = default, CancellationToken ct = default) => Task.FromResult((true, "OK"));
        public Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(ServiceItem svc, string a, ReadOnlyMemory<char> pwd, bool r, string? u = null, ReadOnlyMemory<char> rp = default, CancellationToken ct = default)
        {
            if (svc.ServerName.Equals(failHost, StringComparison.OrdinalIgnoreCase))
            {
                return Task.FromResult((false, "Stopped", "Service start failed: generic timeout"));
            }
            SucceededTargets.Add($"{svc.ServerName}/{svc.ServiceName}");
            return Task.FromResult((true, "Running", "OK"));
        }
        public Task<(bool Success, string AfterState, string Message)> StartServiceAsync(ServiceItem svc, string? u = null, ReadOnlyMemory<char> rp = default, CancellationToken ct = default) => Task.FromResult((true, "Running", "OK"));
    }
}
