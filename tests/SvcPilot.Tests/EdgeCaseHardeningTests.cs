using System.Management;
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
    [InlineData(87u, "Invalid Parameter", FailureCategory.InvalidConfiguration)]              // Win32 87
    [InlineData(2147942487u, "Invalid Parameter", FailureCategory.InvalidConfiguration)]      // 0x80070057
    [InlineData(1057u, "Invalid Service Account", FailureCategory.InvalidConfiguration)]      // Win32 1057
    [InlineData(2147943457u, "Invalid Service Account", FailureCategory.InvalidConfiguration)]// 0x80070421
    [InlineData(2147749896u, "WMI Invalid Parameter", FailureCategory.InvalidConfiguration)]  // 0x80041008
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

    [Fact]
    public void NormalizeAccountForSqlWmi_LeavesDownLevelAndBuiltInAccountsUnchanged()
    {
        var lsaCalls = 0;
        var adCalls = 0;

        foreach (var account in new[] { @"OILSANDGRAINS\dynamics365", @"NT AUTHORITY\NetworkService", "LocalSystem", @".\localadmin" })
        {
            var (resolved, wasNormalized, note) = WmiServiceUpdater.NormalizeAccountForSqlWmi(
                account,
                _ => { lsaCalls++; return null; },
                _ => { adCalls++; return null; });

            Assert.Equal(account, resolved);
            Assert.False(wasNormalized);
            Assert.Equal(string.Empty, note);
        }

        Assert.Equal(0, lsaCalls);
        Assert.Equal(0, adCalls);
    }

    [Fact]
    public void NormalizeAccountForSqlWmi_PrefersLsaThenAdThenNetBiosPrefixFallback()
    {
        // Tier 1: LSA resolves authoritative NetBIOS\sAMAccountName even when both differ from UPN parts
        var adCalled = false;
        var tier1 = WmiServiceUpdater.NormalizeAccountForSqlWmi(
            "alice.smith@corp.example.com",
            _ => @"CORPNET\asmith",
            _ => { adCalled = true; return @"WRONG\user"; });
        Assert.Equal(@"CORPNET\asmith", tier1.AccountName);
        Assert.True(tier1.WasNormalized);
        Assert.Contains("Windows LSA", tier1.ResolutionNote);
        Assert.False(adCalled);

        // Tier 2: AD msDS-PrincipalName resolves when LSA is unavailable (e.g., non-domain workstation over VPN)
        var tier2 = WmiServiceUpdater.NormalizeAccountForSqlWmi(
            "Dynamics365@oilsandgrains.com",
            _ => null,
            _ => @"OILSANDGRAINS\Dynamics365");
        Assert.Equal(@"OILSANDGRAINS\Dynamics365", tier2.AccountName);
        Assert.True(tier2.WasNormalized);
        Assert.Contains("Active Directory", tier2.ResolutionNote);

        // Tier 3: Deterministic NetBIOS prefix fallback when both LSA and AD lookup fail
        var tier3 = WmiServiceUpdater.NormalizeAccountForSqlWmi(
            "Dynamics365@oilsandgrains.com",
            _ => null,
            _ => null);
        Assert.Equal(@"oilsandgrains\Dynamics365", tier3.AccountName);
        Assert.True(tier3.WasNormalized);
        Assert.Contains("NetBIOS prefix fallback", tier3.ResolutionNote);
    }

    [Fact]
    public void FormatManagementErrorDetails_NeverReturnsBlankMessageAndClassifiesErrorAccurately()
    {
        // Simulates ComputerManagement12 throwing ManagementException with empty Message on InvalidParameter
        var emptyMsgInvalidParam = WmiServiceUpdater.FormatManagementErrorDetails(
            message: "",
            errorCode: ManagementStatus.InvalidParameter,
            description: null,
            statusCode: null,
            parameterInfo: null,
            hResult: unchecked((int)0x80041008));

        Assert.Contains("WMI InvalidParameter", emptyMsgInvalidParam);
        Assert.Contains("0x80041008", emptyMsgInvalidParam);
        Assert.Equal(FailureCategory.InvalidConfiguration, ResilienceClassifier.Classify($"Update failed: {emptyMsgInvalidParam}"));
        Assert.False(ResilienceClassifier.ShouldRetry(ResilienceClassifier.Classify($"Update failed: {emptyMsgInvalidParam}")));

        // Simulates empty Message with __ExtendedStatus StatusCode = Win32 87 (0x80070057)
        var withWin32Status = WmiServiceUpdater.FormatManagementErrorDetails(
            message: "   ",
            errorCode: ManagementStatus.Failed,
            description: null,
            statusCode: 0x80070057u,
            parameterInfo: "ServiceStartName",
            hResult: unchecked((int)0x80041001));

        Assert.Contains("Invalid Parameter (Win32 87)", withWin32Status);
        Assert.Contains("ServiceStartName", withWin32Status);
        Assert.Equal(FailureCategory.InvalidConfiguration, ResilienceClassifier.Classify(withWin32Status));

        // Simulates empty Message with __ExtendedStatus StatusCode = Win32 1326 (bad password)
        var authStatus = WmiServiceUpdater.FormatManagementErrorDetails(
            message: "",
            errorCode: ManagementStatus.Failed,
            description: null,
            statusCode: 1326u,
            parameterInfo: null,
            hResult: unchecked((int)0x80041001));

        Assert.Contains("1326", authStatus);
        Assert.Equal(FailureCategory.AuthenticationOrLockout, ResilienceClassifier.Classify(authStatus));
    }

    [Fact]
    public async Task BatchOrchestrator_InvalidConfiguration_DoesNotRetryAndDoesNotTripCircuitBreakers()
    {
        var demo = new DemoBackendProvider();
        var callsByService = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        var updater = new CustomCallbackUpdater(svc =>
        {
            callsByService[svc.ServiceName] = callsByService.GetValueOrDefault(svc.ServiceName) + 1;
            if (svc.ServiceName == "MSSQLServerOLAPService")
            {
                return (false, "Running", "Update failed: WMI InvalidParameter (0x80041008)");
            }

            return (true, "Running", "Updated cleanly.");
        });

        var services = new List<ServiceItem>
        {
            new() { ServerName = "EL-CRM", ServiceName = "MSSQLServerOLAPService", DisplayName = "SQL Analysis Services", AccountName = "Dynamics365@oilsandgrains.com", Kind = ServiceKind.SqlServerService, SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement12", State = "Running", StartMode = "Automatic" },
            new() { ServerName = "EL-CRM", ServiceName = "ReportServer", DisplayName = "SQL Reporting Services", AccountName = @"OILSANDGRAINS\dynamics365", Kind = ServiceKind.SqlServerService, SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement12", State = "Running", StartMode = "Automatic" }
        };

        var orchestrator = new BatchOrchestrator(demo, updater, maxParallelServers: 1);
        using var req = new BatchUpdateRequest
        {
            SelectedServices = services,
            PasswordChars = "K9m#vQ4x-R2n?pT8wZ5+".ToCharArray(),
            ValidateWithAdFirst = false,
            Resilience = new BatchResilienceOptions
            {
                MaxTransientRetries = 2,
                BaseRetryDelayMs = 5,
                AuthCircuitBreakerThreshold = 1,
                EnableServerUnreachableBreaker = true
            }
        };

        var report = await orchestrator.ExecuteBatchAsync(req);

        Assert.Equal(1, callsByService["MSSQLServerOLAPService"]); // Never retried!
        Assert.Equal(1, callsByService["ReportServer"]);           // Healthy sibling NOT halted!
        Assert.Equal(1, report.SucceededCount);
        Assert.Equal(1, report.FailedCount);
        Assert.Equal(0, report.TotalRetryCount);
        Assert.False(report.CircuitBreakerTripped);
        Assert.Contains("DOMAIN\\username", EmailReportFormatter.BuildSuggestedAction("Update failed: WMI InvalidParameter (0x80041008)"));
    }

    [Fact]
    public async Task BatchOrchestrator_DryRun_NotesUpnNormalizationForSqlWmiServices()
    {
        var demo = new DemoBackendProvider();
        var orchestrator = new BatchOrchestrator(demo, new AlwaysSucceedUpdater());
        using var req = new BatchUpdateRequest
        {
            SelectedServices =
            [
                new ServiceItem
                {
                    ServerName = "EL-CRM",
                    ServiceName = "MSSQLServerOLAPService",
                    DisplayName = "SQL Server Analysis Services (MSSQLSERVER)",
                    AccountName = "Dynamics365@oilsandgrains.com",
                    Kind = ServiceKind.SqlServerService,
                    SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement12",
                    State = "Running",
                    StartMode = "Automatic"
                }
            ],
            DryRun = true
        };

        var report = await orchestrator.ExecuteBatchAsync(req);

        Assert.Single(report.Outcomes);
        Assert.True(report.Outcomes[0].Success);
        Assert.Contains("UPN will be normalized to DOMAIN\\user for SQL WMI", report.Outcomes[0].Message);
    }

    [Fact]
    public void BuildServerDependencyLayers_PlacesSqlEngineBeforeCoLocatedSqlBiAndGroupsIndependentSiblings()
    {
        var services = new List<ServiceItem>
        {
            new() { ServerName = "EL-CRM", ServiceName = "ReportServer", DisplayName = "SQL Reporting Services", Kind = ServiceKind.SqlServerService },
            new() { ServerName = "EL-CRM", ServiceName = "MSSQLServerOLAPService", DisplayName = "SQL Analysis Services", Kind = ServiceKind.SqlServerService },
            new() { ServerName = "EL-CRM", ServiceName = "MsDtsServer120", DisplayName = "SQL Integration Services", Kind = ServiceKind.SqlServerService },
            new() { ServerName = "EL-CRM", ServiceName = "SQLSERVERAGENT", DisplayName = "SQL Server Agent", Kind = ServiceKind.SqlServerService },
            new() { ServerName = "EL-CRM", ServiceName = "MSSQLSERVER", DisplayName = "SQL Server (MSSQLSERVER)", Kind = ServiceKind.SqlServerService, DependentServices = ["SQLSERVERAGENT"] }
        };

        var layers = BatchOrchestrator.BuildServerDependencyLayers(services);

        Assert.Equal(2, layers.Count);
        Assert.Single(layers[0]);
        Assert.Equal("MSSQLSERVER", layers[0][0].ServiceName);
        Assert.Equal(4, layers[1].Count);
        Assert.Contains(layers[1], s => s.ServiceName == "SQLSERVERAGENT");
        Assert.Contains(layers[1], s => s.ServiceName == "ReportServer");
        Assert.Contains(layers[1], s => s.ServiceName == "MSSQLServerOLAPService");
        Assert.Contains(layers[1], s => s.ServiceName == "MsDtsServer120");
    }

    [Fact]
    public void BuildRecursiveDependentStopLevels_GroupsDiamondDagDeepestFirstForParallelStops()
    {
        // Root -> A, B; A -> C; B -> C (C must stop in Level 0 BEFORE A & B in Level 1)
        var graph = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["Root"] = ["A", "B"],
            ["A"] = ["C"],
            ["B"] = ["C"]
        };

        var levels = WmiServiceUpdater.BuildRecursiveDependentStopLevels(
            "Root",
            parent => graph.TryGetValue(parent, out var c) ? c : Array.Empty<string>());

        Assert.Equal(2, levels.Count);
        Assert.Equal(["C"], levels[0]);
        Assert.Equal(2, levels[1].Count);
        Assert.Contains("A", levels[1]);
        Assert.Contains("B", levels[1]);
    }

    [Theory]
    [InlineData(0, 100)]
    [InlineData(1500, 100)]
    [InlineData(2000, 250)]
    [InlineData(9500, 250)]
    [InlineData(10000, 500)]
    public void ComputeAdaptivePollIntervalMs_ScalesFromFastToSteady(int elapsedMs, int expectedPollMs)
    {
        Assert.Equal(expectedPollMs, WmiServiceUpdater.ComputeAdaptivePollIntervalMs(TimeSpan.FromMilliseconds(elapsedMs)));
    }

    [Fact]
    public async Task BatchOrchestrator_PhaseSplitUpdater_SerializesConfigWritesAndParallelizesSiblingRestarts()
    {
        var demo = new DemoBackendProvider();
        var splitUpdater = new PhaseSplitTrackingUpdater();
        var services = new List<ServiceItem>
        {
            new() { ServerName = "EL-CRM", ServiceName = "MSSQLSERVER", DisplayName = "SQL Server", AccountName = @"OILSANDGRAINS\dynamics365", Kind = ServiceKind.SqlServerService, SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement12", State = "Running", StartMode = "Automatic", DependentServices = ["SQLSERVERAGENT"] },
            new() { ServerName = "EL-CRM", ServiceName = "SQLSERVERAGENT", DisplayName = "SQL Agent", AccountName = @"OILSANDGRAINS\dynamics365", Kind = ServiceKind.SqlServerService, SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement12", State = "Running", StartMode = "Automatic" },
            new() { ServerName = "EL-CRM", ServiceName = "MSSQLServerOLAPService", DisplayName = "SQL SSAS", AccountName = @"OILSANDGRAINS\dynamics365", Kind = ServiceKind.SqlServerService, SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement12", State = "Running", StartMode = "Automatic" },
            new() { ServerName = "EL-CRM", ServiceName = "ReportServer", DisplayName = "SQL SSRS", AccountName = @"OILSANDGRAINS\dynamics365", Kind = ServiceKind.SqlServerService, SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement12", State = "Running", StartMode = "Automatic" },
            new() { ServerName = "EL-CRM", ServiceName = "MsDtsServer120", DisplayName = "SQL SSIS", AccountName = @"OILSANDGRAINS\dynamics365", Kind = ServiceKind.SqlServerService, SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement12", State = "Running", StartMode = "Automatic" }
        };

        var orchestrator = new BatchOrchestrator(demo, splitUpdater, maxParallelServers: 1);
        using var req = new BatchUpdateRequest
        {
            SelectedServices = services,
            PasswordChars = "K9m#vQ4x-R2n?pT8wZ5+".ToCharArray(),
            ValidateWithAdFirst = false,
            RestartAffectedServices = true
        };

        var report = await orchestrator.ExecuteBatchAsync(req);

        Assert.Equal(5, report.SucceededCount);
        Assert.Equal(0, report.FailedCount);
        Assert.Equal(1, splitUpdater.SessionsOpened);
        Assert.Equal(1, splitUpdater.SessionsDisposed);
        Assert.Equal(1, splitUpdater.PeakConfigConcurrency);
        Assert.True(splitUpdater.PeakRestartConcurrency >= 2, $"Expected parallel sibling restarts (>=2), observed {splitUpdater.PeakRestartConcurrency}");
        Assert.Equal("MSSQLSERVER", splitUpdater.FirstCompletedService);
        Assert.All(report.Outcomes, o => Assert.DoesNotContain("Restart not requested", o.Message));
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

    private sealed class PhaseSplitTrackingUpdater : IPhaseSplitServiceUpdater
    {
        private readonly object _sync = new();
        private int _activeConfig;
        private int _activeRestart;

        public int SessionsOpened { get; private set; }
        public int SessionsDisposed { get; private set; }
        public int PeakConfigConcurrency { get; private set; }
        public int PeakRestartConcurrency { get; private set; }
        public string? FirstCompletedService { get; private set; }

        public IDisposable BeginServerBatchSession(string serverName)
        {
            lock (_sync) SessionsOpened++;
            return new CallbackDisposable(() => { lock (_sync) SessionsDisposed++; });
        }

        public Task<(bool Reachable, string Message)> CheckServerReachableAsync(string s, string? u = null, ReadOnlyMemory<char> p = default, CancellationToken ct = default) =>
            Task.FromResult((true, "OK"));

        public Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
            ServiceItem service,
            string accountName,
            ReadOnlyMemory<char> password,
            bool restartService,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            UpdateServiceCredentialsAsync(service, accountName, password, restartService, null, remoteAuthAccount, remoteAuthPassword, cancellationToken);

        public async Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
            ServiceItem service,
            string accountName,
            ReadOnlyMemory<char> password,
            bool restartService,
            ServiceRestartContext? restartContext,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default)
        {
            lock (_sync)
            {
                _activeConfig++;
                if (_activeConfig > PeakConfigConcurrency) PeakConfigConcurrency = _activeConfig;
            }

            try
            {
                await Task.Delay(15, cancellationToken);
                if (restartService)
                {
                    lock (_sync) FirstCompletedService ??= service.ServiceName;
                    return (true, "Running", "Updated via SQL Server WMI. Service restarted cleanly.");
                }

                return (true, "Running", "Updated via SQL Server WMI. Restart not requested (new password takes effect on next restart).");
            }
            finally
            {
                lock (_sync) _activeConfig--;
            }
        }

        public async Task<(bool Success, string AfterState, string Message)> RestartServiceOnlyAsync(
            ServiceItem service,
            ServiceRestartContext? restartContext,
            string? remoteAuthAccount = null,
            ReadOnlyMemory<char> remoteAuthPassword = default,
            CancellationToken cancellationToken = default)
        {
            lock (_sync)
            {
                _activeRestart++;
                if (_activeRestart > PeakRestartConcurrency) PeakRestartConcurrency = _activeRestart;
            }

            try
            {
                await Task.Delay(80, cancellationToken);
                lock (_sync) FirstCompletedService ??= service.ServiceName;
                return (true, "Running", "Service restarted cleanly.");
            }
            finally
            {
                lock (_sync) _activeRestart--;
            }
        }

        public Task<(bool Success, string AfterState, string Message)> StartServiceAsync(ServiceItem svc, string? u = null, ReadOnlyMemory<char> rp = default, CancellationToken ct = default) =>
            Task.FromResult((true, "Running", "Started"));

        private sealed class CallbackDisposable(Action onDispose) : IDisposable
        {
            public void Dispose() => onDispose();
        }
    }

    private sealed class CustomCallbackUpdater(Func<ServiceItem, (bool, string, string)> handler) : IServiceCredentialUpdater
    {
        public Task<(bool Reachable, string Message)> CheckServerReachableAsync(string s, string? u = null, ReadOnlyMemory<char> p = default, CancellationToken ct = default) => Task.FromResult((true, "OK"));
        public Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(ServiceItem svc, string a, ReadOnlyMemory<char> pwd, bool r, string? u = null, ReadOnlyMemory<char> rp = default, CancellationToken ct = default) => Task.FromResult(handler(svc));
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
