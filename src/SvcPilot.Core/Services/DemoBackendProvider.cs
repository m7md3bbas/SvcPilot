using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Safe, in-memory simulation backend so users can explore the UI, test batch workflows,
/// dry-runs, SQL vs Windows service handling, and startup alerts without connecting to real servers.
/// </summary>
public sealed class DemoBackendProvider :
    IServiceScanner,
    IServiceCredentialUpdater,
    IActiveDirectoryService
{
    private readonly object _sync = new();
    private List<TargetServer> _activeServers;
    private List<ServiceItem> _simulatedServices;
    private Dictionary<string, List<ServiceItem>> _servicesByServer = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, ServiceItem> _servicesByKey = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, AccountHealthInfo> _simulatedAccounts;
    private readonly HashSet<string> _offlineServers = new(StringComparer.OrdinalIgnoreCase);
    private bool _isScaleStressMode;

    public bool IsScaleStressMode => _isScaleStressMode;

    public DemoBackendProvider()
    {
        _activeServers = CreateDemoServers();
        _simulatedServices = BuildInitialServices();
        _simulatedAccounts = BuildInitialAccounts();
        RebuildDemoIndices();
    }

    public List<TargetServer> GetActiveDemoServers()
    {
        lock (_sync)
        {
            return _activeServers
                .Select(s => new TargetServer
                {
                    Hostname = s.Hostname,
                    DisplayName = s.DisplayName,
                    EnvironmentTag = s.EnvironmentTag,
                    ExecutionWave = TargetServer.NormalizeWave(s.ExecutionWave),
                    Enabled = s.Enabled
                })
                .ToList();
        }
    }

    public void LoadScaleTestDataset(int serverCount = 50, int servicesPerServer = 20)
    {
        serverCount = Math.Clamp(serverCount, 1, 200);
        servicesPerServer = Math.Clamp(servicesPerServer, 1, 50);

        var servers = new List<TargetServer>(serverCount);
        var services = new List<ServiceItem>(serverCount * servicesPerServer);

        for (var srvIdx = 1; srvIdx <= serverCount; srvIdx++)
        {
            var isSqlHost = srvIdx <= serverCount * 2 / 5; // 40% SQL nodes, 60% App/ETL nodes
            var rolePrefix = isSqlHost ? "SQL" : (srvIdx <= serverCount * 7 / 10 ? "APP" : "ETL");
            var env = srvIdx % 5 == 0 ? "Staging" : "Production";
            var host = $"{rolePrefix}-NODE-{srvIdx:D2}.contoso.local";
            var label = $"{rolePrefix} Cluster Node {srvIdx:D2}";

            var wave = isSqlHost ? 1 : (rolePrefix == "APP" ? 2 : 3);
            servers.Add(new TargetServer
            {
                Hostname = host,
                DisplayName = label,
                EnvironmentTag = env,
                ExecutionWave = wave,
                Enabled = true
            });

            for (var svcIdx = 1; svcIdx <= servicesPerServer; svcIdx++)
            {
                var isGmsa = svcIdx == servicesPerServer; // 1 gMSA per server (5% of fleet)
                var account = isGmsa
                    ? @"CONTOSO\gmsa_sql_prod$"
                    : (svcIdx % 4 == 0 ? @"CONTOSO\svc_etl_batch" : @"CONTOSO\svc_bi_prod");

                var isStoppedAuto = !isGmsa && srvIdx % 4 == 0 && svcIdx == 2; // ~2.5% Stopped Auto alerts
                var isManualStopped = !isGmsa && svcIdx == servicesPerServer - 1;
                var state = isStoppedAuto || isManualStopped ? "Stopped" : "Running";
                var startMode = isManualStopped ? "Manual" : "Automatic";

                ServiceItem item;
                if (isSqlHost && svcIdx <= 6)
                {
                    var (svcName, dispName, sqlType, deps) = svcIdx switch
                    {
                        1 => ("MSSQLSERVER", "SQL Server (MSSQLSERVER)", "SQL Server Engine", new List<string> { "SQLSERVERAGENT" }),
                        2 => ("SQLSERVERAGENT", "SQL Server Agent (MSSQLSERVER)", "SQL Server Agent", new List<string>()),
                        3 => ("MsDtsServer160", "SQL Server Integration Services 16.0", "SQL Server Integration Services (SSIS)", new List<string>()),
                        4 => ("PowerBIReportServer", "Power BI Report Server", "SQL Server Reporting Services (SSRS)", new List<string>()),
                        5 => ("MSSQLServerOLAPService", "SQL Server Analysis Services (MSSQLSERVER)", "SQL Server Analysis Services (SSAS)", new List<string>()),
                        _ => ($"MSSQL$BI{srvIdx:D2}", $"SQL Server (BI{srvIdx:D2})", "SQL Server Engine", new List<string>())
                    };

                    item = new ServiceItem
                    {
                        ServerName = host,
                        ServerLabel = label,
                        ServiceName = svcName,
                        DisplayName = dispName,
                        AccountName = account,
                        State = state,
                        StartMode = startMode,
                        Kind = ServiceKind.SqlServerService,
                        SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement16",
                        SqlServiceTypeName = sqlType,
                        DependentServices = deps
                    };
                }
                else
                {
                    var appRole = (svcIdx % 5) switch
                    {
                        0 => "ERP Object Server",
                        1 => "BI Sync Worker",
                        2 => "Integration Scheduler",
                        3 => "Reporting Queue Agent",
                        _ => "Data Pipeline Host"
                    };

                    item = new ServiceItem
                    {
                        ServerName = host,
                        ServerLabel = label,
                        ServiceName = $"Contoso{rolePrefix}Svc{svcIdx:D2}",
                        DisplayName = $"Contoso {appRole} #{svcIdx:D2}",
                        AccountName = account,
                        State = state,
                        StartMode = startMode,
                        Kind = ServiceKind.WindowsService
                    };
                }

                item.IsGmsaAccount = AccountMatcher.IsGmsaAccount(item.AccountName);
                item.GmsaMigrationHint = AccountMatcher.GetGmsaMigrationHint(item);
                services.Add(item);
            }
        }

        lock (_sync)
        {
            _activeServers = servers;
            _simulatedServices = services;
            _offlineServers.Clear();
            _isScaleStressMode = true;
            RebuildDemoIndices();
        }
    }

    public void ResetToStandardDemo()
    {
        lock (_sync)
        {
            _activeServers = CreateDemoServers();
            _simulatedServices = BuildInitialServices();
            _offlineServers.Clear();
            _isScaleStressMode = false;
            RebuildDemoIndices();
        }
    }

    private void RebuildDemoIndices()
    {
        _servicesByServer = new Dictionary<string, List<ServiceItem>>(StringComparer.OrdinalIgnoreCase);
        _servicesByKey = new Dictionary<string, ServiceItem>(StringComparer.OrdinalIgnoreCase);

        foreach (var svc in _simulatedServices)
        {
            if (!_servicesByServer.TryGetValue(svc.ServerName, out var list))
            {
                list = new List<ServiceItem>();
                _servicesByServer[svc.ServerName] = list;
            }

            list.Add(svc);
            _servicesByKey[svc.UniqueKey] = svc;
        }
    }

    public void SetSimulatedServerOffline(string serverName, bool offline)
    {
        lock (_sync)
        {
            if (offline)
            {
                _offlineServers.Add(serverName);
            }
            else
            {
                _offlineServers.Remove(serverName);
            }
        }
    }

    public async Task<(bool Reachable, string Message)> CheckServerReachableAsync(
        string serverName,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        await Task.Delay(50, cancellationToken);
        lock (_sync)
        {
            return _offlineServers.Contains(serverName)
                ? (false, $"[DEMO] Server '{serverName}' is offline / unreachable via WMI.")
                : (true, $"[DEMO] Server '{serverName}' is reachable.");
        }
    }

    public static List<TargetServer> CreateDemoServers() =>
    [
        new TargetServer
        {
            Hostname = "SQL-SRV-01.contoso.local",
            DisplayName = "Primary SQL & BI Server",
            EnvironmentTag = "Production",
            ExecutionWave = 1,
            Enabled = true
        },
        new TargetServer
        {
            Hostname = "BI-APP-01.contoso.local",
            DisplayName = "BI Application Server",
            EnvironmentTag = "Production",
            ExecutionWave = 2,
            Enabled = true
        },
        new TargetServer
        {
            Hostname = "ETL-SRV-02.contoso.local",
            DisplayName = "ETL & Integration Node",
            EnvironmentTag = "Staging",
            ExecutionWave = 3,
            Enabled = true
        }
    ];

    public async Task<ServerScanResult> ScanServerAsync(
        TargetServer server,
        string? targetAccount,
        bool scanAllCustomDomainAccounts,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        var delayMs = _isScaleStressMode ? 15 : 120;
        await Task.Delay(delayMs, cancellationToken);

        lock (_sync)
        {
            if (_offlineServers.Contains(server.Hostname))
            {
                return new ServerScanResult
                {
                    Server = server,
                    Reachable = false,
                    ErrorMessage = $"[DEMO] Server '{server.Hostname}' is offline / unreachable via WMI.",
                    ScannedAt = DateTime.Now,
                    DurationMs = delayMs
                };
            }

            var serverLabel = server.DisplayName?.Trim() ?? string.Empty;
            var serverServices = _servicesByServer.TryGetValue(server.Hostname, out var list)
                ? list
                : new List<ServiceItem>();

            var serverWave = TargetServer.NormalizeWave(server.ExecutionWave);
            var matched = serverServices
                .Where(s => scanAllCustomDomainAccounts
                    ? AccountMatcher.IsCustomDomainAccount(s.AccountName)
                    : AccountMatcher.Matches(s.AccountName, targetAccount))
                .Select(s => CloneService(s, serverLabel, serverWave))
                .OrderByDescending(s => s.IsStoppedAutoAlert)
                .ThenByDescending(s => s.Kind == ServiceKind.SqlServerService)
                .ThenBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase)
                .ToList();

            return new ServerScanResult
            {
                Server = server,
                Reachable = true,
                Services = matched,
                ScannedAt = DateTime.Now,
                DurationMs = delayMs
            };
        }
    }

    public async Task<AccountHealthInfo> GetAccountHealthAsync(
        string accountName,
        string? directoryAuthAccount = null,
        ReadOnlyMemory<char> directoryAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        await Task.Delay(80, cancellationToken);

        if (string.IsNullOrWhiteSpace(accountName))
        {
            return new AccountHealthInfo
            {
                IsSimulated = true,
                StatusMessage = "Demo Mode: Enter a domain account (e.g., CONTOSO\\svc_bi_prod) to inspect AD health."
            };
        }

        lock (_sync)
        {
            foreach (var entry in _simulatedAccounts.Values)
            {
                if (AccountMatcher.Matches(entry.AccountInput, accountName))
                {
                    return new AccountHealthInfo
                    {
                        AccountInput = accountName.Trim(),
                        Domain = entry.Domain,
                        SamAccountName = entry.SamAccountName,
                        UserPrincipalName = entry.UserPrincipalName,
                        IsFound = entry.IsFound,
                        IsEnabled = entry.IsEnabled,
                        IsLockedOut = entry.IsLockedOut,
                        BadLogonCount = entry.BadLogonCount,
                        LastLogon = entry.LastLogon,
                        LastBadPasswordAttempt = entry.LastBadPasswordAttempt,
                        PasswordLastSet = entry.PasswordLastSet,
                        PasswordExpiresOn = entry.PasswordExpiresOn,
                        PasswordNeverExpires = entry.PasswordNeverExpires,
                        IsGmsa = entry.IsGmsa,
                        IsSimulated = true,
                        CheckedAt = DateTime.Now,
                        StatusMessage = entry.StatusMessage
                    };
                }
            }
        }

        var (domain, user) = AccountMatcher.ParseAccount(accountName);
        return new AccountHealthInfo
        {
            AccountInput = accountName.Trim(),
            Domain = domain,
            SamAccountName = user,
            IsFound = false,
            IsSimulated = true,
            CheckedAt = DateTime.Now,
            StatusMessage = $"Demo Mode: Account '{accountName}' is not in the sample dataset (try CONTOSO\\svc_bi_prod)."
        };
    }

    public async Task<(bool IsValid, string Message)> ValidateCredentialsAsync(
        string accountName,
        ReadOnlyMemory<char> password,
        string? directoryAuthAccount = null,
        ReadOnlyMemory<char> directoryAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        await Task.Delay(100, cancellationToken);

        if (AccountMatcher.IsGmsaAccount(accountName))
        {
            return (false, "Demo AD pre-check: gMSA passwords are managed automatically by Active Directory.");
        }

        var pwd = new string(password.Span);
        if (pwd.Equals("wrongpass", StringComparison.OrdinalIgnoreCase) ||
            pwd.Equals("wrongold", StringComparison.OrdinalIgnoreCase) ||
            pwd.Length < 4)
        {
            return (false, $"Demo AD pre-check FAILED for '{accountName}' (tip: enter any 4+ character password other than 'wrongpass'/'wrongold' in Demo Mode).");
        }

        return (true, $"Demo AD pre-check passed for '{accountName}'.");
    }

    public async Task<(bool Success, string Message)> ChangePasswordAsync(
        string accountName,
        ReadOnlyMemory<char> currentPassword,
        ReadOnlyMemory<char> newPassword,
        string? directoryAuthAccount = null,
        ReadOnlyMemory<char> directoryAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        await Task.Delay(120, cancellationToken);

        if (AccountMatcher.IsGmsaAccount(accountName))
        {
            return (false, "[DEMO] gMSA passwords are managed automatically by Active Directory.");
        }

        var oldPwd = new string(currentPassword.Span);
        var newPwd = new string(newPassword.Span);

        if (oldPwd.Equals("wrongold", StringComparison.OrdinalIgnoreCase) || oldPwd.Length < 4)
        {
            return (false, $"[DEMO] AD rejected current password for '{accountName}'.");
        }

        if (newPwd.Length < 6)
        {
            return (false, $"[DEMO] AD policy rejected new password for '{accountName}' (minimum 6 characters in Demo Mode).");
        }

        if (oldPwd.Equals(newPwd, StringComparison.Ordinal))
        {
            return (false, "[DEMO] New password must be different from current password.");
        }

        lock (_sync)
        {
            foreach (var entry in _simulatedAccounts.Values)
            {
                if (AccountMatcher.Matches(entry.AccountInput, accountName))
                {
                    entry.PasswordLastSet = DateTime.Now;
                    entry.PasswordExpiresOn = DateTime.Now.AddDays(42);
                    entry.BadLogonCount = 0;
                    entry.StatusMessage = $"Healthy (Demo): Password rotated today — expires on {entry.PasswordExpiresOn:yyyy-MM-dd} (42d left).";
                }
            }
        }

        return (true, $"[DEMO] Active Directory password changed successfully for '{accountName}'.");
    }

    public Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
        ServiceItem service,
        string accountName,
        ReadOnlyMemory<char> password,
        bool restartService,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default) =>
        UpdateServiceCredentialsAsync(
            service,
            accountName,
            password,
            restartService,
            restartContext: null,
            remoteAuthAccount,
            remoteAuthPassword,
            cancellationToken);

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
        await Task.Delay(_isScaleStressMode ? 8 : 180, cancellationToken);

        if (AccountMatcher.IsGmsaAccount(accountName))
        {
            return (false, service.State, "Skipped: gMSA account is AD-managed.");
        }

        lock (_sync)
        {
            if (!_servicesByKey.TryGetValue(service.UniqueKey, out var stored))
            {
                return (false, service.State, "Simulated service not found.");
            }

            stored.AccountName = accountName;
            var methodMsg = stored.Kind == ServiceKind.SqlServerService
                ? $"[DEMO] Updated via SQL Server WMI ({stored.SqlWmiNamespace})."
                : "[DEMO] Updated via Windows WMI (Win32_Service.Change).";

            if (!restartService)
            {
                return (true, stored.State, $"{methodMsg} Password updated (restart not requested).");
            }

            if (stored.StartMode.Equals("Disabled", StringComparison.OrdinalIgnoreCase))
            {
                return (true, stored.State, $"{methodMsg} Restart skipped: service is Disabled.");
            }

            var wasStoppedManual = stored.State.Equals("Stopped", StringComparison.OrdinalIgnoreCase) &&
                                   stored.StartMode.Equals("Manual", StringComparison.OrdinalIgnoreCase) &&
                                   restartContext?.WasStoppedByBatchParent != true;
            if (wasStoppedManual)
            {
                return (true, stored.State, $"{methodMsg} Restart skipped: Manual service was already Stopped.");
            }

            stored.State = "Running";
            foreach (var depName in stored.DependentServices)
            {
                var dep = _simulatedServices.FirstOrDefault(s =>
                    s.ServerName.Equals(stored.ServerName, StringComparison.OrdinalIgnoreCase) &&
                    s.ServiceName.Equals(depName, StringComparison.OrdinalIgnoreCase));
                if (dep is null)
                {
                    continue;
                }

                if (restartContext?.DeferredDependentServices?.Contains(dep.ServiceName) == true)
                {
                    if (dep.State.Equals("Running", StringComparison.OrdinalIgnoreCase))
                    {
                        dep.State = "Stopped";
                        restartContext.OnDeferredDependentStopped?.Invoke(dep.ServiceName);
                    }
                }
                else if (dep.IsAutomatic)
                {
                    dep.State = "Running";
                }
            }

            return (true, stored.State, $"{methodMsg} Service restarted cleanly.");
        }
    }

    public async Task<(bool Success, string AfterState, string Message)> StartServiceAsync(
        ServiceItem service,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        await Task.Delay(150, cancellationToken);

        if (service.StartMode.Equals("Disabled", StringComparison.OrdinalIgnoreCase))
        {
            return (false, service.State, "Refused to start: service is Disabled.");
        }

        lock (_sync)
        {
            var stored = _simulatedServices.FirstOrDefault(
                s => s.UniqueKey.Equals(service.UniqueKey, StringComparison.OrdinalIgnoreCase));
            if (stored is null)
            {
                return (false, service.State, "Simulated service not found.");
            }

            stored.State = "Running";
            return (true, "Running", "[DEMO] Service started successfully.");
        }
    }

    private static List<ServiceItem> BuildInitialServices()
    {
        var items = new List<ServiceItem>
        {
            new()
            {
                ServerName = "SQL-SRV-01.contoso.local",
                ServiceName = "MSSQLSERVER",
                DisplayName = "SQL Server (MSSQLSERVER)",
                AccountName = @"CONTOSO\svc_bi_prod",
                State = "Running",
                StartMode = "Automatic",
                Kind = ServiceKind.SqlServerService,
                SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement16",
                SqlServiceTypeName = "SQL Server Engine",
                DependentServices = ["SQLSERVERAGENT"]
            },
            new()
            {
                ServerName = "SQL-SRV-01.contoso.local",
                ServiceName = "SQLSERVERAGENT",
                DisplayName = "SQL Server Agent (MSSQLSERVER)",
                AccountName = @"CONTOSO\svc_bi_prod",
                State = "Stopped",
                StartMode = "Automatic",
                Kind = ServiceKind.SqlServerService,
                SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement16",
                SqlServiceTypeName = "SQL Server Agent"
            },
            new()
            {
                ServerName = "SQL-SRV-01.contoso.local",
                ServiceName = "MsDtsServer160",
                DisplayName = "SQL Server Integration Services 16.0",
                AccountName = @"CONTOSO\svc_bi_prod",
                State = "Running",
                StartMode = "Automatic",
                Kind = ServiceKind.SqlServerService,
                SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement16",
                SqlServiceTypeName = "SQL Server Integration Services (SSIS)"
            },
            new()
            {
                ServerName = "SQL-SRV-01.contoso.local",
                ServiceName = "MSSQL$ANALYTICS",
                DisplayName = "SQL Server (ANALYTICS)",
                AccountName = @"CONTOSO\gmsa_sql_prod$",
                State = "Running",
                StartMode = "Automatic",
                Kind = ServiceKind.SqlServerService,
                SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement16",
                SqlServiceTypeName = "SQL Server Engine",
                IsGmsaAccount = true
            },
            new()
            {
                ServerName = "BI-APP-01.contoso.local",
                ServiceName = "PowerBIReportServer",
                DisplayName = "Power BI Report Server",
                AccountName = @"CONTOSO\svc_bi_prod",
                State = "Running",
                StartMode = "Automatic",
                Kind = ServiceKind.SqlServerService,
                SqlWmiNamespace = @"root\Microsoft\SqlServer\ComputerManagement16",
                SqlServiceTypeName = "SQL Server Reporting Services (SSRS)"
            },
            new()
            {
                ServerName = "BI-APP-01.contoso.local",
                ServiceName = "ContosoBiSyncSvc",
                DisplayName = "Contoso BI Metadata Sync Service",
                AccountName = @"CONTOSO\svc_bi_prod",
                State = "Running",
                StartMode = "Automatic",
                Kind = ServiceKind.WindowsService
            },
            new()
            {
                ServerName = "BI-APP-01.contoso.local",
                ServiceName = "ContosoCacheWorker",
                DisplayName = "Contoso Report Cache Worker",
                AccountName = @"CONTOSO\svc_bi_prod",
                State = "Stopped",
                StartMode = "Manual",
                Kind = ServiceKind.WindowsService
            },
            new()
            {
                ServerName = "ETL-SRV-02.contoso.local",
                ServiceName = "ContosoEtlScheduler",
                DisplayName = "Contoso ETL Job Scheduler",
                AccountName = @"CONTOSO\svc_bi_prod",
                State = "Stopped",
                StartMode = "Automatic",
                Kind = ServiceKind.WindowsService
            },
            new()
            {
                ServerName = "ETL-SRV-02.contoso.local",
                ServiceName = "ContosoWarehouseLoader",
                DisplayName = "Contoso Warehouse Loader",
                AccountName = @"CONTOSO\svc_etl_batch",
                State = "Running",
                StartMode = "Automatic",
                Kind = ServiceKind.WindowsService
            }
        };

        foreach (var item in items)
        {
            item.IsGmsaAccount = AccountMatcher.IsGmsaAccount(item.AccountName);
            item.GmsaMigrationHint = AccountMatcher.GetGmsaMigrationHint(item);
        }

        return items;
    }

    private static Dictionary<string, AccountHealthInfo> BuildInitialAccounts() => new(StringComparer.OrdinalIgnoreCase)
    {
        [@"CONTOSO\svc_bi_prod"] = new AccountHealthInfo
        {
            AccountInput = @"CONTOSO\svc_bi_prod",
            Domain = "CONTOSO",
            SamAccountName = "svc_bi_prod",
            UserPrincipalName = "svc_bi_prod@contoso.local",
            IsFound = true,
            IsEnabled = true,
            IsLockedOut = false,
            BadLogonCount = 1,
            LastLogon = DateTime.Now.AddHours(-3),
            LastBadPasswordAttempt = DateTime.Now.AddDays(-2),
            PasswordLastSet = DateTime.Now.AddDays(-84),
            PasswordExpiresOn = DateTime.Now.AddDays(6),
            PasswordNeverExpires = false,
            IsSimulated = true,
            StatusMessage = "WARNING (Demo): Password expires in 6 day(s). Consider migrating SQL & Windows services to gMSA."
        },
        [@"CONTOSO\svc_etl_batch"] = new AccountHealthInfo
        {
            AccountInput = @"CONTOSO\svc_etl_batch",
            Domain = "CONTOSO",
            SamAccountName = "svc_etl_batch",
            UserPrincipalName = "svc_etl_batch@contoso.local",
            IsFound = true,
            IsEnabled = true,
            IsLockedOut = false,
            BadLogonCount = 0,
            LastLogon = DateTime.Now.AddHours(-6),
            PasswordLastSet = DateTime.Now.AddDays(-18),
            PasswordExpiresOn = DateTime.Now.AddDays(72),
            PasswordNeverExpires = false,
            IsSimulated = true,
            StatusMessage = "Healthy (Demo): Account active and password within normal rotation window."
        },
        [@"CONTOSO\gmsa_sql_prod$"] = new AccountHealthInfo
        {
            AccountInput = @"CONTOSO\gmsa_sql_prod$",
            Domain = "CONTOSO",
            SamAccountName = "gmsa_sql_prod$",
            IsFound = true,
            IsEnabled = true,
            IsLockedOut = false,
            PasswordNeverExpires = true,
            IsGmsa = true,
            IsSimulated = true,
            StatusMessage = "Healthy (Demo): Group Managed Service Account (gMSA) — password rotated automatically by AD."
        }
    };

    private static ServiceItem CloneService(ServiceItem s, string serverLabel, int serverWave) => new()
    {
        ServerName = s.ServerName,
        ServerLabel = string.IsNullOrWhiteSpace(serverLabel) ? s.ServerLabel : serverLabel,
        ServerExecutionWave = TargetServer.NormalizeWave(serverWave),
        ServiceName = s.ServiceName,
        DisplayName = s.DisplayName,
        AccountName = s.AccountName,
        State = s.State,
        StartMode = s.StartMode,
        Kind = s.Kind,
        SqlWmiNamespace = s.SqlWmiNamespace,
        SqlServiceTypeName = s.SqlServiceTypeName,
        DependentServices = [.. s.DependentServices],
        IsGmsaAccount = s.IsGmsaAccount,
        GmsaMigrationHint = s.GmsaMigrationHint
    };
}
