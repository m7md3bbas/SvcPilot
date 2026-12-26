using System.Diagnostics;
using System.Management;
using System.Runtime.Versioning;
using System.ServiceProcess;
using System.Text.RegularExpressions;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

[SupportedOSPlatform("windows")]
public sealed class WmiServiceScanner : IServiceScanner
{
    private static readonly Regex SqlNamespaceRegex =
        new(@"^ComputerManagement(\d+)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex WmiServiceNameRegex =
        new(@"Name=""([^""]+)""", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public Task<ServerScanResult> ScanServerAsync(
        TargetServer server,
        string? targetAccount,
        bool scanAllCustomDomainAccounts,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(
            () => ScanServerCore(
                server,
                targetAccount,
                scanAllCustomDomainAccounts,
                remoteAuthAccount,
                remoteAuthPassword,
                cancellationToken),
            cancellationToken);
    }

    public Task<ServerScanResult> ScanServerStatesOnlyAsync(
        TargetServer server,
        string? targetAccount,
        IReadOnlyCollection<string> targetServiceNames,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(
            () => ScanServerStatesOnlyCore(
                server,
                targetAccount,
                targetServiceNames,
                remoteAuthAccount,
                remoteAuthPassword,
                cancellationToken),
            cancellationToken);
    }

    private static ServerScanResult ScanServerCore(
        TargetServer server,
        string? targetAccount,
        bool scanAllCustomDomainAccounts,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        var result = new ServerScanResult
        {
            Server = server,
            ScannedAt = DateTime.Now
        };

        var remotePwdText = remoteAuthPassword.IsEmpty ? null : new string(remoteAuthPassword.Span);
        Task<Dictionary<string, SqlServiceMetadata>>? sqlDiscoveryTask = null;

        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            var host = server.Hostname.Trim();

            // Overlap SQL WMI namespace discovery with Win32_Service enumeration to cut per-server scan latency.
            sqlDiscoveryTask = Task.Run(
                () => DiscoverSqlServices(host, remoteAuthAccount, remotePwdText),
                cancellationToken);

            var cimScope = WmiConnectionFactory.CreateScope(host, @"root\cimv2", remoteAuthAccount, remotePwdText);
            cimScope.Connect();

            using var searcher = new ManagementObjectSearcher(
                cimScope,
                new ObjectQuery("SELECT Name, DisplayName, StartName, State, StartMode FROM Win32_Service"),
                WmiConnectionFactory.CreateQueryOptions());

            var matchedRaw = new List<RawServiceRow>();
            using (var results = searcher.Get())
            {
                foreach (ManagementObject mo in results)
                {
                    using (mo)
                    {
                        cancellationToken.ThrowIfCancellationRequested();

                        var startName = mo["StartName"]?.ToString() ?? string.Empty;
                        if (!ShouldInclude(startName, targetAccount, scanAllCustomDomainAccounts))
                        {
                            continue;
                        }

                        var serviceName = mo["Name"]?.ToString() ?? string.Empty;
                        var displayName = mo["DisplayName"]?.ToString() ?? serviceName;
                        var state = mo["State"]?.ToString() ?? "Unknown";
                        var startMode = NormalizeStartMode(mo["StartMode"]?.ToString());

                        matchedRaw.Add(new RawServiceRow(serviceName, displayName, startName, state, startMode));
                    }
                }
            }

            // O(M) dependency lookup ONLY for matched services (instead of O(T) across all ~300 OS services!)
            var dependentMap = matchedRaw.Count > 0
                ? DiscoverDependentServicesForMatched(
                    host,
                    cimScope,
                    matchedRaw.Select(r => r.ServiceName).ToList(),
                    remoteAuthAccount,
                    remotePwdText,
                    cancellationToken)
                : new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

            var sqlServices = sqlDiscoveryTask.GetAwaiter().GetResult();
            var serverLabel = server.DisplayName?.Trim() ?? string.Empty;

            foreach (var raw in matchedRaw)
            {
                var matchedSqlWmi = sqlServices.TryGetValue(raw.ServiceName, out var sqlInfo);
                var looksLikeSql = !matchedSqlWmi && SqlServiceNameClassifier.LooksLikeSqlService(raw.ServiceName);
                var isSql = matchedSqlWmi || looksLikeSql;

                var item = new ServiceItem
                {
                    ServerName = host,
                    ServerLabel = serverLabel,
                    ServerExecutionWave = TargetServer.NormalizeWave(server.ExecutionWave),
                    ServiceName = raw.ServiceName,
                    DisplayName = raw.DisplayName,
                    AccountName = raw.StartName,
                    State = raw.State,
                    StartMode = raw.StartMode,
                    Kind = isSql ? ServiceKind.SqlServerService : ServiceKind.WindowsService,
                    SqlWmiNamespace = matchedSqlWmi ? sqlInfo!.WmiNamespace : null,
                    SqlServiceTypeName = matchedSqlWmi
                        ? sqlInfo!.ServiceTypeName
                        : (looksLikeSql ? SqlServiceNameClassifier.InferSqlTypeName(raw.ServiceName) : null),
                    SqlWmiUnavailable = looksLikeSql,
                    DependentServices = dependentMap.TryGetValue(raw.ServiceName, out var deps)
                        ? deps
                        : new List<string>(),
                    IsGmsaAccount = AccountMatcher.IsGmsaAccount(raw.StartName)
                };

                item.GmsaMigrationHint = looksLikeSql
                    ? "SQL WMI unavailable (update blocked for safety)"
                    : AccountMatcher.GetGmsaMigrationHint(item);

                result.Services.Add(item);
            }

            result.Services = result.Services
                .OrderByDescending(s => s.IsStoppedAutoAlert)
                .ThenByDescending(s => s.Kind == ServiceKind.SqlServerService)
                .ThenBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase)
                .ToList();

            result.Reachable = true;
        }
        catch (UnauthorizedAccessException ex)
        {
            ObserveTaskQuietly(sqlDiscoveryTask);
            AppDiagnostics.Warn(nameof(WmiServiceScanner), $"Access denied scanning '{server.Hostname}'", ex);
            result.Reachable = false;
            result.ErrorMessage = "Access Denied. Use 'Connect As' with a server administrator account or run as Administrator.";
        }
        catch (Exception ex)
        {
            ObserveTaskQuietly(sqlDiscoveryTask);
            AppDiagnostics.Warn(nameof(WmiServiceScanner), $"Failed scanning '{server.Hostname}'", ex);
            result.Reachable = false;
            result.ErrorMessage = FormatFriendlyWmiError(ex);
        }
        finally
        {
            sw.Stop();
            result.DurationMs = sw.ElapsedMilliseconds;
        }

        return result;
    }

    private static ServerScanResult ScanServerStatesOnlyCore(
        TargetServer server,
        string? targetAccount,
        IReadOnlyCollection<string> targetServiceNames,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        var result = new ServerScanResult
        {
            Server = server,
            ScannedAt = DateTime.Now
        };

        var remotePwdText = remoteAuthPassword.IsEmpty ? null : new string(remoteAuthPassword.Span);

        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            var host = server.Hostname.Trim();
            var serverLabel = server.DisplayName?.Trim() ?? string.Empty;
            var cimScope = WmiConnectionFactory.CreateScope(host, @"root\cimv2", remoteAuthAccount, remotePwdText);
            cimScope.Connect();

            var distinctNames = targetServiceNames
                .Where(n => !string.IsNullOrWhiteSpace(n))
                .Select(n => n.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            // Use targeted WQL WHERE filter when checking a small known set of services
            var wql = distinctNames.Count is > 0 and <= 25
                ? "SELECT Name, DisplayName, StartName, State, StartMode FROM Win32_Service WHERE " +
                  string.Join(" OR ", distinctNames.Select(n => $"Name = '{EscapeWql(n)}'"))
                : "SELECT Name, DisplayName, StartName, State, StartMode FROM Win32_Service";

            var nameFilter = distinctNames.Count > 0
                ? new HashSet<string>(distinctNames, StringComparer.OrdinalIgnoreCase)
                : null;

            using var searcher = new ManagementObjectSearcher(
                cimScope,
                new ObjectQuery(wql),
                WmiConnectionFactory.CreateQueryOptions());
            using var results = searcher.Get();

            foreach (ManagementObject mo in results)
            {
                using (mo)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    var serviceName = mo["Name"]?.ToString() ?? string.Empty;
                    var startName = mo["StartName"]?.ToString() ?? string.Empty;

                    if (nameFilter is not null && !nameFilter.Contains(serviceName))
                    {
                        continue;
                    }

                    if (nameFilter is null && !ShouldInclude(startName, targetAccount, scanAllCustomDomainAccounts: false))
                    {
                        continue;
                    }

                    var displayName = mo["DisplayName"]?.ToString() ?? serviceName;
                    var state = mo["State"]?.ToString() ?? "Unknown";
                    var startMode = NormalizeStartMode(mo["StartMode"]?.ToString());

                    result.Services.Add(new ServiceItem
                    {
                        ServerName = host,
                        ServerLabel = serverLabel,
                        ServerExecutionWave = TargetServer.NormalizeWave(server.ExecutionWave),
                        ServiceName = serviceName,
                        DisplayName = displayName,
                        AccountName = startName,
                        State = state,
                        StartMode = startMode,
                        Kind = SqlServiceNameClassifier.LooksLikeSqlService(serviceName)
                            ? ServiceKind.SqlServerService
                            : ServiceKind.WindowsService,
                        IsGmsaAccount = AccountMatcher.IsGmsaAccount(startName)
                    });
                }
            }

            result.Reachable = true;
        }
        catch (UnauthorizedAccessException ex)
        {
            AppDiagnostics.Warn(nameof(WmiServiceScanner), $"Access denied during state-only scan of '{server.Hostname}'", ex);
            result.Reachable = false;
            result.ErrorMessage = "Access Denied. Use 'Connect As' with a server administrator account or run as Administrator.";
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(WmiServiceScanner), $"Failed state-only scan of '{server.Hostname}'", ex);
            result.Reachable = false;
            result.ErrorMessage = FormatFriendlyWmiError(ex);
        }
        finally
        {
            sw.Stop();
            result.DurationMs = sw.ElapsedMilliseconds;
        }

        return result;
    }

    private static bool ShouldInclude(
        string startName,
        string? targetAccount,
        bool scanAllCustomDomainAccounts)
    {
        return scanAllCustomDomainAccounts
            ? AccountMatcher.IsCustomDomainAccount(startName)
            : AccountMatcher.Matches(startName, targetAccount);
    }

    private static Dictionary<string, SqlServiceMetadata> DiscoverSqlServices(
        string host,
        string? remoteAuthAccount,
        string? remoteAuthPassword)
    {
        var map = new Dictionary<string, SqlServiceMetadata>(StringComparer.OrdinalIgnoreCase);

        try
        {
            var sqlRootScope = WmiConnectionFactory.CreateScope(
                host,
                @"root\Microsoft\SqlServer",
                remoteAuthAccount,
                remoteAuthPassword);
            sqlRootScope.Connect();

            var namespaces = new List<(int Version, string Name)>();
            using (var nsSearcher = new ManagementObjectSearcher(
                sqlRootScope,
                new ObjectQuery("SELECT Name FROM __NAMESPACE"),
                WmiConnectionFactory.CreateQueryOptions()))
            using (var nsResults = nsSearcher.Get())
            {
                foreach (ManagementObject ns in nsResults)
                {
                    using (ns)
                    {
                        var name = ns["Name"]?.ToString() ?? string.Empty;
                        var match = SqlNamespaceRegex.Match(name);
                        if (match.Success && int.TryParse(match.Groups[1].Value, out var version))
                        {
                            namespaces.Add((version, name));
                        }
                    }
                }
            }

            foreach (var (_, nsName) in namespaces.OrderByDescending(n => n.Version))
            {
                var fullNamespace = $@"root\Microsoft\SqlServer\{nsName}";
                try
                {
                    var cmScope = WmiConnectionFactory.CreateScope(host, fullNamespace, remoteAuthAccount, remoteAuthPassword);
                    cmScope.Connect();

                    using var sqlSearcher = new ManagementObjectSearcher(
                        cmScope,
                        new ObjectQuery("SELECT ServiceName, SQLServiceType FROM SqlService"),
                        WmiConnectionFactory.CreateQueryOptions());
                    using var sqlResults = sqlSearcher.Get();

                    foreach (ManagementObject sqlObj in sqlResults)
                    {
                        using (sqlObj)
                        {
                            var svcName = sqlObj["ServiceName"]?.ToString();
                            if (string.IsNullOrWhiteSpace(svcName) || map.ContainsKey(svcName))
                            {
                                continue;
                            }

                            var typeCode = sqlObj["SQLServiceType"] is not null
                                ? Convert.ToUInt32(sqlObj["SQLServiceType"])
                                : 0u;

                            map[svcName] = new SqlServiceMetadata(
                                fullNamespace,
                                MapSqlServiceType(typeCode));
                        }
                    }
                }
                catch (Exception ex)
                {
                    AppDiagnostics.Warn(nameof(WmiServiceScanner), $"Skipped SQL WMI namespace '{fullNamespace}' on '{host}'", ex);
                }
            }
        }
        catch (Exception ex)
        {
            // Normal on non-SQL servers; logged at Info/Warn for diagnostics if SQL services exist
            AppDiagnostics.Info(nameof(WmiServiceScanner), $"SQL WMI namespace unavailable on '{host}': {ex.Message}");
        }

        return map;
    }

    private static Dictionary<string, List<string>> DiscoverDependentServicesForMatched(
        string host,
        ManagementScope connectedCimScope,
        List<string> matchedServiceNames,
        string? remoteAuthAccount,
        string? remoteAuthPassword,
        CancellationToken cancellationToken)
    {
        var map = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        if (matchedServiceNames.Count == 0)
        {
            return map;
        }

        if (!WmiConnectionFactory.IsLocalHost(host) &&
            !string.IsNullOrWhiteSpace(remoteAuthAccount) &&
            !string.IsNullOrEmpty(remoteAuthPassword))
        {
            try
            {
                if (matchedServiceNames.Count <= 8)
                {
                    foreach (var svcName in matchedServiceNames)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        var escaped = EscapeWql(svcName);
                        using var searcher = new ManagementObjectSearcher(
                            connectedCimScope,
                            new ObjectQuery($"ASSOCIATORS OF {{Win32_Service.Name='{escaped}'}} WHERE AssocClass=Win32_DependentService Role=Antecedent"),
                            WmiConnectionFactory.CreateQueryOptions());
                        using var results = searcher.Get();

                        var deps = new List<string>();
                        foreach (ManagementObject depSvc in results)
                        {
                            using (depSvc)
                            {
                                var depName = depSvc["Name"]?.ToString();
                                if (!string.IsNullOrWhiteSpace(depName) &&
                                    !deps.Contains(depName, StringComparer.OrdinalIgnoreCase))
                                {
                                    deps.Add(depName);
                                }
                            }
                        }

                        if (deps.Count > 0)
                        {
                            map[svcName] = deps;
                        }
                    }

                    return map;
                }

                var matchedSet = new HashSet<string>(matchedServiceNames, StringComparer.OrdinalIgnoreCase);
                using var allSearcher = new ManagementObjectSearcher(
                    connectedCimScope,
                    new ObjectQuery("SELECT Antecedent, Dependent FROM Win32_DependentService"),
                    WmiConnectionFactory.CreateQueryOptions());
                using var allResults = allSearcher.Get();
                foreach (ManagementObject rel in allResults)
                {
                    using (rel)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        var parentPath = rel["Antecedent"]?.ToString() ?? string.Empty;
                        var parentMatch = WmiServiceNameRegex.Match(parentPath);
                        if (!parentMatch.Success)
                        {
                            continue;
                        }

                        var parentName = parentMatch.Groups[1].Value;
                        if (!matchedSet.Contains(parentName))
                        {
                            continue;
                        }

                        var childPath = rel["Dependent"]?.ToString() ?? string.Empty;
                        var childMatch = WmiServiceNameRegex.Match(childPath);
                        if (!childMatch.Success)
                        {
                            continue;
                        }

                        var childName = childMatch.Groups[1].Value;
                        if (!map.TryGetValue(parentName, out var list))
                        {
                            list = new List<string>();
                            map[parentName] = list;
                        }

                        if (!list.Contains(childName, StringComparer.OrdinalIgnoreCase))
                        {
                            list.Add(childName);
                        }
                    }
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(WmiServiceScanner), $"Failed querying Win32_DependentService on '{host}'", ex);
            }

            return map;
        }

        var isLocal = WmiConnectionFactory.IsLocalHost(host);
        foreach (var svcName in matchedServiceNames)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var sc = isLocal
                    ? new ServiceController(svcName)
                    : new ServiceController(svcName, host);

                var depControllers = sc.DependentServices;
                var deps = new List<string>(depControllers.Length);
                foreach (var dep in depControllers)
                {
                    using (dep)
                    {
                        if (!string.IsNullOrWhiteSpace(dep.ServiceName) &&
                            !deps.Contains(dep.ServiceName, StringComparer.OrdinalIgnoreCase))
                        {
                            deps.Add(dep.ServiceName);
                        }
                    }
                }

                if (deps.Count > 0)
                {
                    map[svcName] = deps;
                }
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(WmiServiceScanner), $"Could not inspect dependents of '{svcName}' on '{host}'", ex);
            }
        }

        return map;
    }

    private static string EscapeWql(string value) =>
        value.Replace(@"\", @"\\").Replace("'", @"\'");

    private static void ObserveTaskQuietly(Task? task)
    {
        if (task is null)
        {
            return;
        }

        _ = task.ContinueWith(
            t => _ = t.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private static string NormalizeStartMode(string? raw) => raw?.Trim() switch
    {
        "Auto" => "Automatic",
        "Manual" => "Manual",
        "Disabled" => "Disabled",
        null or "" => "Unknown",
        var other => other
    };

    private static string MapSqlServiceType(uint code) => code switch
    {
        1 => "SQL Server Engine",
        2 => "SQL Server Agent",
        3 => "SQL Full-Text Search",
        4 => "SQL Server Integration Services (SSIS)",
        5 => "SQL Server Analysis Services (SSAS)",
        6 => "SQL Server Reporting Services (SSRS)",
        7 => "SQL Server Browser",
        8 => "SQL Notification Services",
        9 => "SQL Full-Text Filter Daemon",
        10 => "SQL PolyBase Engine",
        11 => "SQL PolyBase Data Movement",
        12 => "SQL Launchpad",
        _ => "SQL Server Service"
    };

    private static string FormatFriendlyWmiError(Exception ex)
    {
        var msg = ex.Message ?? string.Empty;

        if (msg.Contains("RPC server is unavailable", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("0x800706BA", StringComparison.OrdinalIgnoreCase))
        {
            return "RPC server unavailable — check server/VPN connectivity and Windows Firewall (WMI/RPC TCP 135 + dynamic RPC).";
        }

        if (msg.Contains("Access is denied", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("0x80070005", StringComparison.OrdinalIgnoreCase))
        {
            return "Access Denied — use 'Connect As' with a server administrator account (DOMAIN\\user or email@domain) or run as Administrator.";
        }

        if (msg.Contains("Logon failure", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("unknown user name or bad password", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("0x8007052E", StringComparison.OrdinalIgnoreCase))
        {
            return "Logon failed — verify the 'Connect As' username/email and password for this network.";
        }

        if (msg.Contains("network path was not found", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("0x80070035", StringComparison.OrdinalIgnoreCase))
        {
            return "Host unreachable — verify the IP/hostname and confirm your VPN or LAN connection is active.";
        }

        if (msg.Contains("User credentials cannot be used for local connections", StringComparison.OrdinalIgnoreCase))
        {
            return "Local machine uses your current Windows login automatically; check your server IP/hostname alias.";
        }

        return msg;
    }

    private sealed record SqlServiceMetadata(string WmiNamespace, string ServiceTypeName);
    private sealed record RawServiceRow(string ServiceName, string DisplayName, string StartName, string State, string StartMode);
}
