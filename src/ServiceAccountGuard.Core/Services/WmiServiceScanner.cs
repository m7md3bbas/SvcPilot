using System.Diagnostics;
using System.Management;
using System.Runtime.Versioning;
using System.ServiceProcess;
using System.Text.RegularExpressions;
using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.Core.Services;

[SupportedOSPlatform("windows")]
public sealed class WmiServiceScanner : IServiceScanner
{
    private static readonly Regex SqlNamespaceRegex =
        new(@"^ComputerManagement(\d+)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public Task<ServerScanResult> ScanServerAsync(
        TargetServer server,
        string? targetAccount,
        bool scanAllCustomDomainAccounts,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(
            () => ScanServerCore(server, targetAccount, scanAllCustomDomainAccounts, cancellationToken),
            cancellationToken);
    }

    private static ServerScanResult ScanServerCore(
        TargetServer server,
        string? targetAccount,
        bool scanAllCustomDomainAccounts,
        CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        var result = new ServerScanResult
        {
            Server = server,
            ScannedAt = DateTime.Now
        };

        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            var host = server.Hostname.Trim();
            var sqlServices = DiscoverSqlServices(host);
            var dependentMap = DiscoverDependentServices(host);

            var cimScope = CreateScope(host, @"root\cimv2");
            cimScope.Connect();

            using var searcher = new ManagementObjectSearcher(
                cimScope,
                new ObjectQuery("SELECT Name, DisplayName, StartName, State, StartMode FROM Win32_Service"));

            using var results = searcher.Get();
            foreach (ManagementObject mo in results)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var serviceName = mo["Name"]?.ToString() ?? string.Empty;
                var displayName = mo["DisplayName"]?.ToString() ?? serviceName;
                var startName = mo["StartName"]?.ToString() ?? string.Empty;
                var state = mo["State"]?.ToString() ?? "Unknown";
                var startMode = NormalizeStartMode(mo["StartMode"]?.ToString());

                if (!ShouldInclude(startName, targetAccount, scanAllCustomDomainAccounts))
                {
                    continue;
                }

                var isSql = sqlServices.TryGetValue(serviceName, out var sqlInfo);
                var item = new ServiceItem
                {
                    ServerName = host,
                    ServiceName = serviceName,
                    DisplayName = displayName,
                    AccountName = startName,
                    State = state,
                    StartMode = startMode,
                    Kind = isSql ? ServiceKind.SqlServerService : ServiceKind.WindowsService,
                    SqlWmiNamespace = isSql ? sqlInfo!.WmiNamespace : null,
                    SqlServiceTypeName = isSql ? sqlInfo!.ServiceTypeName : null,
                    DependentServices = dependentMap.TryGetValue(serviceName, out var deps)
                        ? deps
                        : new List<string>(),
                    IsGmsaAccount = AccountMatcher.IsGmsaAccount(startName)
                };

                item.GmsaMigrationHint = AccountMatcher.GetGmsaMigrationHint(item);
                result.Services.Add(item);
            }

            result.Services = result.Services
                .OrderByDescending(s => s.IsStoppedAutoAlert)
                .ThenByDescending(s => s.Kind == ServiceKind.SqlServerService)
                .ThenBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase)
                .ToList();

            result.Reachable = true;
        }
        catch (UnauthorizedAccessException)
        {
            result.Reachable = false;
            result.ErrorMessage = "Access Denied. Run as an administrator with WMI permissions on the target server.";
        }
        catch (Exception ex)
        {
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
        if (scanAllCustomDomainAccounts)
        {
            return AccountMatcher.IsCustomDomainAccount(startName);
        }

        return AccountMatcher.Matches(startName, targetAccount);
    }

    private static Dictionary<string, SqlServiceMetadata> DiscoverSqlServices(string host)
    {
        var map = new Dictionary<string, SqlServiceMetadata>(StringComparer.OrdinalIgnoreCase);

        try
        {
            var sqlRootScope = CreateScope(host, @"root\Microsoft\SqlServer");
            sqlRootScope.Connect();

            var namespaces = new List<(int Version, string Name)>();
            using (var nsSearcher = new ManagementObjectSearcher(
                sqlRootScope,
                new ObjectQuery("SELECT Name FROM __NAMESPACE")))
            using (var nsResults = nsSearcher.Get())
            {
                foreach (ManagementObject ns in nsResults)
                {
                    var name = ns["Name"]?.ToString() ?? string.Empty;
                    var match = SqlNamespaceRegex.Match(name);
                    if (match.Success && int.TryParse(match.Groups[1].Value, out var version))
                    {
                        namespaces.Add((version, name));
                    }
                }
            }

            // Query from highest SQL WMI provider version downward so newest provider wins
            foreach (var (_, nsName) in namespaces.OrderByDescending(n => n.Version))
            {
                var fullNamespace = $@"root\Microsoft\SqlServer\{nsName}";
                try
                {
                    var cmScope = CreateScope(host, fullNamespace);
                    cmScope.Connect();

                    using var sqlSearcher = new ManagementObjectSearcher(
                        cmScope,
                        new ObjectQuery("SELECT ServiceName, SQLServiceType FROM SqlService"));
                    using var sqlResults = sqlSearcher.Get();

                    foreach (ManagementObject sqlObj in sqlResults)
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
                catch
                {
                    // Skip inaccessible/older SQL WMI namespaces and try remaining versions
                }
            }
        }
        catch
        {
            // Server has no SQL Server WMI namespace installed — normal for non-SQL servers
        }

        return map;
    }

    private static Dictionary<string, List<string>> DiscoverDependentServices(string host)
    {
        var map = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

        try
        {
            var controllers = IsLocalHost(host)
                ? ServiceController.GetServices()
                : ServiceController.GetServices(host);

            foreach (var sc in controllers)
            {
                using (sc)
                {
                    try
                    {
                        var deps = sc.DependentServices
                            .Select(d => d.ServiceName)
                            .Distinct(StringComparer.OrdinalIgnoreCase)
                            .ToList();

                        if (deps.Count > 0)
                        {
                            map[sc.ServiceName] = deps;
                        }
                    }
                    catch
                    {
                        // Ignore per-service access issues
                    }
                }
            }
        }
        catch
        {
            // Graceful fallback when SCM RPC enumeration is restricted
        }

        return map;
    }

    internal static ManagementScope CreateScope(
        string host,
        string wmiNamespace,
        string? remoteAuthAccount = null,
        string? remoteAuthPassword = null)
    {
        var path = IsLocalHost(host)
            ? $@"\\.\{wmiNamespace}"
            : $@"\\{host}\{wmiNamespace}";

        if (IsLocalHost(host))
        {
            return new ManagementScope(path);
        }

        var options = new ConnectionOptions
        {
            Impersonation = ImpersonationLevel.Impersonate,
            Authentication = AuthenticationLevel.PacketPrivacy,
            EnablePrivileges = true,
            Timeout = TimeSpan.FromSeconds(15)
        };

        if (!string.IsNullOrWhiteSpace(remoteAuthAccount) && !string.IsNullOrEmpty(remoteAuthPassword))
        {
            options.Username = remoteAuthAccount;
            options.Password = remoteAuthPassword;
        }

        return new ManagementScope(path, options);
    }

    internal static bool IsLocalHost(string host)
    {
        return string.IsNullOrWhiteSpace(host)
            || host.Equals(".", StringComparison.Ordinal)
            || host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || host.Equals("127.0.0.1", StringComparison.Ordinal)
            || host.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase);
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
        if (ex.Message.Contains("RPC server is unavailable", StringComparison.OrdinalIgnoreCase))
        {
            return "RPC server unavailable — check server reachability and Windows Firewall (WMI/RPC TCP 135).";
        }

        if (ex.Message.Contains("Access is denied", StringComparison.OrdinalIgnoreCase))
        {
            return "Access Denied — ensure your current account has Local Admin & Remote WMI rights on this server.";
        }

        return ex.Message;
    }

    private sealed record SqlServiceMetadata(string WmiNamespace, string ServiceTypeName);
}
