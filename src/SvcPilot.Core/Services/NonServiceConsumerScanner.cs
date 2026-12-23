using System.Management;
using System.Runtime.Versioning;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

public sealed class NonServiceConsumerFinding
{
    public string ServerName { get; init; } = string.Empty;
    public string Kind { get; init; } = string.Empty; // "Scheduled Task" or "IIS App Pool"
    public string Name { get; init; } = string.Empty;
    public string AccountName { get; init; } = string.Empty;
}

public sealed class ServerConsumerScanResult
{
    public string ServerName { get; init; } = string.Empty;
    public List<NonServiceConsumerFinding> Findings { get; init; } = new();
    public List<string> Warnings { get; init; } = new();
}

public interface INonServiceConsumerScanner
{
    Task<ServerConsumerScanResult> ScanServerConsumersAsync(
        TargetServer server,
        string targetAccount,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Read-only WMI scanner that discovers Windows Scheduled Tasks and IIS Application Pools
/// configured to run under a rotating AD account — helping IT spot non-service consumers
/// that could retry the old password and trigger AD account lockouts after rotation.
/// Uses the exact same WMI/RPC + Connect As channel as <see cref="WmiServiceScanner"/>.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WmiNonServiceConsumerScanner : INonServiceConsumerScanner
{
    public Task<ServerConsumerScanResult> ScanServerConsumersAsync(
        TargetServer server,
        string targetAccount,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        var pwdText = remoteAuthPassword.IsEmpty ? null : new string(remoteAuthPassword.Span);
        return Task.Run(
            () => ScanCore(server, targetAccount, remoteAuthAccount, pwdText, cancellationToken),
            cancellationToken);
    }

    private static ServerConsumerScanResult ScanCore(
        TargetServer server,
        string targetAccount,
        string? remoteAuthAccount,
        string? remoteAuthPassword,
        CancellationToken cancellationToken)
    {
        var result = new ServerConsumerScanResult { ServerName = server.Hostname };
        if (string.IsNullOrWhiteSpace(targetAccount))
        {
            return result;
        }

        ScanScheduledTasks(server.Hostname, targetAccount, remoteAuthAccount, remoteAuthPassword, result, cancellationToken);
        ScanIisAppPools(server.Hostname, targetAccount, remoteAuthAccount, remoteAuthPassword, result, cancellationToken);
        return result;
    }

    private static void ScanScheduledTasks(
        string host,
        string targetAccount,
        string? remoteAuthAccount,
        string? remoteAuthPassword,
        ServerConsumerScanResult result,
        CancellationToken cancellationToken)
    {
        try
        {
            var scope = WmiConnectionFactory.CreateScope(
                host,
                @"root\Microsoft\Windows\TaskScheduler",
                remoteAuthAccount,
                remoteAuthPassword);
            scope.Connect();

            using var searcher = new ManagementObjectSearcher(
                scope,
                new ObjectQuery("SELECT TaskName, TaskPath, Principal FROM MSFT_ScheduledTask"),
                WmiConnectionFactory.CreateQueryOptions());
            using var tasks = searcher.Get();

            foreach (ManagementObject task in tasks)
            {
                using (task)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (task["Principal"] is not ManagementBaseObject principal)
                    {
                        continue;
                    }

                    using (principal)
                    {
                        var userId = principal["UserId"]?.ToString();
                        if (string.IsNullOrWhiteSpace(userId) || !AccountMatcher.Matches(userId, targetAccount))
                        {
                            continue;
                        }

                        var path = task["TaskPath"]?.ToString() ?? @"\";
                        var name = task["TaskName"]?.ToString() ?? "(unnamed)";
                        result.Findings.Add(new NonServiceConsumerFinding
                        {
                            ServerName = host,
                            Kind = "Scheduled Task",
                            Name = $"{path}{name}",
                            AccountName = userId.Trim()
                        });
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (ManagementException mex) when (mex.ErrorCode == ManagementStatus.InvalidNamespace)
        {
            // Older OS without TaskScheduler CIM provider
            result.Warnings.Add($"Task Scheduler WMI namespace unavailable on '{host}' (check Task Scheduler manually).");
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(WmiNonServiceConsumerScanner), $"Scheduled Task scan skipped on '{host}'", ex);
            result.Warnings.Add($"Scheduled Task scan skipped on '{host}': {ex.Message}");
        }
    }

    private static void ScanIisAppPools(
        string host,
        string targetAccount,
        string? remoteAuthAccount,
        string? remoteAuthPassword,
        ServerConsumerScanResult result,
        CancellationToken cancellationToken)
    {
        try
        {
            var scope = WmiConnectionFactory.CreateScope(
                host,
                @"root\WebAdministration",
                remoteAuthAccount,
                remoteAuthPassword);
            scope.Connect();

            using var searcher = new ManagementObjectSearcher(
                scope,
                new ObjectQuery("SELECT Name, ProcessModel FROM ApplicationPool"),
                WmiConnectionFactory.CreateQueryOptions());
            using var pools = searcher.Get();

            foreach (ManagementObject pool in pools)
            {
                using (pool)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (pool["ProcessModel"] is not ManagementBaseObject processModel)
                    {
                        continue;
                    }

                    using (processModel)
                    {
                        var userName = processModel["UserName"]?.ToString();
                        if (string.IsNullOrWhiteSpace(userName) || !AccountMatcher.Matches(userName, targetAccount))
                        {
                            continue;
                        }

                        var poolName = pool["Name"]?.ToString() ?? "(unnamed)";
                        result.Findings.Add(new NonServiceConsumerFinding
                        {
                            ServerName = host,
                            Kind = "IIS App Pool",
                            Name = poolName,
                            AccountName = userName.Trim()
                        });
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (ManagementException mex) when (mex.ErrorCode is ManagementStatus.InvalidNamespace or ManagementStatus.InvalidClass)
        {
            // IIS is not installed on this server — completely normal
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(WmiNonServiceConsumerScanner), $"IIS App Pool scan skipped on '{host}'", ex);
            result.Warnings.Add($"IIS App Pool scan skipped on '{host}': {ex.Message}");
        }
    }
}
