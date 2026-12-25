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
                new ObjectQuery("SELECT TaskName, TaskPath, State, Principal FROM MSFT_ScheduledTask"),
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

                        // Skip disabled tasks and interactive-only logon tasks (e.g., OneDrive, User_Feed_Synchronization)
                        // which do not store a password and cannot trigger AD lockouts after rotation.
                        if (!ShouldFlagScheduledTask(principal["LogonType"], task["State"]))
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

    /// <summary>
    /// Returns true only when an enabled Scheduled Task stores credentials that could trigger AD
    /// lockouts after password rotation (<c>LogonType</c> 1 = Password or 6 = InteractiveTokenOrPassword).
    /// Disabled tasks (<c>State</c> 1) and interactive-only tasks (<c>LogonType</c> 3, such as OneDrive
    /// or User_Feed_Synchronization) are ignored. Unknown/missing logon types fail safe (flagged).
    /// </summary>
    public static bool ShouldFlagScheduledTask(object? rawLogonType, object? rawState)
    {
        if (IsDisabledTaskState(rawState))
        {
            return false;
        }

        if (rawLogonType is null)
        {
            return true;
        }

        var text = rawLogonType.ToString()?.Trim();
        if (string.IsNullOrWhiteSpace(text))
        {
            return true;
        }

        if (int.TryParse(text, out var numericType))
        {
            return numericType switch
            {
                1 => true,  // TASK_LOGON_PASSWORD
                6 => true,  // TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD
                0 or 2 or 3 or 4 or 5 => false, // None, S4U, InteractiveToken, Group, ServiceAccount
                _ => true   // Fail safe on unrecognized enum values
            };
        }

        if (text.Equals("Password", StringComparison.OrdinalIgnoreCase) ||
            text.Equals("InteractiveTokenOrPassword", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (text.Equals("None", StringComparison.OrdinalIgnoreCase) ||
            text.Equals("S4U", StringComparison.OrdinalIgnoreCase) ||
            text.Equals("InteractiveToken", StringComparison.OrdinalIgnoreCase) ||
            text.Equals("Group", StringComparison.OrdinalIgnoreCase) ||
            text.Equals("ServiceAccount", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    private static bool IsDisabledTaskState(object? rawState)
    {
        if (rawState is null)
        {
            return false;
        }

        var text = rawState.ToString()?.Trim();
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        return (int.TryParse(text, out var num) && num == 1) ||
               text.Equals("Disabled", StringComparison.OrdinalIgnoreCase);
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
