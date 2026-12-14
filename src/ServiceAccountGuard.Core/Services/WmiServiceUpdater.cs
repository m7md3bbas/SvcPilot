using System.Management;
using System.Runtime.Versioning;
using System.ServiceProcess;
using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.Core.Services;

[SupportedOSPlatform("windows")]
public sealed class WmiServiceUpdater : IServiceCredentialUpdater
{
    private static readonly TimeSpan ServiceOperationTimeout = TimeSpan.FromSeconds(60);

    public Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
        ServiceItem service,
        string accountName,
        ReadOnlyMemory<char> password,
        bool restartService,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(
            () => UpdateServiceCredentialsCore(service, accountName, password, restartService, cancellationToken),
            cancellationToken);
    }

    public Task<(bool Success, string AfterState, string Message)> StartServiceAsync(
        ServiceItem service,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() => StartServiceCore(service), cancellationToken);
    }

    private static (bool Success, string AfterState, string Message) UpdateServiceCredentialsCore(
        ServiceItem service,
        string accountName,
        ReadOnlyMemory<char> password,
        bool restartService,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (AccountMatcher.IsGmsaAccount(accountName))
        {
            return (false, service.State, "Skipped: gMSA passwords are managed automatically by Active Directory.");
        }

        try
        {
            var passwordText = new string(password.Span);
            (bool updated, string updateMsg) = service.Kind == ServiceKind.SqlServerService &&
                                               !string.IsNullOrWhiteSpace(service.SqlWmiNamespace)
                ? UpdateViaSqlWmi(service, accountName, passwordText)
                : UpdateViaWin32ServiceWmi(service, accountName, passwordText);

            if (!updated)
            {
                return (false, QueryLiveState(service.ServerName, service.ServiceName, service.State), updateMsg);
            }

            if (!restartService)
            {
                var currentState = QueryLiveState(service.ServerName, service.ServiceName, service.State);
                return (true, currentState, $"{updateMsg} Restart not requested (new password takes effect on next restart).");
            }

            var (restarted, afterState, restartMsg) = RestartWithDependencies(service.ServerName, service.ServiceName);
            return (restarted, afterState, $"{updateMsg} {restartMsg}");
        }
        catch (Exception ex)
        {
            var liveState = QueryLiveState(service.ServerName, service.ServiceName, service.State);
            return (false, liveState, $"Update failed: {ex.Message}");
        }
    }

    private static (bool Success, string Message) UpdateViaSqlWmi(
        ServiceItem service,
        string accountName,
        string passwordText)
    {
        var scope = WmiServiceScanner.CreateScope(service.ServerName, service.SqlWmiNamespace!);
        scope.Connect();

        var escapedName = EscapeWql(service.ServiceName);
        using var searcher = new ManagementObjectSearcher(
            scope,
            new ObjectQuery($"SELECT * FROM SqlService WHERE ServiceName = '{escapedName}'"));
        using var results = searcher.Get();

        foreach (ManagementObject sqlSvc in results)
        {
            using (sqlSvc)
            {
                using var inParams = sqlSvc.GetMethodParameters("SetServiceAccount");
                inParams["ServiceStartName"] = accountName;
                inParams["ServiceStartPassword"] = passwordText;

                using var outParams = sqlSvc.InvokeMethod("SetServiceAccount", inParams, null);
                var returnCode = outParams?["ReturnValue"] is not null
                    ? Convert.ToUInt32(outParams["ReturnValue"])
                    : uint.MaxValue;

                return returnCode == 0
                    ? (true, $"Updated via SQL Server WMI ({service.SqlWmiNamespace}).")
                    : (false, $"SQL Server WMI SetServiceAccount failed with code {returnCode}.");
            }
        }

        return (false, $"SQL service '{service.ServiceName}' not found in {service.SqlWmiNamespace}.");
    }

    private static (bool Success, string Message) UpdateViaWin32ServiceWmi(
        ServiceItem service,
        string accountName,
        string passwordText)
    {
        var scope = WmiServiceScanner.CreateScope(service.ServerName, @"root\cimv2");
        scope.Connect();

        var escapedName = EscapeWql(service.ServiceName);
        using var searcher = new ManagementObjectSearcher(
            scope,
            new ObjectQuery($"SELECT * FROM Win32_Service WHERE Name = '{escapedName}'"));
        using var results = searcher.Get();

        foreach (ManagementObject winSvc in results)
        {
            using (winSvc)
            {
                using var inParams = winSvc.GetMethodParameters("Change");
                inParams["StartName"] = accountName;
                inParams["StartPassword"] = passwordText;

                using var outParams = winSvc.InvokeMethod("Change", inParams, null);
                var returnCode = outParams?["ReturnValue"] is not null
                    ? Convert.ToUInt32(outParams["ReturnValue"])
                    : uint.MaxValue;

                return returnCode == 0
                    ? (true, "Updated via Windows WMI (Win32_Service.Change).")
                    : (false, $"Win32_Service.Change failed: {DescribeWin32ServiceCode(returnCode)} (code {returnCode}).");
            }
        }

        return (false, $"Windows service '{service.ServiceName}' was not found on {service.ServerName}.");
    }

    private static (bool Success, string AfterState, string Message) RestartWithDependencies(
        string serverName,
        string serviceName)
    {
        try
        {
            using var sc = CreateController(serverName, serviceName);
            sc.Refresh();

            var runningDependents = new List<string>();
            foreach (var dep in sc.DependentServices)
            {
                using (dep)
                {
                    if (dep.Status == ServiceControllerStatus.Running)
                    {
                        runningDependents.Add(dep.ServiceName);
                    }
                }
            }

            foreach (var depName in runningDependents)
            {
                using var depSc = CreateController(serverName, depName);
                if (depSc.Status != ServiceControllerStatus.Stopped)
                {
                    depSc.Stop();
                    depSc.WaitForStatus(ServiceControllerStatus.Stopped, ServiceOperationTimeout);
                }
            }

            if (sc.Status != ServiceControllerStatus.Stopped)
            {
                sc.Stop();
                sc.WaitForStatus(ServiceControllerStatus.Stopped, ServiceOperationTimeout);
            }

            sc.Start();
            sc.WaitForStatus(ServiceControllerStatus.Running, ServiceOperationTimeout);

            var restartedDependents = new List<string>();
            foreach (var depName in runningDependents)
            {
                using var depSc = CreateController(serverName, depName);
                if (depSc.Status != ServiceControllerStatus.Running)
                {
                    depSc.Start();
                    depSc.WaitForStatus(ServiceControllerStatus.Running, ServiceOperationTimeout);
                    restartedDependents.Add(depName);
                }
            }

            sc.Refresh();
            var depSummary = restartedDependents.Count > 0
                ? $" Restarted dependents: {string.Join(", ", restartedDependents)}."
                : string.Empty;

            return (true, sc.Status.ToString(), $"Service restarted cleanly.{depSummary}");
        }
        catch (Exception ex)
        {
            var liveState = QueryLiveState(serverName, serviceName, "Unknown");
            return (false, liveState, $"Restart failed: {ex.Message}");
        }
    }

    private static (bool Success, string AfterState, string Message) StartServiceCore(ServiceItem service)
    {
        if (service.StartMode.Equals("Disabled", StringComparison.OrdinalIgnoreCase))
        {
            return (false, service.State, "Refused to start: service is Disabled.");
        }

        try
        {
            using var sc = CreateController(service.ServerName, service.ServiceName);
            sc.Refresh();

            if (sc.Status == ServiceControllerStatus.Running)
            {
                return (true, "Running", "Already running.");
            }

            sc.Start();
            sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(45));
            sc.Refresh();
            return (true, sc.Status.ToString(), "Service started successfully.");
        }
        catch (Exception ex)
        {
            var liveState = QueryLiveState(service.ServerName, service.ServiceName, service.State);
            return (false, liveState, $"Start failed: {ex.Message}");
        }
    }

    private static ServiceController CreateController(string serverName, string serviceName)
    {
        return WmiServiceScanner.IsLocalHost(serverName)
            ? new ServiceController(serviceName)
            : new ServiceController(serviceName, serverName);
    }

    private static string QueryLiveState(string serverName, string serviceName, string fallback)
    {
        try
        {
            using var sc = CreateController(serverName, serviceName);
            sc.Refresh();
            return sc.Status.ToString();
        }
        catch
        {
            return fallback;
        }
    }

    private static string EscapeWql(string value) =>
        value.Replace(@"\", @"\\").Replace("'", @"\'");

    private static string DescribeWin32ServiceCode(uint code) => code switch
    {
        1 => "Not Supported",
        2 => "Access Denied",
        3 => "Dependent Services Running",
        4 => "Invalid Service Control",
        8 => "Unknown Failure",
        9 => "Path Not Found",
        10 => "Service Already Running",
        15 => "Service Logon Failure",
        21 => "Invalid Parameter",
        22 => "Invalid Service Account",
        24 => "Service Already Paused",
        _ => "Windows Service Control Manager Error"
    };
}
