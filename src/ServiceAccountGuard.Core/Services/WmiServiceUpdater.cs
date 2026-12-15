using System.Management;
using System.Runtime.Versioning;
using System.ServiceProcess;
using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.Core.Services;

[SupportedOSPlatform("windows")]
public sealed class WmiServiceUpdater : IServiceCredentialUpdater
{
    private static readonly TimeSpan ServiceOperationTimeout = TimeSpan.FromSeconds(60);

    public Task<(bool Reachable, string Message)> CheckServerReachableAsync(
        string serverName,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        var pwdText = remoteAuthPassword.IsEmpty ? null : new string(remoteAuthPassword.Span);
        return Task.Run(() => CheckServerReachableCore(serverName, remoteAuthAccount, pwdText), cancellationToken);
    }

    public Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
        ServiceItem service,
        string accountName,
        ReadOnlyMemory<char> password,
        bool restartService,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(
            () => UpdateServiceCredentialsCore(
                service,
                accountName,
                password,
                restartService,
                remoteAuthAccount,
                remoteAuthPassword,
                cancellationToken),
            cancellationToken);
    }

    public Task<(bool Success, string AfterState, string Message)> StartServiceAsync(
        ServiceItem service,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        var pwdText = remoteAuthPassword.IsEmpty ? null : new string(remoteAuthPassword.Span);
        return Task.Run(() => StartServiceCore(service, remoteAuthAccount, pwdText), cancellationToken);
    }

    private static (bool Reachable, string Message) CheckServerReachableCore(
        string serverName,
        string? remoteAuthAccount,
        string? remoteAuthPassword)
    {
        try
        {
            var scope = WmiServiceScanner.CreateScope(serverName, @"root\cimv2", remoteAuthAccount, remoteAuthPassword);
            scope.Connect();
            return (true, $"Server '{serverName}' is reachable via WMI.");
        }
        catch (Exception ex)
        {
            return (false, $"Server '{serverName}' is unreachable via WMI: {ex.Message}");
        }
    }

    private static (bool Success, string AfterState, string Message) UpdateServiceCredentialsCore(
        ServiceItem service,
        string accountName,
        ReadOnlyMemory<char> password,
        bool restartService,
        string? remoteAuthAccount,
        ReadOnlyMemory<char> remoteAuthPassword,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (AccountMatcher.IsGmsaAccount(accountName))
        {
            return (false, service.State, "Skipped: gMSA passwords are managed automatically by Active Directory.");
        }

        var remotePwdText = remoteAuthPassword.IsEmpty ? null : new string(remoteAuthPassword.Span);

        try
        {
            var passwordText = new string(password.Span);
            (bool updated, string updateMsg) = service.Kind == ServiceKind.SqlServerService &&
                                               !string.IsNullOrWhiteSpace(service.SqlWmiNamespace)
                ? UpdateViaSqlWmi(service, accountName, passwordText, remoteAuthAccount, remotePwdText)
                : UpdateViaWin32ServiceWmi(service, accountName, passwordText, remoteAuthAccount, remotePwdText);

            if (!updated)
            {
                return (false, QueryLiveState(service.ServerName, service.ServiceName, service.State, remoteAuthAccount, remotePwdText), updateMsg);
            }

            if (!restartService)
            {
                var currentState = QueryLiveState(service.ServerName, service.ServiceName, service.State, remoteAuthAccount, remotePwdText);
                return (true, currentState, $"{updateMsg} Restart not requested (new password takes effect on next restart).");
            }

            var (restarted, afterState, restartMsg) = RestartWithDependencies(
                service.ServerName,
                service.ServiceName,
                remoteAuthAccount,
                remotePwdText);
            return (restarted, afterState, $"{updateMsg} {restartMsg}");
        }
        catch (Exception ex)
        {
            var liveState = QueryLiveState(service.ServerName, service.ServiceName, service.State, remoteAuthAccount, remotePwdText);
            return (false, liveState, $"Update failed: {ex.Message}");
        }
    }

    private static (bool Success, string Message) UpdateViaSqlWmi(
        ServiceItem service,
        string accountName,
        string passwordText,
        string? remoteAuthAccount,
        string? remoteAuthPassword)
    {
        var scope = WmiServiceScanner.CreateScope(
            service.ServerName,
            service.SqlWmiNamespace!,
            remoteAuthAccount,
            remoteAuthPassword);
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
        string passwordText,
        string? remoteAuthAccount,
        string? remoteAuthPassword)
    {
        var scope = WmiServiceScanner.CreateScope(
            service.ServerName,
            @"root\cimv2",
            remoteAuthAccount,
            remoteAuthPassword);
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
        string serviceName,
        string? remoteAuthAccount,
        string? remoteAuthPassword)
    {
        // When explicit remote credentials are in use (e.g. just rotated our own logged-in AD account),
        // use authenticated WMI StopService/StartService so remote restart works without stale session tickets.
        if (!WmiServiceScanner.IsLocalHost(serverName) &&
            !string.IsNullOrWhiteSpace(remoteAuthAccount) &&
            !string.IsNullOrEmpty(remoteAuthPassword))
        {
            return RestartViaAuthenticatedWmi(serverName, serviceName, remoteAuthAccount, remoteAuthPassword);
        }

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
            var liveState = QueryLiveState(serverName, serviceName, "Unknown", remoteAuthAccount, remoteAuthPassword);
            return (false, liveState, $"Restart failed: {ex.Message}");
        }
    }

    private static (bool Success, string AfterState, string Message) RestartViaAuthenticatedWmi(
        string serverName,
        string serviceName,
        string remoteAuthAccount,
        string remoteAuthPassword)
    {
        try
        {
            var scope = WmiServiceScanner.CreateScope(serverName, @"root\cimv2", remoteAuthAccount, remoteAuthPassword);
            scope.Connect();

            var escaped = EscapeWql(serviceName);
            using var searcher = new ManagementObjectSearcher(
                scope,
                new ObjectQuery($"SELECT * FROM Win32_Service WHERE Name = '{escaped}'"));
            using var results = searcher.Get();

            foreach (ManagementObject svc in results)
            {
                using (svc)
                {
                    var currentState = svc["State"]?.ToString() ?? string.Empty;
                    if (!currentState.Equals("Stopped", StringComparison.OrdinalIgnoreCase))
                    {
                        svc.InvokeMethod("StopService", null);
                        WaitForWmiServiceState(scope, serviceName, "Stopped", ServiceOperationTimeout);
                    }

                    var startCode = Convert.ToUInt32(svc.InvokeMethod("StartService", null));
                    if (startCode != 0 && startCode != 10)
                    {
                        var st = QueryLiveState(serverName, serviceName, "Unknown", remoteAuthAccount, remoteAuthPassword);
                        return (false, st, $"Remote WMI StartService failed: {DescribeWin32ServiceCode(startCode)} (code {startCode}).");
                    }

                    WaitForWmiServiceState(scope, serviceName, "Running", ServiceOperationTimeout);
                    var afterState = QueryLiveState(serverName, serviceName, "Running", remoteAuthAccount, remoteAuthPassword);
                    return (afterState.Equals("Running", StringComparison.OrdinalIgnoreCase), afterState, "Service restarted cleanly via authenticated remote WMI.");
                }
            }

            return (false, "Unknown", $"Service '{serviceName}' not found on '{serverName}'.");
        }
        catch (Exception ex)
        {
            var st = QueryLiveState(serverName, serviceName, "Unknown", remoteAuthAccount, remoteAuthPassword);
            return (false, st, $"Remote restart failed: {ex.Message}");
        }
    }

    private static void WaitForWmiServiceState(ManagementScope scope, string serviceName, string desiredState, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        var escaped = EscapeWql(serviceName);

        while (DateTime.UtcNow < deadline)
        {
            using var searcher = new ManagementObjectSearcher(
                scope,
                new ObjectQuery($"SELECT State FROM Win32_Service WHERE Name = '{escaped}'"));
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    var state = obj["State"]?.ToString() ?? string.Empty;
                    if (state.Equals(desiredState, StringComparison.OrdinalIgnoreCase))
                    {
                        return;
                    }
                }
            }

            Thread.Sleep(500);
        }
    }

    private static (bool Success, string AfterState, string Message) StartServiceCore(
        ServiceItem service,
        string? remoteAuthAccount,
        string? remoteAuthPassword)
    {
        if (service.StartMode.Equals("Disabled", StringComparison.OrdinalIgnoreCase))
        {
            return (false, service.State, "Refused to start: service is Disabled.");
        }

        if (!WmiServiceScanner.IsLocalHost(service.ServerName) &&
            !string.IsNullOrWhiteSpace(remoteAuthAccount) &&
            !string.IsNullOrEmpty(remoteAuthPassword))
        {
            try
            {
                var scope = WmiServiceScanner.CreateScope(service.ServerName, @"root\cimv2", remoteAuthAccount, remoteAuthPassword);
                scope.Connect();
                var escaped = EscapeWql(service.ServiceName);
                using var searcher = new ManagementObjectSearcher(
                    scope,
                    new ObjectQuery($"SELECT * FROM Win32_Service WHERE Name = '{escaped}'"));
                using var results = searcher.Get();
                foreach (ManagementObject svc in results)
                {
                    using (svc)
                    {
                        var state = svc["State"]?.ToString() ?? string.Empty;
                        if (state.Equals("Running", StringComparison.OrdinalIgnoreCase))
                        {
                            return (true, "Running", "Already running.");
                        }

                        var code = Convert.ToUInt32(svc.InvokeMethod("StartService", null));
                        if (code != 0 && code != 10)
                        {
                            var live = QueryLiveState(service.ServerName, service.ServiceName, service.State, remoteAuthAccount, remoteAuthPassword);
                            return (false, live, $"Remote WMI StartService failed: {DescribeWin32ServiceCode(code)} (code {code}).");
                        }

                        WaitForWmiServiceState(scope, service.ServiceName, "Running", TimeSpan.FromSeconds(45));
                        var after = QueryLiveState(service.ServerName, service.ServiceName, "Running", remoteAuthAccount, remoteAuthPassword);
                        return (after.Equals("Running", StringComparison.OrdinalIgnoreCase), after, "Service started successfully via authenticated remote WMI.");
                    }
                }

                return (false, service.State, $"Service '{service.ServiceName}' not found on '{service.ServerName}'.");
            }
            catch (Exception ex)
            {
                var live = QueryLiveState(service.ServerName, service.ServiceName, service.State, remoteAuthAccount, remoteAuthPassword);
                return (false, live, $"Start failed: {ex.Message}");
            }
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
            var liveState = QueryLiveState(service.ServerName, service.ServiceName, service.State, null, null);
            return (false, liveState, $"Start failed: {ex.Message}");
        }
    }

    private static ServiceController CreateController(string serverName, string serviceName)
    {
        return WmiServiceScanner.IsLocalHost(serverName)
            ? new ServiceController(serviceName)
            : new ServiceController(serviceName, serverName);
    }

    private static string QueryLiveState(
        string serverName,
        string serviceName,
        string fallback,
        string? remoteAuthAccount,
        string? remoteAuthPassword)
    {
        if (!WmiServiceScanner.IsLocalHost(serverName) &&
            !string.IsNullOrWhiteSpace(remoteAuthAccount) &&
            !string.IsNullOrEmpty(remoteAuthPassword))
        {
            try
            {
                var scope = WmiServiceScanner.CreateScope(serverName, @"root\cimv2", remoteAuthAccount, remoteAuthPassword);
                scope.Connect();
                var escaped = EscapeWql(serviceName);
                using var searcher = new ManagementObjectSearcher(
                    scope,
                    new ObjectQuery($"SELECT State FROM Win32_Service WHERE Name = '{escaped}'"));
                using var results = searcher.Get();
                foreach (ManagementObject obj in results)
                {
                    using (obj)
                    {
                        return obj["State"]?.ToString() ?? fallback;
                    }
                }
            }
            catch
            {
                return fallback;
            }
        }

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
