using System.Management;
using System.Runtime.Versioning;
using System.ServiceProcess;
using System.Text.RegularExpressions;
using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.Core.Services;

[SupportedOSPlatform("windows")]
public sealed class WmiServiceUpdater : IServiceCredentialUpdater
{
    private static readonly TimeSpan ServiceOperationTimeout = TimeSpan.FromSeconds(60);
    private static readonly Regex WmiServiceNameRegex =
        new(@"Name=""([^""]+)""", RegexOptions.IgnoreCase | RegexOptions.Compiled);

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
            var scope = WmiConnectionFactory.CreateScope(serverName, @"root\cimv2", remoteAuthAccount, remoteAuthPassword);
            scope.Connect();
            return (true, $"Server '{serverName}' is reachable via WMI.");
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Pre-flight reachability failed for '{serverName}'", ex);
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

        // CRITICAL SAFETY GUARD: Never fall back to generic Win32_Service.Change for SQL Server services
        // when SQL Server WMI was unavailable, as doing so can break SQL encryption keys and ACLs.
        if (service.Kind == ServiceKind.SqlServerService && string.IsNullOrWhiteSpace(service.SqlWmiNamespace))
        {
            return (false, service.State,
                "Blocked for safety: SQL Server WMI namespace was unavailable for this SQL service. Update via SQL Server Configuration Manager or repair SQL WMI access instead of generic Win32_Service.");
        }

        var remotePwdText = remoteAuthPassword.IsEmpty ? null : new string(remoteAuthPassword.Span);

        try
        {
            var passwordText = new string(password.Span);
            (bool updated, string updateMsg) = service.Kind == ServiceKind.SqlServerService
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
            AppDiagnostics.Error(nameof(WmiServiceUpdater), $"Failed updating '{service.ServiceName}' on '{service.ServerName}'", ex);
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
        var scope = WmiConnectionFactory.CreateScope(
            service.ServerName,
            service.SqlWmiNamespace!,
            remoteAuthAccount,
            remoteAuthPassword);
        scope.Connect();

        var escapedName = EscapeWql(service.ServiceName);
        using var searcher = new ManagementObjectSearcher(
            scope,
            new ObjectQuery($"SELECT * FROM SqlService WHERE ServiceName = '{escapedName}'"),
            WmiConnectionFactory.CreateQueryOptions());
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
        var scope = WmiConnectionFactory.CreateScope(
            service.ServerName,
            @"root\cimv2",
            remoteAuthAccount,
            remoteAuthPassword);
        scope.Connect();

        var escapedName = EscapeWql(service.ServiceName);
        using var searcher = new ManagementObjectSearcher(
            scope,
            new ObjectQuery($"SELECT * FROM Win32_Service WHERE Name = '{escapedName}'"),
            WmiConnectionFactory.CreateQueryOptions());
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
        if (!WmiConnectionFactory.IsLocalHost(serverName) &&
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
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Restart failed for '{serviceName}' on '{serverName}'", ex);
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
            var scope = WmiConnectionFactory.CreateScope(serverName, @"root\cimv2", remoteAuthAccount, remoteAuthPassword);
            scope.Connect();

            // 1. Discover currently running dependent services over authenticated WMI
            var runningDependents = FindRunningDependentsViaWmi(scope, serviceName);

            // 2. Stop running dependents first
            foreach (var depName in runningDependents)
            {
                var (depStopped, depErr) = StopSingleServiceViaWmi(scope, depName);
                if (!depStopped)
                {
                    var st = QueryLiveState(serverName, serviceName, "Unknown", remoteAuthAccount, remoteAuthPassword);
                    return (false, st, $"Failed stopping dependent '{depName}': {depErr}");
                }
            }

            // 3. Stop target service
            var (stopped, stopErr) = StopSingleServiceViaWmi(scope, serviceName);
            if (!stopped)
            {
                var st = QueryLiveState(serverName, serviceName, "Unknown", remoteAuthAccount, remoteAuthPassword);
                return (false, st, $"Remote WMI StopService failed: {stopErr}");
            }

            // 4. Start target service
            var (started, startErr) = StartSingleServiceViaWmi(scope, serviceName);
            if (!started)
            {
                var st = QueryLiveState(serverName, serviceName, "Stopped", remoteAuthAccount, remoteAuthPassword);
                return (false, st, $"Remote WMI StartService failed: {startErr}");
            }

            // 5. Restart previously running dependents
            var restartedDependents = new List<string>();
            foreach (var depName in runningDependents)
            {
                var (depStarted, depErr) = StartSingleServiceViaWmi(scope, depName);
                if (!depStarted)
                {
                    var st = QueryLiveState(serverName, serviceName, "Running", remoteAuthAccount, remoteAuthPassword);
                    return (false, st, $"Target restarted, but dependent '{depName}' failed to restart: {depErr}");
                }

                restartedDependents.Add(depName);
            }

            var afterState = QueryLiveState(serverName, serviceName, "Running", remoteAuthAccount, remoteAuthPassword);
            var depSummary = restartedDependents.Count > 0
                ? $" Restarted dependents: {string.Join(", ", restartedDependents)}."
                : string.Empty;

            return (
                afterState.Equals("Running", StringComparison.OrdinalIgnoreCase),
                afterState,
                $"Service restarted cleanly via authenticated remote WMI.{depSummary}");
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Remote WMI restart failed for '{serviceName}' on '{serverName}'", ex);
            var st = QueryLiveState(serverName, serviceName, "Unknown", remoteAuthAccount, remoteAuthPassword);
            return (false, st, $"Remote restart failed: {ex.Message}");
        }
    }

    private static List<string> FindRunningDependentsViaWmi(ManagementScope scope, string parentServiceName)
    {
        var running = new List<string>();
        try
        {
            using var searcher = new ManagementObjectSearcher(
                scope,
                new ObjectQuery("SELECT Antecedent, Dependent FROM Win32_DependentService"),
                WmiConnectionFactory.CreateQueryOptions());
            using var results = searcher.Get();
            foreach (ManagementObject rel in results)
            {
                using (rel)
                {
                    var parentMatch = WmiServiceNameRegex.Match(rel["Antecedent"]?.ToString() ?? string.Empty);
                    var childMatch = WmiServiceNameRegex.Match(rel["Dependent"]?.ToString() ?? string.Empty);
                    if (!parentMatch.Success || !childMatch.Success)
                    {
                        continue;
                    }

                    if (!parentMatch.Groups[1].Value.Equals(parentServiceName, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var depName = childMatch.Groups[1].Value;
                    var state = QueryWmiServiceState(scope, depName);
                    if (state.Equals("Running", StringComparison.OrdinalIgnoreCase) &&
                        !running.Contains(depName, StringComparer.OrdinalIgnoreCase))
                    {
                        running.Add(depName);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Could not query running dependents for '{parentServiceName}'", ex);
        }

        return running;
    }

    private static (bool Success, string Message) StopSingleServiceViaWmi(ManagementScope scope, string serviceName)
    {
        var escaped = EscapeWql(serviceName);
        using var searcher = new ManagementObjectSearcher(
            scope,
            new ObjectQuery($"SELECT * FROM Win32_Service WHERE Name = '{escaped}'"),
            WmiConnectionFactory.CreateQueryOptions());
        using var results = searcher.Get();

        foreach (ManagementObject svc in results)
        {
            using (svc)
            {
                var currentState = svc["State"]?.ToString() ?? string.Empty;
                if (currentState.Equals("Stopped", StringComparison.OrdinalIgnoreCase))
                {
                    return (true, "Already stopped.");
                }

                var code = Convert.ToUInt32(svc.InvokeMethod("StopService", null));
                // 0 = Success, 5 = Cannot Accept Control (often already stopping/stopped)
                if (code != 0 && code != 5)
                {
                    return (false, $"{DescribeWin32ServiceCode(code)} (code {code}).");
                }

                var reached = WaitForWmiServiceState(scope, serviceName, "Stopped", ServiceOperationTimeout);
                return reached
                    ? (true, "Stopped.")
                    : (false, "Timed out waiting for service to reach Stopped state.");
            }
        }

        return (false, $"Service '{serviceName}' not found.");
    }

    private static (bool Success, string Message) StartSingleServiceViaWmi(ManagementScope scope, string serviceName)
    {
        var escaped = EscapeWql(serviceName);
        using var searcher = new ManagementObjectSearcher(
            scope,
            new ObjectQuery($"SELECT * FROM Win32_Service WHERE Name = '{escaped}'"),
            WmiConnectionFactory.CreateQueryOptions());
        using var results = searcher.Get();

        foreach (ManagementObject svc in results)
        {
            using (svc)
            {
                var currentState = svc["State"]?.ToString() ?? string.Empty;
                if (currentState.Equals("Running", StringComparison.OrdinalIgnoreCase))
                {
                    return (true, "Already running.");
                }

                var code = Convert.ToUInt32(svc.InvokeMethod("StartService", null));
                // 0 = Success, 10 = Already Running
                if (code != 0 && code != 10)
                {
                    return (false, $"{DescribeWin32ServiceCode(code)} (code {code}).");
                }

                var reached = WaitForWmiServiceState(scope, serviceName, "Running", ServiceOperationTimeout);
                return reached
                    ? (true, "Running.")
                    : (false, "Timed out waiting for service to reach Running state.");
            }
        }

        return (false, $"Service '{serviceName}' not found.");
    }

    private static bool WaitForWmiServiceState(
        ManagementScope scope,
        string serviceName,
        string desiredState,
        TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            var state = QueryWmiServiceState(scope, serviceName);
            if (state.Equals(desiredState, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            Thread.Sleep(500);
        }

        return false;
    }

    private static string QueryWmiServiceState(ManagementScope scope, string serviceName)
    {
        var escaped = EscapeWql(serviceName);
        using var searcher = new ManagementObjectSearcher(
            scope,
            new ObjectQuery($"SELECT State FROM Win32_Service WHERE Name = '{escaped}'"),
            WmiConnectionFactory.CreateQueryOptions());
        using var results = searcher.Get();
        foreach (ManagementObject obj in results)
        {
            using (obj)
            {
                return obj["State"]?.ToString() ?? "Unknown";
            }
        }

        return "Unknown";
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

        if (!WmiConnectionFactory.IsLocalHost(service.ServerName) &&
            !string.IsNullOrWhiteSpace(remoteAuthAccount) &&
            !string.IsNullOrEmpty(remoteAuthPassword))
        {
            try
            {
                var scope = WmiConnectionFactory.CreateScope(service.ServerName, @"root\cimv2", remoteAuthAccount, remoteAuthPassword);
                scope.Connect();
                var (ok, msg) = StartSingleServiceViaWmi(scope, service.ServiceName);
                var after = QueryLiveState(service.ServerName, service.ServiceName, service.State, remoteAuthAccount, remoteAuthPassword);
                return (ok, after, ok ? "Service started successfully via authenticated remote WMI." : $"Remote WMI StartService failed: {msg}");
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Remote start failed for '{service.ServiceName}' on '{service.ServerName}'", ex);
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
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Start failed for '{service.ServiceName}' on '{service.ServerName}'", ex);
            var liveState = QueryLiveState(service.ServerName, service.ServiceName, service.State, null, null);
            return (false, liveState, $"Start failed: {ex.Message}");
        }
    }

    private static ServiceController CreateController(string serverName, string serviceName)
    {
        return WmiConnectionFactory.IsLocalHost(serverName)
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
        if (!WmiConnectionFactory.IsLocalHost(serverName) &&
            !string.IsNullOrWhiteSpace(remoteAuthAccount) &&
            !string.IsNullOrEmpty(remoteAuthPassword))
        {
            try
            {
                var scope = WmiConnectionFactory.CreateScope(serverName, @"root\cimv2", remoteAuthAccount, remoteAuthPassword);
                scope.Connect();
                return QueryWmiServiceState(scope, serviceName);
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"QueryLiveState WMI failed for '{serviceName}' on '{serverName}'", ex);
                return fallback;
            }
        }

        try
        {
            using var sc = CreateController(serverName, serviceName);
            sc.Refresh();
            return sc.Status.ToString();
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"QueryLiveState SCM failed for '{serviceName}' on '{serverName}'", ex);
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
        5 => "Service Cannot Accept Control",
        6 => "Service Not Active",
        7 => "Service Request Timeout",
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
