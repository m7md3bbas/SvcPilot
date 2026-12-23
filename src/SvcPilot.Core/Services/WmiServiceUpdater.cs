using System.Management;
using System.Runtime.Versioning;
using System.ServiceProcess;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

public enum RestartAction
{
    Skip = 0,
    StartOnly = 1,
    StopAndStart = 2
}

[SupportedOSPlatform("windows")]
public sealed class WmiServiceUpdater : IServiceCredentialUpdater
{
    public static readonly TimeSpan ServiceOperationTimeout = TimeSpan.FromSeconds(120);

    public static (RestartAction Action, string Reason) EvaluateRestartDecision(
        string? liveState,
        string? startMode,
        bool wasStoppedByBatchParent)
    {
        var normalizedMode = startMode?.Trim() ?? string.Empty;
        var normalizedState = liveState?.Trim() ?? string.Empty;

        if (normalizedMode.Equals("Disabled", StringComparison.OrdinalIgnoreCase))
        {
            return (RestartAction.Skip, "Restart skipped: service is Disabled (password updated cleanly).");
        }

        if (normalizedState.Equals("Stopped", StringComparison.OrdinalIgnoreCase))
        {
            if (wasStoppedByBatchParent)
            {
                return (RestartAction.StartOnly, string.Empty);
            }

            var modeLabel = string.IsNullOrWhiteSpace(normalizedMode) ? "Unknown" : normalizedMode;
            return (RestartAction.Skip, $"Restart skipped: service was already Stopped ({modeLabel}; password updated cleanly).");
        }

        return (RestartAction.StopAndStart, string.Empty);
    }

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

    public Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
        ServiceItem service,
        string accountName,
        ReadOnlyMemory<char> password,
        bool restartService,
        ServiceRestartContext? restartContext,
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
                restartContext,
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
        return Task.Run(() => StartServiceCore(service, remoteAuthAccount, pwdText, cancellationToken), cancellationToken);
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
        ServiceRestartContext? restartContext,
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
                service,
                remoteAuthAccount,
                remotePwdText,
                restartContext,
                cancellationToken);
            return (restarted, afterState, $"{updateMsg} {restartMsg}");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (ManagementException mex) when (mex.ErrorCode == ManagementStatus.Timedout)
        {
            AppDiagnostics.Error(nameof(WmiServiceUpdater), $"WMI timeout updating '{service.ServiceName}' on '{service.ServerName}'", mex);
            return (false, service.State, $"WMI timeout connecting to '{service.ServerName}': {mex.Message}");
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
        ServiceItem service,
        string? remoteAuthAccount,
        string? remoteAuthPassword,
        ServiceRestartContext? restartContext,
        CancellationToken cancellationToken)
    {
        if (!WmiConnectionFactory.IsLocalHost(service.ServerName) &&
            !string.IsNullOrWhiteSpace(remoteAuthAccount) &&
            !string.IsNullOrEmpty(remoteAuthPassword))
        {
            return RestartViaAuthenticatedWmi(
                service,
                remoteAuthAccount,
                remoteAuthPassword,
                restartContext,
                cancellationToken);
        }

        var serverName = service.ServerName;
        var serviceName = service.ServiceName;

        try
        {
            using var sc = CreateController(serverName, serviceName);
            sc.Refresh();

            var liveState = sc.Status.ToString();
            var liveStartMode = SafeReadLocalStartMode(sc, service.StartMode);
            var (action, skipReason) = EvaluateRestartDecision(
                liveState,
                liveStartMode,
                restartContext?.WasStoppedByBatchParent == true);

            if (action == RestartAction.Skip)
            {
                return (true, liveState, skipReason);
            }

            var immediateToRestart = new List<string>();
            var deferredDependents = new List<string>();

            if (action == RestartAction.StopAndStart)
            {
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
                    cancellationToken.ThrowIfCancellationRequested();
                    using var depSc = CreateController(serverName, depName);
                    depSc.Refresh();
                    if (depSc.Status != ServiceControllerStatus.Stopped)
                    {
                        depSc.Stop();
                        var (depStopped, depStopErr) = WaitForLocalServiceState(
                            depSc,
                            ServiceControllerStatus.Stopped,
                            ServiceOperationTimeout,
                            cancellationToken);
                        if (!depStopped)
                        {
                            sc.Refresh();
                            return (false, sc.Status.ToString(), $"Failed stopping dependent '{depName}': {depStopErr}");
                        }
                    }

                    if (restartContext?.DeferredDependentServices?.Contains(depName) == true)
                    {
                        deferredDependents.Add(depName);
                        restartContext.OnDeferredDependentStopped?.Invoke(depName);
                    }
                    else
                    {
                        immediateToRestart.Add(depName);
                    }
                }

                sc.Refresh();
                if (sc.Status != ServiceControllerStatus.Stopped)
                {
                    sc.Stop();
                    var (stopped, stopErr) = WaitForLocalServiceState(
                        sc,
                        ServiceControllerStatus.Stopped,
                        ServiceOperationTimeout,
                        cancellationToken);
                    if (!stopped)
                    {
                        sc.Refresh();
                        return (false, sc.Status.ToString(), $"Service stop timed out or failed: {stopErr}");
                    }
                }
            }

            cancellationToken.ThrowIfCancellationRequested();
            sc.Start();
            var (started, startErr) = WaitForLocalServiceState(
                sc,
                ServiceControllerStatus.Running,
                ServiceOperationTimeout,
                cancellationToken);
            if (!started)
            {
                sc.Refresh();
                return (false, sc.Status.ToString(), $"Service start failed: {startErr}");
            }

            var restartedDependents = new List<string>();
            foreach (var depName in immediateToRestart)
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var depSc = CreateController(serverName, depName);
                depSc.Refresh();
                if (depSc.Status != ServiceControllerStatus.Running)
                {
                    depSc.Start();
                    var (depStarted, depStartErr) = WaitForLocalServiceState(
                        depSc,
                        ServiceControllerStatus.Running,
                        ServiceOperationTimeout,
                        cancellationToken);
                    if (!depStarted)
                    {
                        sc.Refresh();
                        return (false, sc.Status.ToString(), $"Target restarted, but dependent '{depName}' failed to restart: {depStartErr}");
                    }

                    restartedDependents.Add(depName);
                }
            }

            sc.Refresh();
            var summaryVerb = action == RestartAction.StartOnly
                ? "Service started cleanly with updated credentials."
                : "Service restarted cleanly.";
            var depSummary = BuildDependentSummary(restartedDependents, deferredDependents);

            return (true, sc.Status.ToString(), $"{summaryVerb}{depSummary}");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Restart failed for '{serviceName}' on '{serverName}'", ex);
            var liveState = QueryLiveState(serverName, serviceName, "Unknown", remoteAuthAccount, remoteAuthPassword);
            return (false, liveState, $"Restart failed: {ex.Message}");
        }
    }

    private static (bool Success, string AfterState, string Message) RestartViaAuthenticatedWmi(
        ServiceItem service,
        string remoteAuthAccount,
        string remoteAuthPassword,
        ServiceRestartContext? restartContext,
        CancellationToken cancellationToken)
    {
        var serverName = service.ServerName;
        var serviceName = service.ServiceName;

        try
        {
            var scope = WmiConnectionFactory.CreateScope(serverName, @"root\cimv2", remoteAuthAccount, remoteAuthPassword);
            scope.Connect();

            var (liveState, liveStartMode) = QueryWmiServiceStateAndStartMode(scope, serviceName, service.State, service.StartMode);
            var (action, skipReason) = EvaluateRestartDecision(
                liveState,
                liveStartMode,
                restartContext?.WasStoppedByBatchParent == true);

            if (action == RestartAction.Skip)
            {
                return (true, liveState, skipReason);
            }

            var immediateToRestart = new List<string>();
            var deferredDependents = new List<string>();

            if (action == RestartAction.StopAndStart)
            {
                // 1. Discover currently running dependent services with a single targeted WQL ASSOCIATORS OF query
                var runningDependents = FindRunningDependentsViaWmi(scope, serviceName);

                // 2. Stop running dependents first and defer restarting any siblings queued later in this batch
                foreach (var depName in runningDependents)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var (depStopped, depErr) = StopSingleServiceViaWmi(scope, depName, cancellationToken);
                    if (!depStopped)
                    {
                        var st = QueryLiveState(serverName, serviceName, "Unknown", remoteAuthAccount, remoteAuthPassword);
                        return (false, st, $"Failed stopping dependent '{depName}': {depErr}");
                    }

                    if (restartContext?.DeferredDependentServices?.Contains(depName) == true)
                    {
                        deferredDependents.Add(depName);
                        restartContext.OnDeferredDependentStopped?.Invoke(depName);
                    }
                    else
                    {
                        immediateToRestart.Add(depName);
                    }
                }

                // 3. Stop target service
                var (stopped, stopErr) = StopSingleServiceViaWmi(scope, serviceName, cancellationToken);
                if (!stopped)
                {
                    var st = QueryLiveState(serverName, serviceName, "Unknown", remoteAuthAccount, remoteAuthPassword);
                    return (false, st, $"Remote WMI StopService failed: {stopErr}");
                }
            }

            // 4. Start target service
            cancellationToken.ThrowIfCancellationRequested();
            var (started, startErr) = StartSingleServiceViaWmi(scope, serviceName, cancellationToken);
            if (!started)
            {
                var st = QueryLiveState(serverName, serviceName, "Stopped", remoteAuthAccount, remoteAuthPassword);
                return (false, st, $"Remote WMI StartService failed: {startErr}");
            }

            // 5. Restart only immediate (non-deferred) previously running dependents
            var restartedDependents = new List<string>();
            foreach (var depName in immediateToRestart)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var (depStarted, depErr) = StartSingleServiceViaWmi(scope, depName, cancellationToken);
                if (!depStarted)
                {
                    var st = QueryLiveState(serverName, serviceName, "Running", remoteAuthAccount, remoteAuthPassword);
                    return (false, st, $"Target restarted, but dependent '{depName}' failed to restart: {depErr}");
                }

                restartedDependents.Add(depName);
            }

            var afterState = QueryLiveState(serverName, serviceName, "Running", remoteAuthAccount, remoteAuthPassword);
            var summaryVerb = action == RestartAction.StartOnly
                ? "Service started cleanly via authenticated remote WMI."
                : "Service restarted cleanly via authenticated remote WMI.";
            var depSummary = BuildDependentSummary(restartedDependents, deferredDependents);

            return (
                afterState.Equals("Running", StringComparison.OrdinalIgnoreCase),
                afterState,
                $"{summaryVerb}{depSummary}");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (ManagementException mex) when (mex.ErrorCode == ManagementStatus.Timedout)
        {
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Remote WMI timeout restarting '{serviceName}' on '{serverName}'", mex);
            return (false, "Unknown", $"WMI timeout connecting to '{serverName}': {mex.Message}");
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
            var escaped = EscapeWql(parentServiceName);
            // Role=Antecedent returns only Win32_Service children that depend on parentServiceName in 1 targeted WMI query.
            using var searcher = new ManagementObjectSearcher(
                scope,
                new ObjectQuery($"ASSOCIATORS OF {{Win32_Service.Name='{escaped}'}} WHERE AssocClass=Win32_DependentService Role=Antecedent"),
                WmiConnectionFactory.CreateQueryOptions());
            using var results = searcher.Get();
            foreach (ManagementObject depSvc in results)
            {
                using (depSvc)
                {
                    var depName = depSvc["Name"]?.ToString();
                    var depState = depSvc["State"]?.ToString() ?? string.Empty;
                    if (!string.IsNullOrWhiteSpace(depName) &&
                        depState.Equals("Running", StringComparison.OrdinalIgnoreCase) &&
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

    private static (bool Success, string Message) StopSingleServiceViaWmi(
        ManagementScope scope,
        string serviceName,
        CancellationToken cancellationToken)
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

                return WaitForWmiServiceState(scope, serviceName, "Stopped", ServiceOperationTimeout, cancellationToken);
            }
        }

        return (false, $"Service '{serviceName}' not found.");
    }

    private static (bool Success, string Message) StartSingleServiceViaWmi(
        ManagementScope scope,
        string serviceName,
        CancellationToken cancellationToken)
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

                return WaitForWmiServiceState(scope, serviceName, "Running", ServiceOperationTimeout, cancellationToken);
            }
        }

        return (false, $"Service '{serviceName}' not found.");
    }

    private static (bool Reached, string Message) WaitForWmiServiceState(
        ManagementScope scope,
        string serviceName,
        string desiredState,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var waitingForRunning = desiredState.Equals("Running", StringComparison.OrdinalIgnoreCase);
        var sawStartPending = false;
        var deadline = DateTime.UtcNow + timeout;

        while (DateTime.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var state = QueryWmiServiceState(scope, serviceName);
            if (state.Equals(desiredState, StringComparison.OrdinalIgnoreCase))
            {
                return (true, $"{desiredState}.");
            }

            if (waitingForRunning)
            {
                if (state.Equals("Start Pending", StringComparison.OrdinalIgnoreCase))
                {
                    sawStartPending = true;
                }
                else if (sawStartPending && state.Equals("Stopped", StringComparison.OrdinalIgnoreCase))
                {
                    return (false, "Service entered Start Pending and immediately reverted to Stopped (check Windows Event Viewer / credentials).");
                }
            }

            if (cancellationToken.WaitHandle.WaitOne(500))
            {
                cancellationToken.ThrowIfCancellationRequested();
            }
        }

        return (false, $"Timed out after {(int)timeout.TotalSeconds}s waiting for service to reach {desiredState} state.");
    }

    private static (bool Reached, string Message) WaitForLocalServiceState(
        ServiceController sc,
        ServiceControllerStatus desiredStatus,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var waitingForRunning = desiredStatus == ServiceControllerStatus.Running;
        var sawStartPending = false;
        var deadline = DateTime.UtcNow + timeout;

        while (DateTime.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            sc.Refresh();
            var status = sc.Status;

            if (status == desiredStatus)
            {
                return (true, $"{desiredStatus}.");
            }

            if (waitingForRunning)
            {
                if (status == ServiceControllerStatus.StartPending)
                {
                    sawStartPending = true;
                }
                else if (sawStartPending && status == ServiceControllerStatus.Stopped)
                {
                    return (false, "Service entered Start Pending and immediately reverted to Stopped (check Windows Event Viewer / credentials).");
                }
            }

            if (cancellationToken.WaitHandle.WaitOne(500))
            {
                cancellationToken.ThrowIfCancellationRequested();
            }
        }

        return (false, $"Timed out after {(int)timeout.TotalSeconds}s waiting for service to reach {desiredStatus} state.");
    }

    private static (string State, string StartMode) QueryWmiServiceStateAndStartMode(
        ManagementScope scope,
        string serviceName,
        string fallbackState,
        string fallbackStartMode)
    {
        var escaped = EscapeWql(serviceName);
        using var searcher = new ManagementObjectSearcher(
            scope,
            new ObjectQuery($"SELECT State, StartMode FROM Win32_Service WHERE Name = '{escaped}'"),
            WmiConnectionFactory.CreateQueryOptions());
        using var results = searcher.Get();
        foreach (ManagementObject obj in results)
        {
            using (obj)
            {
                var state = obj["State"]?.ToString();
                var mode = obj["StartMode"]?.ToString();
                return (
                    string.IsNullOrWhiteSpace(state) ? fallbackState : state,
                    string.IsNullOrWhiteSpace(mode) ? fallbackStartMode : mode);
            }
        }

        return (fallbackState, fallbackStartMode);
    }

    private static string SafeReadLocalStartMode(ServiceController sc, string fallbackStartMode)
    {
        try
        {
            return sc.StartType switch
            {
                ServiceStartMode.Disabled => "Disabled",
                ServiceStartMode.Manual => "Manual",
                ServiceStartMode.Automatic => "Automatic",
                _ => sc.StartType.ToString()
            };
        }
        catch
        {
            return fallbackStartMode;
        }
    }

    private static string BuildDependentSummary(List<string> restartedDependents, List<string> deferredDependents)
    {
        var parts = new List<string>();
        if (restartedDependents.Count > 0)
        {
            parts.Add($"Restarted dependents: {string.Join(", ", restartedDependents)}.");
        }

        if (deferredDependents.Count > 0)
        {
            parts.Add($"Deferred batch-queued dependents: {string.Join(", ", deferredDependents)}.");
        }

        return parts.Count > 0 ? $" {string.Join(" ", parts)}" : string.Empty;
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
        string? remoteAuthPassword,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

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
                var (ok, msg) = StartSingleServiceViaWmi(scope, service.ServiceName, cancellationToken);
                var after = QueryLiveState(service.ServerName, service.ServiceName, service.State, remoteAuthAccount, remoteAuthPassword);
                return (ok, after, ok ? "Service started successfully via authenticated remote WMI." : $"Remote WMI StartService failed: {msg}");
            }
            catch (OperationCanceledException)
            {
                throw;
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
            var (started, waitMsg) = WaitForLocalServiceState(
                sc,
                ServiceControllerStatus.Running,
                ServiceOperationTimeout,
                cancellationToken);
            sc.Refresh();
            return started
                ? (true, sc.Status.ToString(), "Service started successfully.")
                : (false, sc.Status.ToString(), $"Start failed: {waitMsg}");
        }
        catch (OperationCanceledException)
        {
            throw;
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
