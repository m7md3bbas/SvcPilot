using System.Collections.Concurrent;
using System.Diagnostics;
using System.DirectoryServices;
using System.DirectoryServices.AccountManagement;
using System.Management;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

public enum RestartAction
{
    Skip = 0,
    StartOnly = 1,
    StopAndStart = 2
}

[SupportedOSPlatform("windows")]
public sealed class WmiServiceUpdater : IPhaseSplitServiceUpdater
{
    public static readonly TimeSpan ServiceOperationTimeout = TimeSpan.FromSeconds(120);
    public static readonly TimeSpan PendingSettleTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan UpnNormalizationCacheTtl = TimeSpan.FromMinutes(5);
    private const int MaxParallelDependentOps = 4;

    private static readonly ConcurrentDictionary<string, CachedUpnResolution> UpnNormalizationCache =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, ServerWmiScopePool> _serverScopePools =
        new(StringComparer.OrdinalIgnoreCase);

    public IDisposable BeginServerBatchSession(string serverName)
    {
        var key = serverName?.Trim() ?? string.Empty;
        var pool = _serverScopePools.AddOrUpdate(
            key,
            _ => new ServerWmiScopePool(),
            (_, existing) =>
            {
                existing.AddRef();
                return existing;
            });

        return new ServerBatchSessionHandle(this, key, pool);
    }

    public static int ComputeAdaptivePollIntervalMs(TimeSpan elapsed)
    {
        if (elapsed < TimeSpan.FromSeconds(2))
        {
            return 100;
        }

        if (elapsed < TimeSpan.FromSeconds(10))
        {
            return 250;
        }

        return 500;
    }

    public static bool IsPendingState(string? state)
    {
        if (string.IsNullOrWhiteSpace(state))
        {
            return false;
        }

        return state.Contains("Pending", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Traverses running dependent services recursively (with cycle protection) and groups them
    /// into topological stop levels — deepest grandchildren first (index 0) up to direct children
    /// of <paramref name="rootServiceName"/> (last index) — so siblings at the same depth can be
    /// stopped and restarted concurrently while strictly preserving parent/child ordering.
    /// </summary>
    public static List<List<string>> BuildRecursiveDependentStopLevels(
        string rootServiceName,
        Func<string, IEnumerable<string>> getDirectRunningDependents)
    {
        var maxDepthByService = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var discoveryOrder = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var childrenCache = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var pathStack = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { rootServiceName };
        var orderCounter = 0;

        List<string> GetCachedChildren(string parent)
        {
            if (childrenCache.TryGetValue(parent, out var cached))
            {
                return cached;
            }

            var list = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var child in getDirectRunningDependents(parent))
            {
                if (!string.IsNullOrWhiteSpace(child) && seen.Add(child))
                {
                    list.Add(child);
                }
            }

            childrenCache[parent] = list;
            return list;
        }

        void Visit(string current, int depth)
        {
            foreach (var child in GetCachedChildren(current))
            {
                if (pathStack.Contains(child))
                {
                    continue;
                }

                var childDepth = depth + 1;
                if (!discoveryOrder.ContainsKey(child))
                {
                    discoveryOrder[child] = orderCounter++;
                }

                if (maxDepthByService.TryGetValue(child, out var existingDepth) && childDepth <= existingDepth)
                {
                    continue;
                }

                maxDepthByService[child] = childDepth;
                pathStack.Add(child);
                Visit(child, childDepth);
                pathStack.Remove(child);
            }
        }

        Visit(rootServiceName, 0);

        return maxDepthByService
            .GroupBy(kvp => kvp.Value)
            .OrderByDescending(g => g.Key)
            .Select(g => g.OrderBy(kvp => discoveryOrder[kvp.Key]).Select(kvp => kvp.Key).ToList())
            .ToList();
    }

    /// <summary>
    /// Traverses running dependent services recursively (with cycle protection)
    /// so deepest grandchildren are stopped BEFORE their parent dependents.
    /// Reverse the resulting list when starting immediate dependents back up.
    /// </summary>
    public static List<string> BuildRecursiveDependentStopOrder(
        string rootServiceName,
        Func<string, IEnumerable<string>> getDirectRunningDependents)
    {
        var levels = BuildRecursiveDependentStopLevels(rootServiceName, getDirectRunningDependents);
        var stopOrder = new List<string>();
        foreach (var level in levels)
        {
            stopOrder.AddRange(level);
        }

        return stopOrder;
    }

    /// <summary>
    /// Decodes SQL Server WMI <c>SqlService.SetServiceAccount</c> return codes (both plain Win32
    /// codes, Win32-mapped HRESULTs like <c>2147942405</c> / <c>0x80070005</c>, and WBEM WMI
    /// HRESULTs like <c>0x80041008</c>) into human-readable descriptions so
    /// <see cref="ResilienceClassifier"/> accurately detects auth/lockout and invalid-config errors.
    /// </summary>
    public static string DescribeSqlWmiReturnCode(uint code)
    {
        if (code == 0x80041003u)
        {
            return $"WMI Access Denied (code {code} / 0x{code:X8})";
        }

        if (code == 0x80041008u)
        {
            return $"WMI Invalid Parameter (code {code} / 0x{code:X8})";
        }

        // Win32 HRESULTs: 0x8007xxxx -> lower 16 bits hold the Win32 error code
        var win32 = (code & 0xFFFF0000u) == 0x80070000u ? (code & 0x0000FFFFu) : code;

        var desc = win32 switch
        {
            5 => "Access Denied (Win32 5)",
            87 => "Invalid Parameter (Win32 87)",
            1051 => "Dependent Services Running (Win32 1051)",
            1053 => "Service Request Timeout (Win32 1053)",
            1056 => "Service Already Running (Win32 1056)",
            1057 => "Invalid Service Account Name (Win32 1057)",
            1058 => "Service Is Disabled (Win32 1058)",
            1060 => "Service Does Not Exist (Win32 1060)",
            1062 => "Service Not Active (Win32 1062)",
            1069 => "Service Logon Failure (Win32 1069)",
            1326 => "Logon Failure: unknown user name or bad password (Win32 1326)",
            1330 => "Logon Failure: password has expired (Win32 1330)",
            1331 => "Logon Failure: account is disabled (Win32 1331)",
            1722 => "RPC Server Is Unavailable (Win32 1722)",
            1909 => "Account Is Currently Locked Out (Win32 1909)",
            _ => "SQL Server WMI Provider Error"
        };

        return $"{desc} (code {code} / 0x{code:X8})";
    }

    /// <summary>
    /// Normalizes a UPN service account (e.g., <c>user@domain.com</c>) into the down-level
    /// <c>NETBIOS_DOMAIN\sAMAccountName</c> format required by SQL Server WMI
    /// <c>SqlService.SetServiceAccount</c>. Accounts already in <c>DOMAIN\user</c> or built-in
    /// formats are returned unchanged.
    /// </summary>
    public static (string AccountName, bool WasNormalized, string ResolutionNote) NormalizeAccountForSqlWmi(
        string accountName,
        string? remoteAuthAccount = null,
        string? remoteAuthPassword = null,
        string? accountPassword = null)
    {
        var trimmed = accountName?.Trim() ?? string.Empty;
        if (!AccountMatcher.IsUpnFormat(trimmed))
        {
            return (trimmed, false, string.Empty);
        }

        var nowUtc = DateTime.UtcNow;
        if (UpnNormalizationCache.TryGetValue(trimmed, out var cached) &&
            nowUtc - cached.CachedUtc < UpnNormalizationCacheTtl)
        {
            return (cached.AccountName, true, cached.ResolutionNote);
        }

        var resolved = NormalizeAccountForSqlWmi(
            trimmed,
            TryTranslateUpnViaLsa,
            upn => TryResolveUpnViaActiveDirectory(upn, remoteAuthAccount, remoteAuthPassword, accountPassword));

        if (resolved.WasNormalized &&
            !resolved.ResolutionNote.Contains("fallback", StringComparison.OrdinalIgnoreCase))
        {
            UpnNormalizationCache[trimmed] = new CachedUpnResolution(
                resolved.AccountName,
                resolved.ResolutionNote,
                nowUtc);
        }

        return resolved;
    }

    internal static (string AccountName, bool WasNormalized, string ResolutionNote) NormalizeAccountForSqlWmi(
        string accountName,
        Func<string, string?> lsaTranslator,
        Func<string, string?> adResolver)
    {
        var trimmed = accountName?.Trim() ?? string.Empty;
        if (!AccountMatcher.IsUpnFormat(trimmed))
        {
            return (trimmed, false, string.Empty);
        }

        // Tier 1: Windows LSA SID translation (authoritative NetBIOS domain + sAMAccountName on domain-joined hosts)
        var viaLsa = lsaTranslator(trimmed)?.Trim();
        if (AccountMatcher.IsDownLevelFormat(viaLsa))
        {
            return (viaLsa!, true, $"normalized UPN '{trimmed}' -> '{viaLsa}' via Windows LSA");
        }

        // Tier 2: Active Directory lookup (handles non-domain-joined workstations using Connect As over VPN)
        var viaAd = adResolver(trimmed)?.Trim();
        if (AccountMatcher.IsDownLevelFormat(viaAd))
        {
            return (viaAd!, true, $"normalized UPN '{trimmed}' -> '{viaAd}' via Active Directory");
        }

        // Tier 3: Deterministic NetBIOS prefix fallback (user@domain.com -> domain\user)
        var fallback = AccountMatcher.TryBuildFallbackDownLevelAccount(trimmed);
        if (!string.IsNullOrWhiteSpace(fallback))
        {
            return (fallback, true, $"normalized UPN '{trimmed}' -> '{fallback}' via NetBIOS prefix fallback");
        }

        return (trimmed, false, string.Empty);
    }

    /// <summary>
    /// Formats exceptions from WMI / SCM calls so empty <see cref="ManagementException.Message"/>
    /// values (common in SQL Server WMI providers such as ComputerManagement12 when a method fails)
    /// always surface the underlying <see cref="ManagementException.ErrorCode"/>,
    /// <c>__ExtendedStatus</c> description/status code, and HRESULT.
    /// </summary>
    public static string FormatWmiException(Exception ex)
    {
        if (ex is ManagementException mex)
        {
            var description = TryReadWmiErrorPropertyString(mex.ErrorInformation, "Description");
            var statusCode = TryReadWmiErrorPropertyUInt32(mex.ErrorInformation, "StatusCode");
            var paramInfo = TryReadWmiErrorPropertyString(mex.ErrorInformation, "ParameterInfo");
            return FormatManagementErrorDetails(
                mex.Message,
                mex.ErrorCode,
                description,
                statusCode,
                paramInfo,
                mex.HResult);
        }

        if (!string.IsNullOrWhiteSpace(ex.Message))
        {
            return ex.Message.Trim();
        }

        if (!string.IsNullOrWhiteSpace(ex.InnerException?.Message))
        {
            return $"{ex.GetType().Name}: {ex.InnerException.Message.Trim()}";
        }

        return $"{ex.GetType().Name} (0x{unchecked((uint)ex.HResult):X8})";
    }

    internal static string FormatManagementErrorDetails(
        string? message,
        ManagementStatus errorCode,
        string? description,
        uint? statusCode,
        string? parameterInfo,
        int hResult)
    {
        var sb = new StringBuilder();
        var trimmedMsg = message?.Trim() ?? string.Empty;
        var trimmedDesc = description?.Trim() ?? string.Empty;
        var errorCodeName = errorCode.ToString();

        if (!string.IsNullOrWhiteSpace(trimmedMsg))
        {
            sb.Append(trimmedMsg);
        }
        else if (!string.IsNullOrWhiteSpace(trimmedDesc))
        {
            sb.Append(trimmedDesc);
        }
        else
        {
            sb.Append("WMI ").Append(errorCodeName);
        }

        if (!string.IsNullOrWhiteSpace(trimmedDesc) &&
            !sb.ToString().Contains(trimmedDesc, StringComparison.OrdinalIgnoreCase))
        {
            sb.Append(" — ").Append(trimmedDesc);
        }

        if (statusCode.HasValue && statusCode.Value != 0)
        {
            sb.Append(" [").Append(DescribeSqlWmiReturnCode(statusCode.Value)).Append(']');
        }

        var hrHex = $"0x{unchecked((uint)hResult):X8}";
        if (!sb.ToString().Contains(errorCodeName, StringComparison.OrdinalIgnoreCase))
        {
            sb.Append(" (WMI ").Append(errorCodeName).Append(", ").Append(hrHex).Append(')');
        }
        else if (!sb.ToString().Contains(hrHex, StringComparison.OrdinalIgnoreCase))
        {
            sb.Append(" (").Append(hrHex).Append(')');
        }

        if (!string.IsNullOrWhiteSpace(parameterInfo))
        {
            var trimmedParam = parameterInfo.Trim();
            if (!sb.ToString().Contains(trimmedParam, StringComparison.OrdinalIgnoreCase))
            {
                sb.Append(" [Parameter: ").Append(trimmedParam).Append(']');
            }
        }

        return sb.ToString();
    }

    private static string? TryTranslateUpnViaLsa(string upn)
    {
        try
        {
            var ntAccount = new NTAccount(upn);
            var sid = (SecurityIdentifier)ntAccount.Translate(typeof(SecurityIdentifier));
            var translated = ((NTAccount)sid.Translate(typeof(NTAccount))).Value;
            return AccountMatcher.IsDownLevelFormat(translated) ? translated : null;
        }
        catch (Exception ex)
        {
            AppDiagnostics.Info(nameof(WmiServiceUpdater), $"LSA UPN-to-downlevel lookup unavailable for '{upn}': {ex.Message}");
            return null;
        }
    }

    private static string? TryResolveUpnViaActiveDirectory(
        string upn,
        string? remoteAuthAccount,
        string? remoteAuthPassword,
        string? accountPassword)
    {
        var (fqdn, username) = AccountMatcher.ParseAccount(upn);
        if (string.IsNullOrWhiteSpace(fqdn))
        {
            return null;
        }

        var useRemoteCreds = !string.IsNullOrWhiteSpace(remoteAuthAccount) && !string.IsNullOrEmpty(remoteAuthPassword);
        var authUser = useRemoteCreds ? remoteAuthAccount : (!string.IsNullOrEmpty(accountPassword) ? upn : null);
        var authPwd = useRemoteCreds ? remoteAuthPassword : (!string.IsNullOrEmpty(accountPassword) ? accountPassword : null);

        try
        {
            using var context = !string.IsNullOrWhiteSpace(authUser) && !string.IsNullOrEmpty(authPwd)
                ? new PrincipalContext(ContextType.Domain, fqdn, null, ContextOptions.Negotiate, authUser, authPwd)
                : new PrincipalContext(ContextType.Domain, fqdn);

            using var user = UserPrincipal.FindByIdentity(context, IdentityType.UserPrincipalName, upn)
                ?? (!string.IsNullOrWhiteSpace(username)
                    ? UserPrincipal.FindByIdentity(context, IdentityType.SamAccountName, username)
                    : null);

            if (user is null)
            {
                return null;
            }

            if (user.GetUnderlyingObject() is DirectoryEntry entry)
            {
                try
                {
                    using var searcher = new DirectorySearcher(
                        entry,
                        "(objectClass=*)",
                        ["msDS-PrincipalName"],
                        SearchScope.Base);

                    var result = searcher.FindOne();
                    var principalName = result?.Properties["msDS-PrincipalName"] is { Count: > 0 } prop
                        ? prop[0]?.ToString()?.Trim()
                        : null;

                    if (AccountMatcher.IsDownLevelFormat(principalName))
                    {
                        return principalName;
                    }
                }
                catch (Exception ex)
                {
                    AppDiagnostics.Info(nameof(WmiServiceUpdater), $"msDS-PrincipalName lookup failed for '{upn}': {ex.Message}");
                }
            }

            var sam = user.SamAccountName?.Trim();
            var netBios = AccountMatcher.GetNetBiosDomainPrefix(fqdn);
            if (!string.IsNullOrWhiteSpace(sam) && !string.IsNullOrWhiteSpace(netBios))
            {
                return $@"{netBios}\{sam}";
            }
        }
        catch (Exception ex)
        {
            AppDiagnostics.Info(nameof(WmiServiceUpdater), $"Active Directory UPN-to-downlevel lookup unavailable for '{upn}': {ex.Message}");
        }

        return null;
    }

    private static string? TryReadWmiErrorPropertyString(ManagementBaseObject? errorInfo, string propertyName)
    {
        if (errorInfo is null)
        {
            return null;
        }

        try
        {
            return errorInfo[propertyName]?.ToString();
        }
        catch
        {
            return null;
        }
    }

    private static uint? TryReadWmiErrorPropertyUInt32(ManagementBaseObject? errorInfo, string propertyName)
    {
        if (errorInfo is null)
        {
            return null;
        }

        try
        {
            var raw = errorInfo[propertyName];
            if (raw is null)
            {
                return null;
            }

            if (raw is uint u)
            {
                return u;
            }

            if (raw is int i)
            {
                return unchecked((uint)i);
            }

            return Convert.ToUInt32(raw);
        }
        catch
        {
            return null;
        }
    }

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

    public Task<(bool Success, string AfterState, string Message)> RestartServiceOnlyAsync(
        ServiceItem service,
        ServiceRestartContext? restartContext,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        var pwdText = remoteAuthPassword.IsEmpty ? null : new string(remoteAuthPassword.Span);
        return Task.Run(
            () => RestartWithDependencies(service, remoteAuthAccount, pwdText, restartContext, cancellationToken),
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

    private (bool Reachable, string Message) CheckServerReachableCore(
        string serverName,
        string? remoteAuthAccount,
        string? remoteAuthPassword)
    {
        try
        {
            GetOrConnectScope(serverName, @"root\cimv2", remoteAuthAccount, remoteAuthPassword);
            return (true, $"Server '{serverName}' is reachable via WMI.");
        }
        catch (Exception ex)
        {
            InvalidateScope(serverName, @"root\cimv2", remoteAuthAccount);
            var errDetail = FormatWmiException(ex);
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Pre-flight reachability failed for '{serverName}': {errDetail}", ex);
            return (false, $"Server '{serverName}' is unreachable via WMI: {errDetail}");
        }
    }

    private (bool Success, string AfterState, string Message) UpdateServiceCredentialsCore(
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
            InvalidateAllScopesForServer(service.ServerName);
            var errDetail = FormatWmiException(mex);
            AppDiagnostics.Error(nameof(WmiServiceUpdater), $"WMI timeout updating '{service.ServiceName}' on '{service.ServerName}': {errDetail}", mex);
            return (false, service.State, $"WMI timeout connecting to '{service.ServerName}': {errDetail}");
        }
        catch (Exception ex)
        {
            if (ex is ManagementException or System.Runtime.InteropServices.COMException)
            {
                InvalidateAllScopesForServer(service.ServerName);
            }

            var errDetail = FormatWmiException(ex);
            AppDiagnostics.Error(nameof(WmiServiceUpdater), $"Failed updating '{service.ServiceName}' on '{service.ServerName}': {errDetail}", ex);
            var liveState = QueryLiveState(service.ServerName, service.ServiceName, service.State, remoteAuthAccount, remotePwdText);
            return (false, liveState, $"Update failed: {errDetail}");
        }
    }

    private (bool Success, string Message) UpdateViaSqlWmi(
        ServiceItem service,
        string accountName,
        string passwordText,
        string? remoteAuthAccount,
        string? remoteAuthPassword)
    {
        var (effectiveAccount, wasNormalized, normalizationNote) = NormalizeAccountForSqlWmi(
            accountName,
            remoteAuthAccount,
            remoteAuthPassword,
            passwordText);

        if (wasNormalized)
        {
            AppDiagnostics.Info(
                nameof(WmiServiceUpdater),
                $"SQL WMI account normalization for '{service.ServiceName}' on '{service.ServerName}': {normalizationNote}");
        }

        var scope = GetOrConnectScope(
            service.ServerName,
            service.SqlWmiNamespace!,
            remoteAuthAccount,
            remoteAuthPassword);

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
                inParams["ServiceStartName"] = effectiveAccount;
                inParams["ServiceStartPassword"] = passwordText;

                var invokeOptions = new InvokeMethodOptions(null, ServiceOperationTimeout);
                using var outParams = sqlSvc.InvokeMethod("SetServiceAccount", inParams, invokeOptions);
                var returnCode = outParams?["ReturnValue"] is not null
                    ? Convert.ToUInt32(outParams["ReturnValue"])
                    : uint.MaxValue;

                if (returnCode == 0)
                {
                    return wasNormalized
                        ? (true, $"Updated via SQL Server WMI ({service.SqlWmiNamespace}; {normalizationNote}).")
                        : (true, $"Updated via SQL Server WMI ({service.SqlWmiNamespace}).");
                }

                var codeDesc = DescribeSqlWmiReturnCode(returnCode);
                return wasNormalized
                    ? (false, $"SQL Server WMI SetServiceAccount failed for '{effectiveAccount}' ({normalizationNote}): {codeDesc}.")
                    : (false, $"SQL Server WMI SetServiceAccount failed: {codeDesc}.");
            }
        }

        return (false, $"SQL service '{service.ServiceName}' not found in {service.SqlWmiNamespace}.");
    }

    private (bool Success, string Message) UpdateViaWin32ServiceWmi(
        ServiceItem service,
        string accountName,
        string passwordText,
        string? remoteAuthAccount,
        string? remoteAuthPassword)
    {
        var scope = GetOrConnectScope(
            service.ServerName,
            @"root\cimv2",
            remoteAuthAccount,
            remoteAuthPassword);

        using var winSvc = TryBindWin32Service(scope, service.ServiceName);
        if (winSvc is null)
        {
            return (false, $"Windows service '{service.ServiceName}' was not found on {service.ServerName}.");
        }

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

    private (bool Success, string AfterState, string Message) RestartWithDependencies(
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

            // Wait for any in-flight StartPending/StopPending transition (e.g. from SQL WMI SetServiceAccount) to settle
            if (sc.Status is ServiceControllerStatus.StartPending or ServiceControllerStatus.StopPending)
            {
                var target = sc.Status == ServiceControllerStatus.StartPending
                    ? ServiceControllerStatus.Running
                    : ServiceControllerStatus.Stopped;
                WaitForLocalServiceState(sc, target, PendingSettleTimeout, cancellationToken);
                sc.Refresh();
            }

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

            var immediateLevelsToRestart = new List<List<string>>();
            var deferredDependents = new List<string>();

            if (action == RestartAction.StopAndStart)
            {
                var stopLevels = BuildRecursiveDependentStopLevels(
                    serviceName,
                    parent => GetDirectRunningLocalDependents(serverName, parent));

                foreach (var level in stopLevels)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var (levelStopped, failedDep, failedErr) = StopLocalServicesConcurrently(serverName, level, cancellationToken);
                    if (!levelStopped)
                    {
                        sc.Refresh();
                        return (false, sc.Status.ToString(), $"Failed stopping dependent '{failedDep}': {failedErr}");
                    }

                    var immediateInLevel = new List<string>();
                    foreach (var depName in level)
                    {
                        if (restartContext?.DeferredDependentServices?.Contains(depName) == true)
                        {
                            deferredDependents.Add(depName);
                            restartContext.OnDeferredDependentStopped?.Invoke(depName);
                        }
                        else
                        {
                            immediateInLevel.Add(depName);
                        }
                    }

                    if (immediateInLevel.Count > 0)
                    {
                        immediateLevelsToRestart.Add(immediateInLevel);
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
            for (var i = immediateLevelsToRestart.Count - 1; i >= 0; i--)
            {
                var level = immediateLevelsToRestart[i];
                cancellationToken.ThrowIfCancellationRequested();
                var (levelStarted, startedNames, failedDep, failedErr) = StartLocalServicesConcurrently(serverName, level, cancellationToken);
                if (!levelStarted)
                {
                    sc.Refresh();
                    return (false, sc.Status.ToString(), $"Target restarted, but dependent '{failedDep}' failed to restart: {failedErr}");
                }

                restartedDependents.AddRange(startedNames);
            }

            var finalState = restartedDependents.Count > 0
                ? SafeRefreshLocalStatus(sc, "Running")
                : "Running";
            var summaryVerb = action == RestartAction.StartOnly
                ? "Service started cleanly with updated credentials."
                : "Service restarted cleanly.";
            var depSummary = BuildDependentSummary(restartedDependents, deferredDependents);

            return (true, finalState, $"{summaryVerb}{depSummary}");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            var errDetail = FormatWmiException(ex);
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Restart failed for '{serviceName}' on '{serverName}': {errDetail}", ex);
            var liveState = QueryLiveState(serverName, serviceName, "Unknown", remoteAuthAccount, remoteAuthPassword);
            return (false, liveState, $"Restart failed: {errDetail}");
        }
    }

    private (bool Success, string AfterState, string Message) RestartViaAuthenticatedWmi(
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
            var scope = GetOrConnectScope(serverName, @"root\cimv2", remoteAuthAccount, remoteAuthPassword);

            var (liveState, liveStartMode) = QueryWmiServiceStateAndStartMode(scope, serviceName, service.State, service.StartMode);
            if (IsPendingState(liveState))
            {
                var settleTarget = liveState.Contains("Start", StringComparison.OrdinalIgnoreCase)
                    ? "Running"
                    : "Stopped";
                WaitForWmiServiceState(scope, serviceName, settleTarget, PendingSettleTimeout, cancellationToken);
                (liveState, liveStartMode) = QueryWmiServiceStateAndStartMode(scope, serviceName, liveState, liveStartMode);
            }

            var (action, skipReason) = EvaluateRestartDecision(
                liveState,
                liveStartMode,
                restartContext?.WasStoppedByBatchParent == true);

            if (action == RestartAction.Skip)
            {
                return (true, liveState, skipReason);
            }

            var immediateLevelsToRestart = new List<List<string>>();
            var deferredDependents = new List<string>();

            if (action == RestartAction.StopAndStart)
            {
                // 1. Discover running dependent services recursively grouped by depth (grandchildren first)
                var stopLevels = BuildRecursiveDependentStopLevels(
                    serviceName,
                    parent => FindRunningDependentsViaWmi(scope, parent));

                // 2. Stop each level concurrently and defer restarting siblings queued later in this batch
                foreach (var level in stopLevels)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var (levelStopped, failedDep, failedErr) = StopWmiServicesConcurrently(scope, level, cancellationToken);
                    if (!levelStopped)
                    {
                        var st = QueryWmiServiceState(scope, serviceName);
                        return (false, st, $"Failed stopping dependent '{failedDep}': {failedErr}");
                    }

                    var immediateInLevel = new List<string>();
                    foreach (var depName in level)
                    {
                        if (restartContext?.DeferredDependentServices?.Contains(depName) == true)
                        {
                            deferredDependents.Add(depName);
                            restartContext.OnDeferredDependentStopped?.Invoke(depName);
                        }
                        else
                        {
                            immediateInLevel.Add(depName);
                        }
                    }

                    if (immediateInLevel.Count > 0)
                    {
                        immediateLevelsToRestart.Add(immediateInLevel);
                    }
                }

                // 3. Stop target service
                var (stopped, stopErr) = StopSingleServiceViaWmi(scope, serviceName, cancellationToken);
                if (!stopped)
                {
                    var st = QueryWmiServiceState(scope, serviceName);
                    return (false, st, $"Remote WMI StopService failed: {stopErr}");
                }
            }

            // 4. Start target service
            cancellationToken.ThrowIfCancellationRequested();
            var (started, startErr) = StartSingleServiceViaWmi(scope, serviceName, cancellationToken);
            if (!started)
            {
                var st = QueryWmiServiceState(scope, serviceName);
                return (false, st, $"Remote WMI StartService failed: {startErr}");
            }

            // 5. Restart immediate (non-deferred) dependents in reverse depth levels (parents before children)
            var restartedDependents = new List<string>();
            for (var i = immediateLevelsToRestart.Count - 1; i >= 0; i--)
            {
                var level = immediateLevelsToRestart[i];
                cancellationToken.ThrowIfCancellationRequested();
                var (levelStarted, startedNames, failedDep, failedErr) = StartWmiServicesConcurrently(scope, level, cancellationToken);
                if (!levelStarted)
                {
                    var st = QueryWmiServiceState(scope, serviceName);
                    return (false, st, $"Target restarted, but dependent '{failedDep}' failed to restart: {failedErr}");
                }

                restartedDependents.AddRange(startedNames);
            }

            // Avoid opening a fresh ManagementScope for QueryLiveState: StartSingleServiceViaWmi already verified Running!
            var afterState = restartedDependents.Count > 0
                ? QueryWmiServiceState(scope, serviceName)
                : "Running";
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
            InvalidateScope(serverName, @"root\cimv2", remoteAuthAccount);
            var errDetail = FormatWmiException(mex);
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Remote WMI timeout restarting '{serviceName}' on '{serverName}': {errDetail}", mex);
            return (false, "Unknown", $"WMI timeout connecting to '{serverName}': {errDetail}");
        }
        catch (Exception ex)
        {
            if (ex is ManagementException or System.Runtime.InteropServices.COMException)
            {
                InvalidateScope(serverName, @"root\cimv2", remoteAuthAccount);
            }

            var errDetail = FormatWmiException(ex);
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Remote WMI restart failed for '{serviceName}' on '{serverName}': {errDetail}", ex);
            var st = QueryLiveState(serverName, serviceName, "Unknown", remoteAuthAccount, remoteAuthPassword);
            return (false, st, $"Remote restart failed: {errDetail}");
        }
    }

    private static List<string> GetDirectRunningLocalDependents(string serverName, string parentServiceName)
    {
        var running = new List<string>();
        try
        {
            using var parentSc = CreateController(serverName, parentServiceName);
            foreach (var dep in parentSc.DependentServices)
            {
                using (dep)
                {
                    if (dep.Status is ServiceControllerStatus.Running or ServiceControllerStatus.StartPending)
                    {
                        running.Add(dep.ServiceName);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Could not enumerate local dependents for '{parentServiceName}' on '{serverName}'", ex);
        }

        return running;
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
        using var svc = TryBindWin32Service(scope, serviceName);
        if (svc is null)
        {
            return (false, $"Service '{serviceName}' not found.");
        }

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

    private static (bool Success, string Message) StartSingleServiceViaWmi(
        ManagementScope scope,
        string serviceName,
        CancellationToken cancellationToken)
    {
        using var svc = TryBindWin32Service(scope, serviceName);
        if (svc is null)
        {
            return (false, $"Service '{serviceName}' not found.");
        }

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

    private static (bool Reached, string Message) WaitForWmiServiceState(
        ManagementScope scope,
        string serviceName,
        string desiredState,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var waitingForRunning = desiredState.Equals("Running", StringComparison.OrdinalIgnoreCase);
        var sawStartPending = false;
        var sw = Stopwatch.StartNew();
        var path = new ManagementPath($"Win32_Service.Name='{EscapeWql(serviceName)}'");
        var getOptions = new ObjectGetOptions(null, WmiConnectionFactory.DefaultQueryTimeout, useAmendedQualifiers: false);
        using var svcObj = new ManagementObject(scope, path, getOptions);

        while (sw.Elapsed < timeout)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string state;
            try
            {
                svcObj.Get();
                state = svcObj["State"]?.ToString() ?? "Unknown";
            }
            catch (ManagementException mex) when (mex.ErrorCode is ManagementStatus.NotFound or ManagementStatus.InvalidObjectPath)
            {
                state = "Unknown";
            }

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

            var pollMs = ComputeAdaptivePollIntervalMs(sw.Elapsed);
            if (cancellationToken.WaitHandle.WaitOne(pollMs))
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
        var sw = Stopwatch.StartNew();

        while (sw.Elapsed < timeout)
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

            var pollMs = ComputeAdaptivePollIntervalMs(sw.Elapsed);
            if (cancellationToken.WaitHandle.WaitOne(pollMs))
            {
                cancellationToken.ThrowIfCancellationRequested();
            }
        }

        return (false, $"Timed out after {(int)timeout.TotalSeconds}s waiting for service to reach {desiredStatus} state.");
    }

    private static (bool AllStopped, string FailedService, string ErrorMessage) StopLocalServicesConcurrently(
        string serverName,
        List<string> serviceNames,
        CancellationToken cancellationToken)
    {
        if (serviceNames.Count == 1)
        {
            var depName = serviceNames[0];
            using var depSc = CreateController(serverName, depName);
            depSc.Refresh();
            if (depSc.Status == ServiceControllerStatus.Stopped)
            {
                return (true, string.Empty, string.Empty);
            }

            depSc.Stop();
            var (ok, err) = WaitForLocalServiceState(depSc, ServiceControllerStatus.Stopped, ServiceOperationTimeout, cancellationToken);
            return ok ? (true, string.Empty, string.Empty) : (false, depName, err);
        }

        var failure = default((string Service, string Error)?);
        var sync = new object();
        Parallel.ForEach(
            serviceNames,
            new ParallelOptions { MaxDegreeOfParallelism = Math.Min(MaxParallelDependentOps, serviceNames.Count), CancellationToken = cancellationToken },
            (depName, loopState) =>
            {
                if (loopState.ShouldExitCurrentIteration)
                {
                    return;
                }

                using var depSc = CreateController(serverName, depName);
                depSc.Refresh();
                if (depSc.Status == ServiceControllerStatus.Stopped)
                {
                    return;
                }

                depSc.Stop();
                var (ok, err) = WaitForLocalServiceState(depSc, ServiceControllerStatus.Stopped, ServiceOperationTimeout, cancellationToken);
                if (!ok)
                {
                    lock (sync)
                    {
                        failure ??= (depName, err);
                    }

                    loopState.Stop();
                }
            });

        return failure.HasValue
            ? (false, failure.Value.Service, failure.Value.Error)
            : (true, string.Empty, string.Empty);
    }

    private static (bool AllStarted, List<string> StartedNames, string FailedService, string ErrorMessage) StartLocalServicesConcurrently(
        string serverName,
        List<string> serviceNames,
        CancellationToken cancellationToken)
    {
        var started = new List<string>(serviceNames.Count);
        if (serviceNames.Count == 1)
        {
            var depName = serviceNames[0];
            using var depSc = CreateController(serverName, depName);
            depSc.Refresh();
            if (depSc.Status == ServiceControllerStatus.Running)
            {
                return (true, started, string.Empty, string.Empty);
            }

            depSc.Start();
            var (ok, err) = WaitForLocalServiceState(depSc, ServiceControllerStatus.Running, ServiceOperationTimeout, cancellationToken);
            if (!ok)
            {
                return (false, started, depName, err);
            }

            started.Add(depName);
            return (true, started, string.Empty, string.Empty);
        }

        var failure = default((string Service, string Error)?);
        var sync = new object();
        Parallel.ForEach(
            serviceNames,
            new ParallelOptions { MaxDegreeOfParallelism = Math.Min(MaxParallelDependentOps, serviceNames.Count), CancellationToken = cancellationToken },
            (depName, loopState) =>
            {
                if (loopState.ShouldExitCurrentIteration)
                {
                    return;
                }

                using var depSc = CreateController(serverName, depName);
                depSc.Refresh();
                if (depSc.Status == ServiceControllerStatus.Running)
                {
                    return;
                }

                depSc.Start();
                var (ok, err) = WaitForLocalServiceState(depSc, ServiceControllerStatus.Running, ServiceOperationTimeout, cancellationToken);
                lock (sync)
                {
                    if (!ok)
                    {
                        failure ??= (depName, err);
                        loopState.Stop();
                    }
                    else
                    {
                        started.Add(depName);
                    }
                }
            });

        return failure.HasValue
            ? (false, started, failure.Value.Service, failure.Value.Error)
            : (true, started, string.Empty, string.Empty);
    }

    private static (bool AllStopped, string FailedService, string ErrorMessage) StopWmiServicesConcurrently(
        ManagementScope scope,
        List<string> serviceNames,
        CancellationToken cancellationToken)
    {
        if (serviceNames.Count == 1)
        {
            var (ok, err) = StopSingleServiceViaWmi(scope, serviceNames[0], cancellationToken);
            return ok ? (true, string.Empty, string.Empty) : (false, serviceNames[0], err);
        }

        var failure = default((string Service, string Error)?);
        var sync = new object();
        Parallel.ForEach(
            serviceNames,
            new ParallelOptions { MaxDegreeOfParallelism = Math.Min(MaxParallelDependentOps, serviceNames.Count), CancellationToken = cancellationToken },
            (depName, loopState) =>
            {
                if (loopState.ShouldExitCurrentIteration)
                {
                    return;
                }

                var (ok, err) = StopSingleServiceViaWmi(scope, depName, cancellationToken);
                if (!ok)
                {
                    lock (sync)
                    {
                        failure ??= (depName, err);
                    }

                    loopState.Stop();
                }
            });

        return failure.HasValue
            ? (false, failure.Value.Service, failure.Value.Error)
            : (true, string.Empty, string.Empty);
    }

    private static (bool AllStarted, List<string> StartedNames, string FailedService, string ErrorMessage) StartWmiServicesConcurrently(
        ManagementScope scope,
        List<string> serviceNames,
        CancellationToken cancellationToken)
    {
        var started = new List<string>(serviceNames.Count);
        if (serviceNames.Count == 1)
        {
            var (ok, err) = StartSingleServiceViaWmi(scope, serviceNames[0], cancellationToken);
            if (!ok)
            {
                return (false, started, serviceNames[0], err);
            }

            started.Add(serviceNames[0]);
            return (true, started, string.Empty, string.Empty);
        }

        var failure = default((string Service, string Error)?);
        var sync = new object();
        Parallel.ForEach(
            serviceNames,
            new ParallelOptions { MaxDegreeOfParallelism = Math.Min(MaxParallelDependentOps, serviceNames.Count), CancellationToken = cancellationToken },
            (depName, loopState) =>
            {
                if (loopState.ShouldExitCurrentIteration)
                {
                    return;
                }

                var (ok, err) = StartSingleServiceViaWmi(scope, depName, cancellationToken);
                lock (sync)
                {
                    if (!ok)
                    {
                        failure ??= (depName, err);
                        loopState.Stop();
                    }
                    else
                    {
                        started.Add(depName);
                    }
                }
            });

        return failure.HasValue
            ? (false, started, failure.Value.Service, failure.Value.Error)
            : (true, started, string.Empty, string.Empty);
    }

    private static string SafeRefreshLocalStatus(ServiceController sc, string fallback)
    {
        try
        {
            sc.Refresh();
            return sc.Status.ToString();
        }
        catch
        {
            return fallback;
        }
    }

    private static ManagementObject? TryBindWin32Service(ManagementScope scope, string serviceName)
    {
        var path = new ManagementPath($"Win32_Service.Name='{EscapeWql(serviceName)}'");
        var obj = new ManagementObject(
            scope,
            path,
            new ObjectGetOptions(null, WmiConnectionFactory.DefaultQueryTimeout, useAmendedQualifiers: false));
        try
        {
            obj.Get();
            return obj;
        }
        catch (ManagementException mex) when (mex.ErrorCode is ManagementStatus.NotFound or ManagementStatus.InvalidObjectPath)
        {
            obj.Dispose();
            return null;
        }
    }

    private static (string State, string StartMode) QueryWmiServiceStateAndStartMode(
        ManagementScope scope,
        string serviceName,
        string fallbackState,
        string fallbackStartMode)
    {
        using var obj = TryBindWin32Service(scope, serviceName);
        if (obj is null)
        {
            return (fallbackState, fallbackStartMode);
        }

        var state = obj["State"]?.ToString();
        var mode = obj["StartMode"]?.ToString();
        return (
            string.IsNullOrWhiteSpace(state) ? fallbackState : state,
            string.IsNullOrWhiteSpace(mode) ? fallbackStartMode : mode);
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
        using var obj = TryBindWin32Service(scope, serviceName);
        return obj?["State"]?.ToString() ?? "Unknown";
    }

    private (bool Success, string AfterState, string Message) StartServiceCore(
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
                var scope = GetOrConnectScope(service.ServerName, @"root\cimv2", remoteAuthAccount, remoteAuthPassword);
                var (ok, msg) = StartSingleServiceViaWmi(scope, service.ServiceName, cancellationToken);
                var after = ok ? "Running" : QueryWmiServiceState(scope, service.ServiceName);
                return (ok, after, ok ? "Service started successfully via authenticated remote WMI." : $"Remote WMI StartService failed: {msg}");
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                InvalidateScope(service.ServerName, @"root\cimv2", remoteAuthAccount);
                var errDetail = FormatWmiException(ex);
                AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Remote start failed for '{service.ServiceName}' on '{service.ServerName}': {errDetail}", ex);
                var live = QueryLiveState(service.ServerName, service.ServiceName, service.State, remoteAuthAccount, remoteAuthPassword);
                return (false, live, $"Start failed: {errDetail}");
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
            var afterStatus = started ? "Running" : SafeRefreshLocalStatus(sc, service.State);
            return started
                ? (true, afterStatus, "Service started successfully.")
                : (false, afterStatus, $"Start failed: {waitMsg}");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            var errDetail = FormatWmiException(ex);
            AppDiagnostics.Warn(nameof(WmiServiceUpdater), $"Start failed for '{service.ServiceName}' on '{service.ServerName}': {errDetail}", ex);
            var liveState = QueryLiveState(service.ServerName, service.ServiceName, service.State, null, null);
            return (false, liveState, $"Start failed: {errDetail}");
        }
    }

    private ManagementScope GetOrConnectScope(
        string serverName,
        string wmiNamespace,
        string? remoteAuthAccount,
        string? remoteAuthPassword)
    {
        var serverKey = serverName?.Trim() ?? string.Empty;
        if (_serverScopePools.TryGetValue(serverKey, out var pool))
        {
            return pool.GetOrConnect(serverKey, wmiNamespace, remoteAuthAccount, remoteAuthPassword);
        }

        var scope = WmiConnectionFactory.CreateScope(serverKey, wmiNamespace, remoteAuthAccount, remoteAuthPassword);
        scope.Connect();
        return scope;
    }

    private void InvalidateScope(string serverName, string wmiNamespace, string? remoteAuthAccount)
    {
        var serverKey = serverName?.Trim() ?? string.Empty;
        if (_serverScopePools.TryGetValue(serverKey, out var pool))
        {
            pool.Invalidate(wmiNamespace, remoteAuthAccount);
        }
    }

    private void InvalidateAllScopesForServer(string serverName)
    {
        var serverKey = serverName?.Trim() ?? string.Empty;
        if (_serverScopePools.TryGetValue(serverKey, out var pool))
        {
            pool.Clear();
        }
    }

    private void ReleaseServerPool(string serverKey, ServerWmiScopePool pool)
    {
        if (pool.Release())
        {
            _serverScopePools.TryRemove(new KeyValuePair<string, ServerWmiScopePool>(serverKey, pool));
            pool.Clear();
        }
    }

    private static ServiceController CreateController(string serverName, string serviceName)
    {
        return WmiConnectionFactory.IsLocalHost(serverName)
            ? new ServiceController(serviceName)
            : new ServiceController(serviceName, serverName);
    }

    private string QueryLiveState(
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
                var scope = GetOrConnectScope(serverName, @"root\cimv2", remoteAuthAccount, remoteAuthPassword);
                return QueryWmiServiceState(scope, serviceName);
            }
            catch (Exception ex)
            {
                InvalidateScope(serverName, @"root\cimv2", remoteAuthAccount);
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

    private sealed record CachedUpnResolution(string AccountName, string ResolutionNote, DateTime CachedUtc);

    private sealed class ServerBatchSessionHandle : IDisposable
    {
        private readonly WmiServiceUpdater _owner;
        private readonly string _serverKey;
        private readonly ServerWmiScopePool _pool;
        private int _disposed;

        public ServerBatchSessionHandle(WmiServiceUpdater owner, string serverKey, ServerWmiScopePool pool)
        {
            _owner = owner;
            _serverKey = serverKey;
            _pool = pool;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _owner.ReleaseServerPool(_serverKey, _pool);
            }
        }
    }

    private sealed class ServerWmiScopePool
    {
        private readonly object _sync = new();
        private readonly Dictionary<string, ManagementScope> _scopes = new(StringComparer.OrdinalIgnoreCase);
        private int _refCount = 1;

        public void AddRef() => Interlocked.Increment(ref _refCount);
        public bool Release() => Interlocked.Decrement(ref _refCount) <= 0;

        public ManagementScope GetOrConnect(
            string serverName,
            string wmiNamespace,
            string? remoteAuthAccount,
            string? remoteAuthPassword)
        {
            var key = BuildKey(wmiNamespace, remoteAuthAccount);
            lock (_sync)
            {
                if (_scopes.TryGetValue(key, out var existing) && existing.IsConnected)
                {
                    return existing;
                }

                var scope = WmiConnectionFactory.CreateScope(serverName, wmiNamespace, remoteAuthAccount, remoteAuthPassword);
                scope.Connect();
                _scopes[key] = scope;
                return scope;
            }
        }

        public void Invalidate(string wmiNamespace, string? remoteAuthAccount)
        {
            var key = BuildKey(wmiNamespace, remoteAuthAccount);
            lock (_sync)
            {
                _scopes.Remove(key);
            }
        }

        public void Clear()
        {
            lock (_sync)
            {
                _scopes.Clear();
            }
        }

        private static string BuildKey(string wmiNamespace, string? remoteAuthAccount) =>
            $"{wmiNamespace.Trim()}|{remoteAuthAccount?.Trim() ?? string.Empty}";
    }
}
