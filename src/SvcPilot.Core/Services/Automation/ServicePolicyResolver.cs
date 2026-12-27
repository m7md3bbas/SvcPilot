using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

public sealed record ServicePolicyConflictWarning(
    string ServerName,
    string ServiceName,
    string Category,
    string Message);

/// <summary>
/// Resolves effective per-service automation policies (<see cref="ServiceAutomationPolicy.MustRun"/>,
/// <see cref="ServiceAutomationPolicy.PasswordOnly"/>, or <see cref="ServiceAutomationPolicy.Excluded"/>)
/// with smart defaults, local/FQDN host alias matching, fleet-wide wildcard rules, and safety checks
/// for lockout risks and parent/child dependency conflicts.
/// </summary>
public static class ServicePolicyResolver
{
    /// <summary>
    /// Computes the smart default policy when no explicit override matches:
    /// Manual/Disabled services that are currently Stopped default to <see cref="ServiceAutomationPolicy.PasswordOnly"/>;
    /// Automatic services (even if temporarily Stopped!) and any Running service default to <see cref="ServiceAutomationPolicy.MustRun"/>.
    /// </summary>
    public static ServiceAutomationPolicy ComputeSmartDefault(string? startMode, string? state)
    {
        var isRunning = string.Equals(state?.Trim(), "Running", StringComparison.OrdinalIgnoreCase);
        if (isRunning)
        {
            return ServiceAutomationPolicy.MustRun;
        }

        var mode = startMode?.Trim() ?? string.Empty;
        if (mode.Equals("Disabled", StringComparison.OrdinalIgnoreCase) ||
            mode.Equals("Manual", StringComparison.OrdinalIgnoreCase))
        {
            return ServiceAutomationPolicy.PasswordOnly;
        }

        // Automatic (or Auto / Unknown) stays MustRun so a temporarily crashed critical service
        // is never silently downgraded to PasswordOnly and missed by alerting.
        return ServiceAutomationPolicy.MustRun;
    }

    /// <summary>
    /// Finds the explicit configured override (if any) for a service, preferring server-specific rules
    /// over wildcard (<c>"*"</c>) rules.
    /// </summary>
    public static ServiceAutomationPolicy? FindConfiguredOverride(
        string? serverName,
        string? serverLabel,
        string? serviceName,
        IEnumerable<ServicePolicyRule>? rules,
        string? localMachineName = null)
    {
        if (rules is null || string.IsNullOrWhiteSpace(serviceName))
        {
            return null;
        }

        var targetSvc = serviceName.Trim();
        ServiceAutomationPolicy? exactMatch = null;
        ServiceAutomationPolicy? wildcardMatch = null;

        foreach (var rule in rules)
        {
            if (rule is null ||
                rule.Policy == ServiceAutomationPolicy.Auto ||
                string.IsNullOrWhiteSpace(rule.ServiceName))
            {
                continue;
            }

            if (!rule.ServiceName.Trim().Equals(targetSvc, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var pattern = rule.ServerPattern?.Trim() ?? "*";
            if (string.IsNullOrEmpty(pattern) || pattern == "*")
            {
                wildcardMatch = rule.Policy;
            }
            else if (HostsMatch(pattern, serverName, serverLabel, localMachineName))
            {
                exactMatch = rule.Policy;
            }
        }

        return exactMatch ?? wildcardMatch;
    }

    public static ServiceAutomationPolicy ResolveEffectivePolicy(
        ServiceItem service,
        IEnumerable<ServicePolicyRule>? rules,
        string? localMachineName = null)
    {
        var configured = FindConfiguredOverride(
            service.ServerName,
            service.ServerLabel,
            service.ServiceName,
            rules,
            localMachineName);

        return configured ?? ComputeSmartDefault(service.StartMode, service.State);
    }

    public static ServiceAutomationPolicy ResolveEffectivePolicy(
        ServiceJobEntry entry,
        IEnumerable<ServicePolicyRule>? rules,
        string? localMachineName = null)
    {
        var configured = FindConfiguredOverride(
            entry.ServerName,
            entry.ServerLabel,
            entry.ServiceName,
            rules,
            localMachineName);

        return configured ?? ComputeSmartDefault(entry.StartMode, entry.LastState);
    }

    /// <summary>
    /// Compares a policy rule's server pattern against a service's hostname/label while handling
    /// local aliases (<c>localhost</c>, <c>.</c>, <c>127.0.0.1</c>, <c>::1</c>, local machine name)
    /// and short-name vs FQDN equivalents (e.g., <c>EL-CRM</c> == <c>EL-CRM.contoso.local</c>).
    /// </summary>
    public static bool HostsMatch(
        string? pattern,
        string? serverHostname,
        string? serverLabel = null,
        string? localMachineName = null)
    {
        var cleanPattern = pattern?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(cleanPattern) || cleanPattern == "*")
        {
            return true;
        }

        var machine = string.IsNullOrWhiteSpace(localMachineName)
            ? Environment.MachineName
            : localMachineName.Trim();

        var candidates = new List<string>(2);
        if (!string.IsNullOrWhiteSpace(serverHostname))
        {
            candidates.Add(serverHostname.Trim());
        }

        if (!string.IsNullOrWhiteSpace(serverLabel))
        {
            candidates.Add(serverLabel.Trim());
        }

        var patternIsLocal = IsLocalAlias(cleanPattern, machine);
        var patternShort = ExtractShortHostName(cleanPattern);

        foreach (var candidate in candidates)
        {
            if (cleanPattern.Equals(candidate, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (patternIsLocal && IsLocalAlias(candidate, machine))
            {
                return true;
            }

            var candShort = ExtractShortHostName(candidate);
            if (!string.IsNullOrEmpty(patternShort) &&
                !string.IsNullOrEmpty(candShort) &&
                !IsIpAddress(cleanPattern) &&
                !IsIpAddress(candidate) &&
                patternShort.Equals(candShort, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Detects lockout risks and parent/child dependency conflicts introduced by <c>Excluded</c>
    /// policies across a discovered fleet of services sharing a target account.
    /// </summary>
    public static List<ServicePolicyConflictWarning> FindPolicyWarnings(
        IReadOnlyList<ServiceItem> discoveredServices,
        IEnumerable<ServicePolicyRule>? rules,
        string? localMachineName = null)
    {
        var warnings = new List<ServicePolicyConflictWarning>();
        if (discoveredServices.Count == 0)
        {
            return warnings;
        }

        var effectiveByKey = new Dictionary<string, ServiceAutomationPolicy>(StringComparer.OrdinalIgnoreCase);
        foreach (var svc in discoveredServices)
        {
            effectiveByKey[svc.UniqueKey] = ResolveEffectivePolicy(svc, rules, localMachineName);
        }

        // 1. Flag Excluded Automatic services (old password survives reboot -> AD lockout risk)
        foreach (var svc in discoveredServices)
        {
            if (effectiveByKey[svc.UniqueKey] != ServiceAutomationPolicy.Excluded)
            {
                continue;
            }

            var mode = svc.StartMode?.Trim() ?? string.Empty;
            if (mode.Equals("Auto", StringComparison.OrdinalIgnoreCase) ||
                mode.Equals("Automatic", StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add(new ServicePolicyConflictWarning(
                    svc.ServerName,
                    svc.ServiceName,
                    "LockoutRisk",
                    $"Excluded Automatic service '{svc.ServiceName}' on '{svc.ServerName}' still uses '{svc.AccountName}'. " +
                    "It will keep the old password across reboots and can trigger AD lockouts — prefer 'PasswordOnly', disable it, or move it to another account."));
            }
        }

        // 2. Flag Excluded dependents whose MustRun parent shares the same server & account
        foreach (var parent in discoveredServices)
        {
            if (effectiveByKey[parent.UniqueKey] != ServiceAutomationPolicy.MustRun ||
                parent.DependentServices.Count == 0)
            {
                continue;
            }

            foreach (var depName in parent.DependentServices)
            {
                var depKey = ServiceItem.BuildUniqueKey(parent.ServerName, depName);
                if (effectiveByKey.TryGetValue(depKey, out var depPolicy) &&
                    depPolicy == ServiceAutomationPolicy.Excluded)
                {
                    warnings.Add(new ServicePolicyConflictWarning(
                        parent.ServerName,
                        depName,
                        "DependencyConflict",
                        $"Excluded service '{depName}' on '{parent.ServerName}' depends on MustRun service '{parent.ServiceName}' and shares the same AD account. " +
                        "Restarting the parent will stop this dependent and fail with Error 1069 — change it to 'MustRun' or 'PasswordOnly'."));
                }
            }
        }

        return warnings;
    }

    /// <summary>
    /// Adds, updates, or removes (<see cref="ServiceAutomationPolicy.Auto"/>) a rule in <paramref name="rules"/>.
    /// </summary>
    public static void UpsertRule(
        List<ServicePolicyRule> rules,
        string serverPattern,
        string serviceName,
        ServiceAutomationPolicy policy,
        string? note = null,
        string? localMachineName = null)
    {
        var cleanServer = string.IsNullOrWhiteSpace(serverPattern) ? "*" : serverPattern.Trim();
        var cleanSvc = serviceName?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(cleanSvc))
        {
            return;
        }

        var existingIdx = rules.FindIndex(r =>
            r.ServiceName.Equals(cleanSvc, StringComparison.OrdinalIgnoreCase) &&
            (cleanServer == "*"
                ? string.IsNullOrWhiteSpace(r.ServerPattern) || r.ServerPattern.Trim() == "*"
                : !string.IsNullOrWhiteSpace(r.ServerPattern) &&
                  r.ServerPattern.Trim() != "*" &&
                  HostsMatch(r.ServerPattern, cleanServer, null, localMachineName)));

        if (policy == ServiceAutomationPolicy.Auto)
        {
            if (existingIdx >= 0)
            {
                rules.RemoveAt(existingIdx);
            }

            return;
        }

        var updated = new ServicePolicyRule
        {
            ServerPattern = cleanServer,
            ServiceName = cleanSvc,
            Policy = policy,
            Note = string.IsNullOrWhiteSpace(note) ? null : note.Trim()
        };

        if (existingIdx >= 0)
        {
            rules[existingIdx] = updated;
        }
        else
        {
            rules.Add(updated);
        }
    }

    private static bool IsLocalAlias(string value, string localMachineName)
    {
        var v = value.Trim();
        if (v.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            v == "." ||
            v == "127.0.0.1" ||
            v == "::1" ||
            v.Equals("Local Machine", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(localMachineName))
        {
            return false;
        }

        var shortVal = ExtractShortHostName(v);
        var shortMachine = ExtractShortHostName(localMachineName);
        return shortVal.Equals(shortMachine, StringComparison.OrdinalIgnoreCase);
    }

    private static string ExtractShortHostName(string host)
    {
        var trimmed = host.Trim();
        if (IsIpAddress(trimmed))
        {
            return trimmed;
        }

        var dotIdx = trimmed.IndexOf('.');
        return dotIdx > 0 ? trimmed[..dotIdx] : trimmed;
    }

    private static bool IsIpAddress(string value) =>
        System.Net.IPAddress.TryParse(value.Trim(), out _);
}
