using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

public readonly record struct ServiceSummary(
    int Total,
    int Running,
    int SqlServices,
    int StoppedAutoAlerts,
    string? PrimaryDomainAccount);

/// <summary>
/// Pure, single-pass O(N) metrics and filtering engine for service inventories.
/// Avoids repeated LINQ enumerations and allocations when rendering large service lists.
/// </summary>
public static class ServiceMetrics
{
    public static ServiceSummary ComputeSummary(IEnumerable<ServiceItem> items)
    {
        var total = 0;
        var running = 0;
        var sql = 0;
        var stoppedAuto = 0;
        Dictionary<string, int>? accountFrequency = null;

        foreach (var item in items)
        {
            total++;

            if (item.IsRunning)
            {
                running++;
            }

            if (item.Kind == ServiceKind.SqlServerService)
            {
                sql++;
            }

            if (item.IsStoppedAutoAlert)
            {
                stoppedAuto++;
            }

            if (!string.IsNullOrWhiteSpace(item.AccountName) &&
                !item.IsGmsaAccount &&
                AccountMatcher.IsCustomDomainAccount(item.AccountName))
            {
                accountFrequency ??= new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                var key = item.AccountName.Trim();
                accountFrequency[key] = accountFrequency.TryGetValue(key, out var count)
                    ? count + 1
                    : 1;
            }
        }

        string? primaryAccount = null;
        if (accountFrequency is not null)
        {
            var maxCount = -1;
            foreach (var kvp in accountFrequency)
            {
                if (kvp.Value > maxCount)
                {
                    maxCount = kvp.Value;
                    primaryAccount = kvp.Key;
                }
            }
        }

        return new ServiceSummary(total, running, sql, stoppedAuto, primaryAccount);
    }

    public static string[] ParseSearchTerms(string? searchQuery)
    {
        if (string.IsNullOrWhiteSpace(searchQuery))
        {
            return Array.Empty<string>();
        }

        return searchQuery.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    public static bool MatchesFilter(
        ServiceItem item,
        ServiceFilterMode filterMode,
        string? searchQuery,
        string? serverFilter = null) =>
        MatchesFilterWithTerms(item, filterMode, ParseSearchTerms(searchQuery), serverFilter);

    public static bool MatchesFilterWithTerms(
        ServiceItem item,
        ServiceFilterMode filterMode,
        ReadOnlySpan<string> searchTerms,
        string? serverFilter = null)
    {
        if (!string.IsNullOrWhiteSpace(serverFilter) &&
            !item.ServerName.Equals(serverFilter.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (filterMode == ServiceFilterMode.StoppedAlerts && !item.IsStoppedAutoAlert)
        {
            return false;
        }

        if (filterMode == ServiceFilterMode.Sql && item.Kind != ServiceKind.SqlServerService)
        {
            return false;
        }

        if (filterMode == ServiceFilterMode.Running && !item.IsRunning)
        {
            return false;
        }

        if (searchTerms.IsEmpty)
        {
            return true;
        }

        foreach (var term in searchTerms)
        {
            if (MatchesSingleTerm(item, term))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesSingleTerm(ServiceItem item, string q) =>
        item.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase)
        || item.ServiceName.Contains(q, StringComparison.OrdinalIgnoreCase)
        || item.ServerLabel.Contains(q, StringComparison.OrdinalIgnoreCase)
        || item.ServerName.Contains(q, StringComparison.OrdinalIgnoreCase)
        || item.AccountName.Contains(q, StringComparison.OrdinalIgnoreCase)
        || item.ShortKindLabel.Contains(q, StringComparison.OrdinalIgnoreCase)
        || item.State.Contains(q, StringComparison.OrdinalIgnoreCase);
}
