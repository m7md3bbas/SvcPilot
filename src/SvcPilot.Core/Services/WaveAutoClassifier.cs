using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

public sealed record WaveAutoAssignResult(
    int ServersUpdated,
    int Wave1DbCount,
    int Wave2AppCount,
    int Wave3EdgeCount,
    int UnscannedSkippedCount,
    string Summary);

/// <summary>
/// Automatically classifies scanned servers into ordered execution waves based on the
/// actual Windows and SQL Server services discovered on each host:
/// Wave 1 = Database Engine / Core Infrastructure,
/// Wave 2 = ERP / BI / Reporting / Application Tiers,
/// Wave 3 = Edge / Web / Integration / Custom Worker Services.
/// Servers with no scanned services are left unchanged.
/// </summary>
public static class WaveAutoClassifier
{
    public static int ClassifyServerWave(IEnumerable<ServiceItem> serverServices)
    {
        var list = serverServices.ToList();
        if (list.Count == 0)
        {
            return TargetServer.MinWave;
        }

        // Wave 1 (DB): SQL Server Database Engine / Agent / Core DB services always start first
        if (list.Any(IsDatabaseTierService))
        {
            return 1;
        }

        // Wave 2 (App): ERP (Dynamics AX AOS), BI/Reporting (SSRS, SSIS, SSAS), Management Reporter, middleware
        if (list.Any(IsApplicationTierService))
        {
            return 2;
        }

        // Wave 3 (Edge): IIS web portals, connectors, tax/sync agents, and other worker services
        return 3;
    }

    public static WaveAutoAssignResult AssignWaves(
        IReadOnlyList<TargetServer> servers,
        IReadOnlyList<ServiceItem> discoveredServices)
    {
        var byHost = discoveredServices
            .GroupBy(s => s.ServerName.Trim(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        var updated = 0;
        var w1 = 0;
        var w2 = 0;
        var w3 = 0;
        var skipped = 0;

        foreach (var server in servers)
        {
            if (!byHost.TryGetValue(server.Hostname.Trim(), out var hostServices) || hostServices.Count == 0)
            {
                skipped++;
                continue;
            }

            // Keep test/dev/QA/UAT/staging/lab hosts out of Production Wave 1 so a non-prod host
            // can never trip the Wave 1 DB Dependency Circuit Breaker and block production Wave 2.
            var recommended = IsNonProductionServer(server)
                ? 3
                : ClassifyServerWave(hostServices);
            if (server.ExecutionWave != recommended)
            {
                server.ExecutionWave = recommended;
                updated++;
            }

            switch (recommended)
            {
                case 1: w1++; break;
                case 2: w2++; break;
                default: w3++; break;
            }
        }

        var classifiedTotal = w1 + w2 + w3;
        var summary = classifiedTotal == 0
            ? "Scan your servers first so SvcPilot can detect SQL, ERP, and application roles."
            : $"Auto-assigned waves ({updated} changed): {w1} Wave 1 (DB), {w2} Wave 2 (App), {w3} Wave 3 (Edge)" +
              (skipped > 0 ? $" · {skipped} unscanned skipped." : ".");

        return new WaveAutoAssignResult(updated, w1, w2, w3, skipped, summary);
    }

    /// <summary>
    /// Detects non-production hosts from <see cref="TargetServer.EnvironmentTag"/> or standalone
    /// tokens in hostname / display name (e.g., <c>Test</c>, <c>Dev</c>, <c>UAT</c>, <c>QA</c>, <c>Lab</c>).
    /// </summary>
    public static bool IsNonProductionServer(TargetServer server)
    {
        var env = server.EnvironmentTag?.Trim() ?? string.Empty;
        if (ContainsNonProdToken(env))
        {
            return true;
        }

        return ContainsNonProdToken(server.DisplayName) || ContainsNonProdToken(server.Hostname);
    }

    private static bool ContainsNonProdToken(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var tokens = text.Split([' ', '-', '_', '.', '/', '(', ')', '[', ']'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var token in tokens)
        {
            if (token.Equals("test", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("dev", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("qa", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("uat", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("staging", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("lab", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("sandbox", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsDatabaseTierService(ServiceItem svc)
    {
        var name = svc.ServiceName ?? string.Empty;
        var display = svc.DisplayName ?? string.Empty;

        if (name.Equals("MSSQLSERVER", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("MSSQL$", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("SQLSERVERAGENT", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("SQLAgent$", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("SQLBrowser", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("SQLWriter", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("MSSQLFDLauncher", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("OracleService", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("postgresql", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("MySQL", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var sqlType = svc.SqlServiceTypeName ?? string.Empty;
        return sqlType.Contains("Engine", StringComparison.OrdinalIgnoreCase) ||
               sqlType.Contains("Agent", StringComparison.OrdinalIgnoreCase) ||
               display.Contains("SQL Server (", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsApplicationTierService(ServiceItem svc)
    {
        var name = svc.ServiceName ?? string.Empty;
        var display = svc.DisplayName ?? string.Empty;
        var sqlType = svc.SqlServiceTypeName ?? string.Empty;

        // SQL BI / Reporting / Integration / Analysis Services depend on the DB engine -> Wave 2
        if (svc.Kind == ServiceKind.SqlServerService ||
            name.StartsWith("ReportServer", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("PowerBIReportServer", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("MsDtsServer", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("MSSQLServerOLAPService", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("MSOLAP$", StringComparison.OrdinalIgnoreCase) ||
            sqlType.Contains("Reporting", StringComparison.OrdinalIgnoreCase) ||
            sqlType.Contains("Integration", StringComparison.OrdinalIgnoreCase) ||
            sqlType.Contains("Analysis", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // ERP / Dynamics AX AOS / Management Reporter / Enterprise App Servers
        return name.StartsWith("AOS", StringComparison.OrdinalIgnoreCase) ||
               name.StartsWith("MR2012", StringComparison.OrdinalIgnoreCase) ||
               name.StartsWith("MRProcess", StringComparison.OrdinalIgnoreCase) ||
               name.StartsWith("MRApplication", StringComparison.OrdinalIgnoreCase) ||
               display.Contains("Dynamics AX", StringComparison.OrdinalIgnoreCase) ||
               display.Contains("Object Server", StringComparison.OrdinalIgnoreCase) ||
               display.Contains("Management Reporter", StringComparison.OrdinalIgnoreCase) ||
               display.Contains("Reporting Services", StringComparison.OrdinalIgnoreCase) ||
               display.Contains("Integration Services", StringComparison.OrdinalIgnoreCase) ||
               display.Contains("Analysis Services", StringComparison.OrdinalIgnoreCase) ||
               display.Contains("BizTalk", StringComparison.OrdinalIgnoreCase) ||
               display.Contains("SharePoint", StringComparison.OrdinalIgnoreCase);
    }
}
