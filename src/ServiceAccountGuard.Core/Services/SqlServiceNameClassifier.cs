namespace ServiceAccountGuard.Core.Services;

/// <summary>
/// Safety-net classifier for SQL Server Windows service names. Ensures SQL services are
/// never silently treated as plain Windows services if the SQL Server WMI namespace is
/// temporarily inaccessible.
/// </summary>
public static class SqlServiceNameClassifier
{
    public static bool LooksLikeSqlService(string? serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName))
        {
            return false;
        }

        var name = serviceName.Trim();
        return name.Equals("MSSQLSERVER", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("MSSQL$", StringComparison.OrdinalIgnoreCase)
            || name.Equals("SQLSERVERAGENT", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("SQLAgent$", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("MsDtsServer", StringComparison.OrdinalIgnoreCase)
            || name.Equals("ReportServer", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("ReportServer$", StringComparison.OrdinalIgnoreCase)
            || name.Equals("PowerBIReportServer", StringComparison.OrdinalIgnoreCase)
            || name.Equals("MSSQLServerOLAPService", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("MSOLAP$", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("MSSQLFDLauncher", StringComparison.OrdinalIgnoreCase)
            || name.Equals("SQLBrowser", StringComparison.OrdinalIgnoreCase);
    }

    public static string InferSqlTypeName(string serviceName)
    {
        var name = serviceName.Trim();
        if (name.Equals("SQLSERVERAGENT", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("SQLAgent$", StringComparison.OrdinalIgnoreCase))
        {
            return "SQL Server Agent";
        }

        if (name.StartsWith("MsDtsServer", StringComparison.OrdinalIgnoreCase))
        {
            return "SQL Server Integration Services (SSIS)";
        }

        if (name.StartsWith("ReportServer", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("PowerBIReportServer", StringComparison.OrdinalIgnoreCase))
        {
            return "SQL Server Reporting Services (SSRS)";
        }

        if (name.Equals("MSSQLServerOLAPService", StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith("MSOLAP$", StringComparison.OrdinalIgnoreCase))
        {
            return "SQL Server Analysis Services (SSAS)";
        }

        if (name.StartsWith("MSSQLFDLauncher", StringComparison.OrdinalIgnoreCase))
        {
            return "SQL Full-Text Filter Daemon";
        }

        if (name.Equals("SQLBrowser", StringComparison.OrdinalIgnoreCase))
        {
            return "SQL Server Browser";
        }

        return "SQL Server Engine";
    }
}
