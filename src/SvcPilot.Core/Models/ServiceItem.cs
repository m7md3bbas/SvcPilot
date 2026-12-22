using System.Net;

namespace SvcPilot.Core.Models;

public enum ServiceKind
{
    WindowsService = 0,
    SqlServerService = 1
}

public sealed class ServiceItem
{
    public string ServerName { get; set; } = string.Empty;
    public string ServerLabel { get; set; } = string.Empty;
    public int ServerExecutionWave { get; set; } = TargetServer.MinWave;
    public string ServiceName { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string AccountName { get; set; } = string.Empty;
    public string State { get; set; } = "Unknown";
    public string StartMode { get; set; } = "Unknown";
    public ServiceKind Kind { get; set; } = ServiceKind.WindowsService;
    public string? SqlWmiNamespace { get; set; }
    public string? SqlServiceTypeName { get; set; }
    public bool SqlWmiUnavailable { get; set; }
    public List<string> DependentServices { get; set; } = new();
    public bool IsGmsaAccount { get; set; }
    public string GmsaMigrationHint { get; set; } = string.Empty;

    public bool IsAutomatic =>
        StartMode.StartsWith("Auto", StringComparison.OrdinalIgnoreCase);

    public bool IsRunning =>
        State.Equals("Running", StringComparison.OrdinalIgnoreCase);

    public bool IsStoppedAutoAlert => IsAutomatic && !IsRunning;

    public string KindLabel => Kind == ServiceKind.SqlServerService
        ? (string.IsNullOrWhiteSpace(SqlServiceTypeName) ? "SQL Server" : SqlServiceTypeName)
        : "Windows Service";

    public string ShortKindLabel
    {
        get
        {
            if (Kind != ServiceKind.SqlServerService)
            {
                return "Windows";
            }

            var t = SqlServiceTypeName ?? string.Empty;
            if (t.Contains("Agent", StringComparison.OrdinalIgnoreCase)) return "SQL Agent";
            if (t.Contains("Integration", StringComparison.OrdinalIgnoreCase) || t.Contains("SSIS", StringComparison.OrdinalIgnoreCase)) return "SSIS";
            if (t.Contains("Reporting", StringComparison.OrdinalIgnoreCase) || t.Contains("SSRS", StringComparison.OrdinalIgnoreCase)) return "SSRS";
            if (t.Contains("Analysis", StringComparison.OrdinalIgnoreCase) || t.Contains("SSAS", StringComparison.OrdinalIgnoreCase)) return "SSAS";
            if (t.Contains("Browser", StringComparison.OrdinalIgnoreCase)) return "SQL Browser";
            if (t.Contains("Full-Text", StringComparison.OrdinalIgnoreCase)) return "Full-Text";
            if (t.Contains("PolyBase", StringComparison.OrdinalIgnoreCase)) return "PolyBase";
            if (t.Contains("Engine", StringComparison.OrdinalIgnoreCase)) return "SQL Engine";
            return "SQL Server";
        }
    }

    public string UpdateStrategyLabel => Kind == ServiceKind.SqlServerService
        ? (string.IsNullOrWhiteSpace(SqlWmiNamespace)
            ? "SQL WMI Unavailable (Update Blocked)"
            : "SQL WMI (SetServiceAccount)")
        : "Windows WMI (Win32_Service)";

    public string DependentSummary => DependentServices.Count == 0
        ? "None"
        : string.Join(", ", DependentServices);

    public string EffectiveServerTitle
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(ServerLabel))
            {
                return ServerLabel.Trim();
            }

            if (IPAddress.TryParse(ServerName, out _))
            {
                return ServerName;
            }

            var dot = ServerName.IndexOf('.');
            return dot > 0 ? ServerName[..dot] : ServerName;
        }
    }

    public static string BuildUniqueKey(string serverName, string serviceName) =>
        $"{serverName}|{serviceName}".ToUpperInvariant();

    public string UniqueKey => BuildUniqueKey(ServerName, ServiceName);
}
