namespace ServiceAccountGuard.Core.Models;

public enum ServiceKind
{
    WindowsService = 0,
    SqlServerService = 1
}

public sealed class ServiceItem
{
    public string ServerName { get; set; } = string.Empty;
    public string ServiceName { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string AccountName { get; set; } = string.Empty;
    public string State { get; set; } = "Unknown";
    public string StartMode { get; set; } = "Unknown";
    public ServiceKind Kind { get; set; } = ServiceKind.WindowsService;
    public string? SqlWmiNamespace { get; set; }
    public string? SqlServiceTypeName { get; set; }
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

    public string UpdateStrategyLabel => Kind == ServiceKind.SqlServerService
        ? "SQL WMI (SetServiceAccount)"
        : "Windows WMI (Win32_Service)";

    public string DependentSummary => DependentServices.Count == 0
        ? "None"
        : string.Join(", ", DependentServices);

    public string UniqueKey => $"{ServerName}|{ServiceName}".ToUpperInvariant();
}
