namespace SvcPilot.Core.Models;

public sealed class AppSettings
{
    public string TargetAccount { get; set; } = string.Empty;
    public bool ScanAllCustomDomainAccounts { get; set; } = true;
    public bool IsDemoMode { get; set; } = false;
    public bool AutoScanOnStartup { get; set; } = false;
    public bool RunAtWindowsStartup { get; set; }
    public bool AlwaysRunAsAdministrator { get; set; }
    public bool AlertOnStoppedAutoServices { get; set; } = true;
    public bool DismissedServicePolicyNotice { get; set; } = false;
    public int PasswordExpiryWarningDays { get; set; } = 14;
    public TeamLockMode TeamLockMode { get; set; } = TeamLockMode.LocalOnly;
    public string TeamLockCoordinatorServer { get; set; } = string.Empty;
    public string TeamLockSharedFolder { get; set; } = string.Empty;
    public int TeamLockTtlMinutes { get; set; } = 10;
    public string AuditLogDirectory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SvcPilot",
        "AuditLogs");
}
