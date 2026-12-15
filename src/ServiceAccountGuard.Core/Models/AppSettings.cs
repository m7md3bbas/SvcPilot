namespace ServiceAccountGuard.Core.Models;

public sealed class AppSettings
{
    public string TargetAccount { get; set; } = string.Empty;
    public bool ScanAllCustomDomainAccounts { get; set; } = true;
    public bool IsDemoMode { get; set; } = false;
    public bool AutoScanOnStartup { get; set; } = true;
    public bool RunAtWindowsStartup { get; set; }
    public bool AlwaysRunAsAdministrator { get; set; }
    public bool AlertOnStoppedAutoServices { get; set; } = true;
    public int PasswordExpiryWarningDays { get; set; } = 14;
    public string AuditLogDirectory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "ServiceAccountGuard",
        "AuditLogs");
}
