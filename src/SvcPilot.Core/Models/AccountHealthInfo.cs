namespace SvcPilot.Core.Models;

public enum HealthSeverity
{
    Unknown = 0,
    Healthy = 1,
    Warning = 2,
    Critical = 3
}

public sealed class AccountHealthInfo
{
    public string AccountInput { get; set; } = string.Empty;
    public string Domain { get; set; } = string.Empty;
    public string SamAccountName { get; set; } = string.Empty;
    public string? UserPrincipalName { get; set; }
    public bool IsFound { get; set; }
    public bool IsEnabled { get; set; }
    public bool IsLockedOut { get; set; }
    public int BadLogonCount { get; set; }
    public DateTime? LastLogon { get; set; }
    public DateTime? LastBadPasswordAttempt { get; set; }
    public DateTime? PasswordLastSet { get; set; }
    public DateTime? PasswordExpiresOn { get; set; }
    public bool PasswordNeverExpires { get; set; }
    public bool PasswordMustChangeAtNextLogon { get; set; }
    public bool IsGmsa { get; set; }
    public bool IsSimulated { get; set; }
    public DateTime CheckedAt { get; set; } = DateTime.Now;
    public string StatusMessage { get; set; } = string.Empty;

    public int? DaysUntilPasswordExpires
    {
        get
        {
            if (PasswordNeverExpires || PasswordExpiresOn is null)
            {
                return null;
            }

            return (int)Math.Floor((PasswordExpiresOn.Value - DateTime.Now).TotalDays);
        }
    }

    public HealthSeverity GetSeverity(int warningDays = 14)
    {
        if (!IsFound)
        {
            return HealthSeverity.Warning;
        }

        if (IsLockedOut || !IsEnabled || PasswordMustChangeAtNextLogon)
        {
            return HealthSeverity.Critical;
        }

        if (DaysUntilPasswordExpires is int days)
        {
            if (days <= 0)
            {
                return HealthSeverity.Critical;
            }

            if (days <= warningDays)
            {
                return HealthSeverity.Warning;
            }
        }

        if (BadLogonCount > 0)
        {
            return HealthSeverity.Warning;
        }

        return HealthSeverity.Healthy;
    }
}
