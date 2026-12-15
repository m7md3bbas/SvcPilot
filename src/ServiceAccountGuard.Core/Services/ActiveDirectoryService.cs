using System.DirectoryServices;
using System.DirectoryServices.AccountManagement;
using System.Runtime.Versioning;
using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.Core.Services;

[SupportedOSPlatform("windows")]
public sealed class ActiveDirectoryService : IActiveDirectoryService
{
    public Task<AccountHealthInfo> GetAccountHealthAsync(
        string accountName,
        string? directoryAuthAccount = null,
        ReadOnlyMemory<char> directoryAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        var authPwd = directoryAuthPassword.IsEmpty ? null : new string(directoryAuthPassword.Span);
        return Task.Run(() => GetAccountHealthCore(accountName, directoryAuthAccount, authPwd), cancellationToken);
    }

    public Task<(bool IsValid, string Message)> ValidateCredentialsAsync(
        string accountName,
        ReadOnlyMemory<char> password,
        string? directoryAuthAccount = null,
        ReadOnlyMemory<char> directoryAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        var authPwd = directoryAuthPassword.IsEmpty ? null : new string(directoryAuthPassword.Span);
        return Task.Run(() => ValidateCredentialsCore(accountName, password, directoryAuthAccount, authPwd), cancellationToken);
    }

    public Task<(bool Success, string Message)> ChangePasswordAsync(
        string accountName,
        ReadOnlyMemory<char> currentPassword,
        ReadOnlyMemory<char> newPassword,
        string? directoryAuthAccount = null,
        ReadOnlyMemory<char> directoryAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        var authPwd = directoryAuthPassword.IsEmpty ? null : new string(directoryAuthPassword.Span);
        return Task.Run(() => ChangePasswordCore(accountName, currentPassword, newPassword, directoryAuthAccount, authPwd), cancellationToken);
    }

    private static AccountHealthInfo GetAccountHealthCore(
        string accountName,
        string? directoryAuthAccount,
        string? directoryAuthPassword)
    {
        var info = new AccountHealthInfo
        {
            AccountInput = accountName?.Trim() ?? string.Empty,
            CheckedAt = DateTime.Now
        };

        if (string.IsNullOrWhiteSpace(accountName))
        {
            info.StatusMessage = "Enter a domain account (e.g., DOMAIN\\svc_account) to inspect Active Directory health.";
            return info;
        }

        var (domain, username) = AccountMatcher.ParseAccount(accountName);
        info.Domain = domain;
        info.SamAccountName = username;
        info.IsGmsa = AccountMatcher.IsGmsaAccount(accountName);

        if (info.IsGmsa)
        {
            info.IsFound = true;
            info.IsEnabled = true;
            info.PasswordNeverExpires = true;
            info.StatusMessage = "Group Managed Service Account (gMSA) detected — passwords are managed automatically by Active Directory.";
            return info;
        }

        try
        {
            using var context = CreateDomainContext(domain, directoryAuthAccount, directoryAuthPassword);
            using var user = FindUserPrincipal(context, accountName, username);

            if (user is null)
            {
                info.IsFound = false;
                info.StatusMessage = $"Account '{accountName}' was not found in Active Directory.";
                return info;
            }

            info.IsFound = true;
            info.SamAccountName = user.SamAccountName ?? username;
            info.UserPrincipalName = user.UserPrincipalName;
            info.IsEnabled = user.Enabled ?? false;
            info.IsLockedOut = user.IsAccountLockedOut();
            info.BadLogonCount = user.BadLogonCount;
            info.PasswordLastSet = user.LastPasswordSet?.ToLocalTime();
            info.PasswordNeverExpires = user.PasswordNeverExpires;

            if (!info.PasswordNeverExpires)
            {
                info.PasswordExpiresOn = TryReadComputedPasswordExpiry(user);
            }

            if (info.IsLockedOut)
            {
                info.StatusMessage = "CRITICAL: Account is currently LOCKED OUT in Active Directory.";
            }
            else if (!info.IsEnabled)
            {
                info.StatusMessage = "CRITICAL: Account is DISABLED in Active Directory.";
            }
            else if (info.DaysUntilPasswordExpires is int days && days <= 0)
            {
                info.StatusMessage = "CRITICAL: Account password has EXPIRED.";
            }
            else if (info.DaysUntilPasswordExpires is int warnDays && warnDays <= 14)
            {
                info.StatusMessage = $"WARNING: Password expires in {warnDays} day(s) ({info.PasswordExpiresOn:yyyy-MM-dd}).";
            }
            else
            {
                info.StatusMessage = info.PasswordNeverExpires
                    ? "Healthy — Account active (Password Never Expires). Consider migrating to gMSA."
                    : $"Healthy — Password expires on {info.PasswordExpiresOn:yyyy-MM-dd}.";
            }
        }
        catch (Exception ex)
        {
            info.IsFound = false;
            info.StatusMessage = $"AD lookup unavailable: {ex.Message}";
        }

        return info;
    }

    private static (bool IsValid, string Message) ValidateCredentialsCore(
        string accountName,
        ReadOnlyMemory<char> password,
        string? directoryAuthAccount,
        string? directoryAuthPassword)
    {
        if (string.IsNullOrWhiteSpace(accountName))
        {
            return (false, "Account name is empty.");
        }

        if (AccountMatcher.IsGmsaAccount(accountName))
        {
            return (false, "gMSA accounts have AD-managed passwords and should not be updated manually.");
        }

        if (password.IsEmpty)
        {
            return (false, "Password cannot be empty.");
        }

        var (domain, username) = AccountMatcher.ParseAccount(accountName);

        try
        {
            using var context = CreateDomainContext(domain, directoryAuthAccount, directoryAuthPassword);
            using var user = FindUserPrincipal(context, accountName, username);

            if (user is null)
            {
                return (false, $"AD pre-check failed: account '{accountName}' was not found in Active Directory.");
            }

            if (user.IsAccountLockedOut())
            {
                return (false, $"AD pre-check aborted: account '{accountName}' is already LOCKED OUT.");
            }

            if (user.Enabled == false)
            {
                return (false, $"AD pre-check aborted: account '{accountName}' is DISABLED.");
            }

            var passwordString = new string(password.Span);
            var valid = context.ValidateCredentials(
                user.SamAccountName ?? username,
                passwordString,
                ContextOptions.Negotiate);

            return valid
                ? (true, $"AD pre-check passed for '{accountName}'.")
                : (false, $"AD pre-check FAILED: password rejected by Active Directory for '{accountName}'. Batch aborted to prevent account lockout.");
        }
        catch (Exception ex)
        {
            return (false, $"AD pre-check error for '{accountName}': {ex.Message}");
        }
    }

    private static (bool Success, string Message) ChangePasswordCore(
        string accountName,
        ReadOnlyMemory<char> currentPassword,
        ReadOnlyMemory<char> newPassword,
        string? directoryAuthAccount,
        string? directoryAuthPassword)
    {
        if (string.IsNullOrWhiteSpace(accountName))
        {
            return (false, "Account name is required to change the Active Directory password.");
        }

        if (AccountMatcher.IsGmsaAccount(accountName))
        {
            return (false, "gMSA passwords are managed automatically by Active Directory and cannot be changed manually.");
        }

        if (currentPassword.IsEmpty || newPassword.IsEmpty)
        {
            return (false, "Both the current (old) password and new password are required.");
        }

        if (currentPassword.Span.SequenceEqual(newPassword.Span))
        {
            return (false, "New password must be different from the current password.");
        }

        var (domain, username) = AccountMatcher.ParseAccount(accountName);

        try
        {
            using var context = CreateDomainContext(domain, directoryAuthAccount, directoryAuthPassword);
            using var user = FindUserPrincipal(context, accountName, username);

            if (user is null)
            {
                return (false, $"Active Directory account '{accountName}' was not found.");
            }

            if (user.IsAccountLockedOut())
            {
                return (false, $"AD password change aborted: '{accountName}' is currently LOCKED OUT.");
            }

            if (user.Enabled == false)
            {
                return (false, $"AD password change aborted: '{accountName}' is DISABLED.");
            }

            if (user.UserCannotChangePassword)
            {
                return (false, $"AD policy prevents '{accountName}' from changing its own password ('User cannot change password' is set). Ask IT to reset it.");
            }

            user.ChangePassword(new string(currentPassword.Span), new string(newPassword.Span));
            return (true, $"Active Directory password changed successfully for '{accountName}'.");
        }
        catch (PasswordException ex)
        {
            return (false, $"Active Directory rejected the new password (check complexity, history, or minimum password age policy): {ex.Message}");
        }
        catch (Exception ex)
        {
            return (false, $"Active Directory password change failed for '{accountName}': {ex.Message}");
        }
    }

    private static PrincipalContext CreateDomainContext(
        string domain,
        string? directoryAuthAccount = null,
        string? directoryAuthPassword = null)
    {
        var effectiveDomain = string.IsNullOrWhiteSpace(domain) && !string.IsNullOrWhiteSpace(directoryAuthAccount)
            ? AccountMatcher.ParseAccount(directoryAuthAccount).Domain
            : domain;

        if (!string.IsNullOrWhiteSpace(directoryAuthAccount) && !string.IsNullOrEmpty(directoryAuthPassword))
        {
            return string.IsNullOrWhiteSpace(effectiveDomain)
                ? new PrincipalContext(ContextType.Domain, null, null, ContextOptions.Negotiate, directoryAuthAccount, directoryAuthPassword)
                : new PrincipalContext(ContextType.Domain, effectiveDomain, null, ContextOptions.Negotiate, directoryAuthAccount, directoryAuthPassword);
        }

        return string.IsNullOrWhiteSpace(effectiveDomain)
            ? new PrincipalContext(ContextType.Domain)
            : new PrincipalContext(ContextType.Domain, effectiveDomain);
    }

    private static UserPrincipal? FindUserPrincipal(
        PrincipalContext context,
        string fullAccount,
        string username)
    {
        var bySam = UserPrincipal.FindByIdentity(context, IdentityType.SamAccountName, username);
        if (bySam is not null)
        {
            return bySam;
        }

        return fullAccount.Contains('@')
            ? UserPrincipal.FindByIdentity(context, IdentityType.UserPrincipalName, fullAccount)
            : null;
    }

    private static DateTime? TryReadComputedPasswordExpiry(UserPrincipal user)
    {
        try
        {
            if (user.GetUnderlyingObject() is not DirectoryEntry entry)
            {
                return null;
            }

            entry.RefreshCache(new[] { "msDS-UserPasswordExpiryTimeComputed" });
            var raw = entry.Properties["msDS-UserPasswordExpiryTimeComputed"]?.Value;
            if (raw is null)
            {
                return null;
            }

            long fileTime = ConvertLargeIntegerToInt64(raw);
            if (fileTime <= 0 || fileTime == long.MaxValue)
            {
                return null;
            }

            return DateTime.FromFileTime(fileTime);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(ActiveDirectoryService), "Could not read msDS-UserPasswordExpiryTimeComputed", ex);
            return null;
        }
    }

    private static long ConvertLargeIntegerToInt64(object largeInt)
    {
        if (largeInt is long direct)
        {
            return direct;
        }

        var type = largeInt.GetType();
        var highProp = type.GetProperty("HighPart");
        var lowProp = type.GetProperty("LowPart");
        if (highProp is not null && lowProp is not null)
        {
            int high = Convert.ToInt32(highProp.GetValue(largeInt));
            int low = Convert.ToInt32(lowProp.GetValue(largeInt));
            return ((long)high << 32) | (uint)low;
        }

        return Convert.ToInt64(largeInt);
    }
}
