using System.DirectoryServices;
using System.DirectoryServices.AccountManagement;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

[SupportedOSPlatform("windows")]
public sealed class ActiveDirectoryService : IActiveDirectoryService
{
    private const int MaxDcAttempts = 2;
    private readonly string? _preferredDomainController;

    public ActiveDirectoryService(string? preferredDomainController = null)
    {
        _preferredDomainController = string.IsNullOrWhiteSpace(preferredDomainController)
            ? null
            : preferredDomainController.Trim();
    }

    public Task<AccountHealthInfo> GetAccountHealthAsync(
        string accountName,
        string? directoryAuthAccount = null,
        ReadOnlyMemory<char> directoryAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        var authPwd = directoryAuthPassword.IsEmpty ? null : new string(directoryAuthPassword.Span);
        return Task.Run(
            () => GetAccountHealthCore(accountName, directoryAuthAccount, authPwd, cancellationToken),
            cancellationToken);
    }

    public Task<(bool IsValid, string Message)> ValidateCredentialsAsync(
        string accountName,
        ReadOnlyMemory<char> password,
        string? directoryAuthAccount = null,
        ReadOnlyMemory<char> directoryAuthPassword = default,
        CancellationToken cancellationToken = default)
    {
        var authPwd = directoryAuthPassword.IsEmpty ? null : new string(directoryAuthPassword.Span);
        return Task.Run(
            () => ValidateCredentialsCore(accountName, password, directoryAuthAccount, authPwd, cancellationToken),
            cancellationToken);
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
        return Task.Run(
            () => ChangePasswordCore(accountName, currentPassword, newPassword, directoryAuthAccount, authPwd, cancellationToken),
            cancellationToken);
    }

    private AccountHealthInfo GetAccountHealthCore(
        string accountName,
        string? directoryAuthAccount,
        string? directoryAuthPassword,
        CancellationToken cancellationToken)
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
            return ExecuteWithDcRetry(useFallbackDiscovery =>
            {
                using var context = CreateDomainContext(domain, directoryAuthAccount, directoryAuthPassword, useFallbackDiscovery);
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
                info.LastLogon = user.LastLogon?.ToLocalTime();
                info.LastBadPasswordAttempt = user.LastBadPasswordAttempt?.ToLocalTime();
                info.PasswordLastSet = user.LastPasswordSet?.ToLocalTime();
                info.PasswordNeverExpires = user.PasswordNeverExpires;
                info.PasswordMustChangeAtNextLogon = !info.PasswordNeverExpires && IsPwdLastSetZero(user);

                if (!info.PasswordNeverExpires && !info.PasswordMustChangeAtNextLogon)
                {
                    info.PasswordExpiresOn = TryReadComputedPasswordExpiry(
                        user,
                        info.PasswordLastSet,
                        domain,
                        directoryAuthAccount,
                        directoryAuthPassword);
                }

                if (info.IsLockedOut)
                {
                    info.StatusMessage = "CRITICAL: Account is currently LOCKED OUT in Active Directory.";
                }
                else if (!info.IsEnabled)
                {
                    info.StatusMessage = "CRITICAL: Account is DISABLED in Active Directory.";
                }
                else if (info.PasswordMustChangeAtNextLogon)
                {
                    info.StatusMessage = "CRITICAL: 'User must change password at next logon' is set in AD (pwdLastSet=0) — services will fail to log on until cleared.";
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
                        : info.PasswordExpiresOn is DateTime exp && info.DaysUntilPasswordExpires is int healthyDays
                            ? $"Healthy — Password expires on {exp:yyyy-MM-dd} ({healthyDays}d left)."
                            : "Healthy — Account active (password expiration date unavailable from domain controller).";
                }

                return info;
            }, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            info.IsFound = false;
            info.StatusMessage = $"AD lookup unavailable: {ex.Message}";
        }

        return info;
    }

    private (bool IsValid, string Message) ValidateCredentialsCore(
        string accountName,
        ReadOnlyMemory<char> password,
        string? directoryAuthAccount,
        string? directoryAuthPassword,
        CancellationToken cancellationToken)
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
            return ExecuteWithDcRetry(useFallbackDiscovery =>
            {
                using var context = CreateDomainContext(domain, directoryAuthAccount, directoryAuthPassword, useFallbackDiscovery);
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
            }, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return (false, $"AD pre-check error for '{accountName}': {ex.Message}");
        }
    }

    private (bool Success, string Message) ChangePasswordCore(
        string accountName,
        ReadOnlyMemory<char> currentPassword,
        ReadOnlyMemory<char> newPassword,
        string? directoryAuthAccount,
        string? directoryAuthPassword,
        CancellationToken cancellationToken)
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
            return ExecuteWithDcRetry(useFallbackDiscovery =>
            {
                using var context = CreateDomainContext(domain, directoryAuthAccount, directoryAuthPassword, useFallbackDiscovery);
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

                var currentPwdText = new string(currentPassword.Span);
                var newPwdText = new string(newPassword.Span);

                // On fallback DC retry after a transient mid-call drop, confirm whether DC #1 already
                // committed the new password before attempting ChangePassword a second time.
                if (useFallbackDiscovery &&
                    context.ValidateCredentials(user.SamAccountName ?? username, newPwdText, ContextOptions.Negotiate))
                {
                    return (true, $"Active Directory password change confirmed on fallback domain controller for '{accountName}'.");
                }

                user.ChangePassword(currentPwdText, newPwdText);
                return (true, $"Active Directory password changed successfully for '{accountName}'.");
            }, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            throw;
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

    private T ExecuteWithDcRetry<T>(Func<bool, T> operation, CancellationToken cancellationToken)
    {
        for (var attempt = 1; attempt <= MaxDcAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                // Attempt 1 uses PreferredDomainController (if set); Attempt 2 falls back to automatic DC discovery.
                return operation(attempt > 1);
            }
            catch (Exception ex) when (attempt < MaxDcAttempts && IsTransientDcUnavailable(ex))
            {
                AppDiagnostics.Warn(nameof(ActiveDirectoryService), $"Transient Domain Controller failure on attempt {attempt}/{MaxDcAttempts}; retrying via fallback DC discovery", ex);
                if (cancellationToken.WaitHandle.WaitOne(1500))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                }
            }
        }

        return operation(true);
    }

    internal static bool IsTransientDcUnavailable(Exception ex)
    {
        if (ex is PrincipalServerDownException)
        {
            return true;
        }

        if (ex is COMException comEx)
        {
            // 0x8007203A = ERROR_DS_SERVER_DOWN, 0x8007054B = ERROR_NO_SUCH_DOMAIN / DC unreachable
            var hr = unchecked((uint)comEx.HResult);
            if (hr is 0x8007203A or 0x8007054B)
            {
                return true;
            }
        }

        return ex.InnerException is not null && IsTransientDcUnavailable(ex.InnerException);
    }

    private PrincipalContext CreateDomainContext(
        string domain,
        string? directoryAuthAccount = null,
        string? directoryAuthPassword = null,
        bool bypassPreferredDc = false)
    {
        var effectiveDomain = !bypassPreferredDc && !string.IsNullOrWhiteSpace(_preferredDomainController)
            ? _preferredDomainController
            : (string.IsNullOrWhiteSpace(domain) && !string.IsNullOrWhiteSpace(directoryAuthAccount)
                ? AccountMatcher.ParseAccount(directoryAuthAccount).Domain
                : domain);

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

    private static bool IsPwdLastSetZero(UserPrincipal user)
    {
        if (user.LastPasswordSet.HasValue)
        {
            return false;
        }

        try
        {
            if (user.GetUnderlyingObject() is DirectoryEntry entry)
            {
                var raw = entry.Properties["pwdLastSet"]?.Value;
                if (raw is not null)
                {
                    return ConvertLargeIntegerToInt64(raw) == 0;
                }
            }
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(ActiveDirectoryService), "Could not inspect pwdLastSet attribute", ex);
        }

        return true;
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

    private static DateTime? TryReadComputedPasswordExpiry(
        UserPrincipal user,
        DateTime? passwordLastSet,
        string domain,
        string? directoryAuthAccount,
        string? directoryAuthPassword)
    {
        if (user.GetUnderlyingObject() is DirectoryEntry entry)
        {
            // Tier 1 (Primary): DirectorySearcher SearchScope.Base returns msDS-UserPasswordExpiryTimeComputed
            // directly as a plain 64-bit long (avoids .NET 8 COM __ComObject property reflection issues).
            try
            {
                using var searcher = new DirectorySearcher(
                    entry,
                    "(objectClass=*)",
                    ["msDS-UserPasswordExpiryTimeComputed"],
                    SearchScope.Base);

                var result = searcher.FindOne();
                if (result is not null &&
                    result.Properties["msDS-UserPasswordExpiryTimeComputed"] is { Count: > 0 } prop)
                {
                    var parsed = ParseAdExpiryFileTime(prop[0]);
                    if (parsed.HasValue)
                    {
                        return parsed;
                    }
                }
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(ActiveDirectoryService), "DirectorySearcher lookup for msDS-UserPasswordExpiryTimeComputed failed; trying fallback", ex);
            }

            // Tier 2 (Fallback): DirectoryEntry RefreshCache + COM BindingFlags.GetProperty InvokeMember
            try
            {
                entry.RefreshCache(["msDS-UserPasswordExpiryTimeComputed"]);
                var raw = entry.Properties["msDS-UserPasswordExpiryTimeComputed"]?.Value;
                var parsed = ParseAdExpiryFileTime(raw);
                if (parsed.HasValue)
                {
                    return parsed;
                }
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(ActiveDirectoryService), "DirectoryEntry RefreshCache fallback for msDS-UserPasswordExpiryTimeComputed failed", ex);
            }
        }

        // Tier 3 (Fallback): Compute from PasswordLastSet + domain maxPwdAge
        if (passwordLastSet.HasValue)
        {
            return TryComputeExpiryFromDomainMaxPwdAge(
                passwordLastSet.Value,
                domain,
                directoryAuthAccount,
                directoryAuthPassword);
        }

        return null;
    }

    private static DateTime? TryComputeExpiryFromDomainMaxPwdAge(
        DateTime passwordLastSet,
        string domain,
        string? directoryAuthAccount,
        string? directoryAuthPassword)
    {
        try
        {
            var effectiveDomain = string.IsNullOrWhiteSpace(domain) && !string.IsNullOrWhiteSpace(directoryAuthAccount)
                ? AccountMatcher.ParseAccount(directoryAuthAccount).Domain
                : domain;

            var ldapPath = string.IsNullOrWhiteSpace(effectiveDomain)
                ? "LDAP://RootDSE"
                : $"LDAP://{effectiveDomain}";

            using var domainEntry = !string.IsNullOrWhiteSpace(directoryAuthAccount) && !string.IsNullOrEmpty(directoryAuthPassword)
                ? new DirectoryEntry(ldapPath, directoryAuthAccount, directoryAuthPassword)
                : new DirectoryEntry(ldapPath);

            if (ldapPath.EndsWith("RootDSE", StringComparison.OrdinalIgnoreCase))
            {
                var defaultNc = domainEntry.Properties["defaultNamingContext"]?.Value?.ToString();
                if (string.IsNullOrWhiteSpace(defaultNc))
                {
                    return null;
                }

                using var ncEntry = !string.IsNullOrWhiteSpace(directoryAuthAccount) && !string.IsNullOrEmpty(directoryAuthPassword)
                    ? new DirectoryEntry($"LDAP://{defaultNc}", directoryAuthAccount, directoryAuthPassword)
                    : new DirectoryEntry($"LDAP://{defaultNc}");

                return ReadExpiryFromDomainMaxPwdAgeEntry(ncEntry, passwordLastSet);
            }

            return ReadExpiryFromDomainMaxPwdAgeEntry(domainEntry, passwordLastSet);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(ActiveDirectoryService), "Could not read domain maxPwdAge fallback", ex);
            return null;
        }
    }

    private static DateTime? ReadExpiryFromDomainMaxPwdAgeEntry(DirectoryEntry domainEntry, DateTime passwordLastSet)
    {
        using var searcher = new DirectorySearcher(
            domainEntry,
            "(objectClass=*)",
            ["maxPwdAge"],
            SearchScope.Base);

        var result = searcher.FindOne();
        if (result is null || result.Properties["maxPwdAge"] is not { Count: > 0 } prop)
        {
            return null;
        }

        var ticks = ConvertLargeIntegerToInt64(prop[0]);
        if (ticks >= 0 || ticks == long.MinValue)
        {
            return null;
        }

        return passwordLastSet.AddTicks(Math.Abs(ticks));
    }

    public static DateTime? ParseAdExpiryFileTime(object? rawValue)
    {
        if (rawValue is null)
        {
            return null;
        }

        var fileTime = ConvertLargeIntegerToInt64(rawValue);
        if (fileTime <= 0 || fileTime == long.MaxValue)
        {
            return null;
        }

        try
        {
            return DateTime.FromFileTime(fileTime);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    public static long ConvertLargeIntegerToInt64(object largeInt)
    {
        ArgumentNullException.ThrowIfNull(largeInt);

        if (largeInt is long direct)
        {
            return direct;
        }

        if (largeInt is int directInt)
        {
            return directInt;
        }

        var type = largeInt.GetType();
        var highProp = type.GetProperty("HighPart");
        var lowProp = type.GetProperty("LowPart");
        if (highProp is not null && lowProp is not null)
        {
            int high = Convert.ToInt32(highProp.GetValue(largeInt));
            int low = Convert.ToInt32(lowProp.GetValue(largeInt));
            return ((long)high << 32) | unchecked((uint)low);
        }

        // COM System.__ComObject (IADsLargeInteger) does not expose interface properties to Type.GetProperty in .NET 8
        if (type.IsCOMObject)
        {
            int high = Convert.ToInt32(type.InvokeMember("HighPart", BindingFlags.GetProperty, null, largeInt, null));
            int low = Convert.ToInt32(type.InvokeMember("LowPart", BindingFlags.GetProperty, null, largeInt, null));
            return ((long)high << 32) | unchecked((uint)low);
        }

        return Convert.ToInt64(largeInt);
    }
}
