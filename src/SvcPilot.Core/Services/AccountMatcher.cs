using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

public static class AccountMatcher
{
    private static readonly HashSet<string> BuiltInAccounts = new(StringComparer.OrdinalIgnoreCase)
    {
        "LocalSystem",
        "LocalService",
        "NetworkService",
        @"NT AUTHORITY\SYSTEM",
        @"NT AUTHORITY\LocalService",
        @"NT AUTHORITY\NetworkService",
        @"NT AUTHORITY\Authenticated Users",
        @"NT AUTHORITY\AnonymousLogon"
    };

    public static (string Domain, string Username) ParseAccount(string? rawAccount)
    {
        if (string.IsNullOrWhiteSpace(rawAccount))
        {
            return (string.Empty, string.Empty);
        }

        var trimmed = rawAccount.Trim();

        var slashIndex = trimmed.IndexOf('\\');
        if (slashIndex > 0 && slashIndex < trimmed.Length - 1)
        {
            return (trimmed[..slashIndex].Trim(), trimmed[(slashIndex + 1)..].Trim());
        }

        var atIndex = trimmed.IndexOf('@');
        if (atIndex > 0 && atIndex < trimmed.Length - 1)
        {
            var user = trimmed[..atIndex].Trim();
            var fqdn = trimmed[(atIndex + 1)..].Trim();
            return (fqdn, user);
        }

        return (string.Empty, trimmed);
    }

    public static bool IsBuiltInAccount(string? startName)
    {
        if (string.IsNullOrWhiteSpace(startName))
        {
            return true;
        }

        var trimmed = startName.Trim();
        if (BuiltInAccounts.Contains(trimmed))
        {
            return true;
        }

        return trimmed.StartsWith(@"NT SERVICE\", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith(@"NT AUTHORITY\", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith(@"BUILTIN\", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsGmsaAccount(string? startName)
    {
        if (IsBuiltInAccount(startName))
        {
            return false;
        }

        var (_, user) = ParseAccount(startName);
        return user.EndsWith('$');
    }

    public static bool IsCustomDomainAccount(string? startName)
    {
        if (IsBuiltInAccount(startName))
        {
            return false;
        }

        var (domain, user) = ParseAccount(startName);
        if (string.IsNullOrWhiteSpace(user) || string.IsNullOrWhiteSpace(domain))
        {
            return false;
        }

        return !domain.Equals(".", StringComparison.Ordinal);
    }

    public static bool Matches(string? serviceStartName, string? targetAccount)
    {
        if (string.IsNullOrWhiteSpace(serviceStartName) || string.IsNullOrWhiteSpace(targetAccount))
        {
            return false;
        }

        var left = serviceStartName.Trim();
        var right = targetAccount.Trim();

        if (left.Equals(right, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var (leftDomain, leftUser) = ParseAccount(left);
        var (rightDomain, rightUser) = ParseAccount(right);

        if (!leftUser.Equals(rightUser, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (string.IsNullOrEmpty(leftDomain) || string.IsNullOrEmpty(rightDomain))
        {
            return string.Equals(leftDomain, rightDomain, StringComparison.OrdinalIgnoreCase);
        }

        if (leftDomain.Equals(rightDomain, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Support matching NetBIOS domain (CONTOSO) with DNS UPN domain (contoso.local)
        var leftShort = GetNetBiosDomainPrefix(leftDomain);
        var rightShort = GetNetBiosDomainPrefix(rightDomain);
        return leftShort.Equals(rightShort, StringComparison.OrdinalIgnoreCase);
    }

    public static string GetNetBiosDomainPrefix(string domain)
    {
        var dotIndex = domain.IndexOf('.');
        return dotIndex > 0 ? domain[..dotIndex] : domain;
    }

    /// <summary>
    /// Builds a normalized O(1) lookup key so distinct formats of the same AD identity
    /// (e.g., <c>OILSANDGRAINS\dynamics365</c> and <c>Dynamics365@oilsandgrains.com</c>)
    /// hash to the exact same canonical bucket.
    /// </summary>
    public static string GetCanonicalKey(string? accountName)
    {
        if (string.IsNullOrWhiteSpace(accountName))
        {
            return string.Empty;
        }

        var (domain, user) = ParseAccount(accountName);
        if (string.IsNullOrWhiteSpace(user))
        {
            return accountName.Trim().ToLowerInvariant();
        }

        if (string.IsNullOrWhiteSpace(domain))
        {
            return user.ToLowerInvariant();
        }

        return $"{GetNetBiosDomainPrefix(domain).ToLowerInvariant()}\\{user.ToLowerInvariant()}";
    }

    public static bool IsUpnFormat(string? accountName)
    {
        if (string.IsNullOrWhiteSpace(accountName))
        {
            return false;
        }

        var trimmed = accountName.Trim();
        if (trimmed.Contains('\\'))
        {
            return false;
        }

        var atIndex = trimmed.IndexOf('@');
        return atIndex > 0 && atIndex < trimmed.Length - 1;
    }

    public static bool IsDownLevelFormat(string? accountName)
    {
        if (string.IsNullOrWhiteSpace(accountName))
        {
            return false;
        }

        var trimmed = accountName.Trim();
        if (trimmed.Contains('@'))
        {
            return false;
        }

        var slashIndex = trimmed.IndexOf('\\');
        return slashIndex > 0 && slashIndex < trimmed.Length - 1;
    }

    /// <summary>
    /// Builds a best-effort down-level <c>DOMAIN\user</c> name from a UPN (<c>user@domain.com</c>)
    /// using the leftmost DNS label as the NetBIOS domain prefix when LSA/AD lookup is unavailable.
    /// </summary>
    public static string? TryBuildFallbackDownLevelAccount(string? accountName)
    {
        if (!IsUpnFormat(accountName))
        {
            return null;
        }

        var (fqdn, user) = ParseAccount(accountName);
        var netBios = GetNetBiosDomainPrefix(fqdn);
        if (string.IsNullOrWhiteSpace(netBios) || string.IsNullOrWhiteSpace(user))
        {
            return null;
        }

        return $@"{netBios}\{user}";
    }

    public static string GetGmsaMigrationHint(ServiceItem item)
    {
        if (IsGmsaAccount(item.AccountName))
        {
            return "Already gMSA";
        }

        if (IsBuiltInAccount(item.AccountName))
        {
            return "Built-in";
        }

        return item.Kind == ServiceKind.SqlServerService
            ? "gMSA Supported (SQL 2012+)"
            : "gMSA Candidate";
    }
}
