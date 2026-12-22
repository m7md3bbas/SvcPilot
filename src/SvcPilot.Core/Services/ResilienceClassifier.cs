using System.Net.Sockets;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Classifies Windows/SQL WMI errors into actionable resilience categories so
/// transient faults retry safely while auth/lockout errors NEVER retry and trip circuit breakers.
/// </summary>
public static class ResilienceClassifier
{
    private static readonly string[] SafetyTokens =
    [
        "blocked for safety",
        "sql server wmi namespace unavailable",
        "gmsa",
        "service is disabled",
        "account is ad-managed"
    ];

    private static readonly string[] AuthOrLockoutTokens =
    [
        "1069",
        "1326",
        "1909",
        "0x80070005",
        "logon fail",
        "login fail",
        "access denied",
        "access is denied",
        "invalid credentials",
        "bad password",
        "unknown user name",
        "locked out",
        "account is currently locked",
        "password expired",
        "password has expired",
        "account disabled",
        "account is disabled",
        "unauthorized"
    ];

    private static readonly string[] UnreachableTokens =
    [
        "rpc server is unavailable",
        "0x800706ba",
        "unreachable",
        "timed out",
        "timeout",
        "network path was not found",
        "no such host",
        "host is down",
        "connection refused",
        "0x800706be",
        "cannot connect to remote"
    ];

    public static FailureCategory Classify(string? message, Exception? exception = null)
    {
        if (exception is UnauthorizedAccessException)
        {
            return FailureCategory.AuthenticationOrLockout;
        }

        if (exception is TimeoutException or SocketException)
        {
            return FailureCategory.ServerUnreachable;
        }

        var combined = string.IsNullOrWhiteSpace(exception?.Message)
            ? (message ?? string.Empty)
            : $"{message} {exception.Message}";

        if (ContainsAny(combined, SafetyTokens))
        {
            return FailureCategory.SafetyBlocked;
        }

        if (ContainsAny(combined, AuthOrLockoutTokens))
        {
            return FailureCategory.AuthenticationOrLockout;
        }

        if (ContainsAny(combined, UnreachableTokens))
        {
            return FailureCategory.ServerUnreachable;
        }

        return FailureCategory.Transient;
    }

    public static bool ShouldRetry(FailureCategory category) =>
        category == FailureCategory.Transient;

    private static bool ContainsAny(string text, string[] tokens)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        foreach (var token in tokens)
        {
            if (text.Contains(token, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
