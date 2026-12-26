using System.Net.Sockets;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Classifies Windows/SQL WMI errors into actionable resilience categories so
/// transient faults (including slow service start/stop timeouts) retry safely while
/// auth/lockout errors NEVER retry and network unreachable faults trip per-server breakers.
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
        "1330",
        "1331",
        "1909",
        "0x80070005",
        "0x8007042d",
        "0x8007052e",
        "0x80070532",
        "0x80070533",
        "0x80070775",
        "2147942405",
        "2147943469",
        "2147943726",
        "2147943730",
        "2147943731",
        "2147944309",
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

    private static readonly string[] InvalidConfigurationTokens =
    [
        "invalid parameter",
        "invalidparameter",
        "invalid service account",
        "service does not exist",
        "win32 87",
        "win32 1057",
        "win32 1060",
        "0x80070057",
        "2147942487",
        "0x80041008",
        "2147749896",
        "0x80070421",
        "2147943457",
        "0x80070424",
        "2147943460"
    ];

    /// <summary>
    /// Slow service stop/start waits happen on completely ONLINE servers (e.g., heavy SQL Server
    /// crash recovery or Dynamics AX AOS startup). They must be treated as Transient (retryable)
    /// and must NEVER trip the Per-Server Unreachable Circuit Breaker.
    /// </summary>
    private static readonly string[] ServiceTransitionTimeoutTokens =
    [
        "waiting for service to reach",
        "service request timeout",
        "service start timed out",
        "service stop timed out",
        "start timed out",
        "stop timed out",
        "restart timed out",
        "time out has expired and the operation has not been completed"
    ];

    private static readonly string[] UnreachableTokens =
    [
        "rpc server is unavailable",
        "0x800706ba",
        "unreachable",
        "connection timed out",
        "wmi timeout",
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

        if (exception is SocketException)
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

        if (ContainsAny(combined, InvalidConfigurationTokens))
        {
            return FailureCategory.InvalidConfiguration;
        }

        // Check service-transition timeouts BEFORE generic TimeoutException / UnreachableTokens!
        if (exception?.GetType().FullName?.Equals("System.ServiceProcess.TimeoutException", StringComparison.Ordinal) == true ||
            ContainsAny(combined, ServiceTransitionTimeoutTokens))
        {
            return FailureCategory.Transient;
        }

        if (exception is TimeoutException || ContainsAny(combined, UnreachableTokens))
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
