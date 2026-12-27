using System.Security.Cryptography;
using System.Text;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Unified per-category + fingerprint alert rate limiter persisted in <see cref="AutomationRunState.AlertStates"/>.
/// Prevents repeated spam from identical failures while ensuring escalations (e.g., AD lockout)
/// or newly changed failure reasons ALWAYS break through immediately.
/// </summary>
public static class AlertThrottleService
{
    public const string CategoryAborted = "Aborted";
    public const string CategoryCritical = "Critical";
    public const string CategoryUrgent = "Urgent";
    public const string CategoryMissedWindow = "MissedWindow";

    public const int DefaultAbortedCooldownHours = 12;
    public const int DefaultCriticalCooldownHours = 24;
    public const int DefaultUrgentCooldownHours = 24;
    public const int DefaultMissedWindowCooldownHours = 12;

    /// <summary>
    /// Returns true if an alert for <paramref name="category"/> and <paramref name="fingerprint"/>
    /// should be sent now; returns false if an identical alert was already sent within <paramref name="cooldownHours"/>.
    /// Different fingerprints in the same category always break through immediately.
    /// </summary>
    public static bool ShouldSendAlert(
        AutomationRunState? state,
        string category,
        string fingerprint,
        DateTime nowUtc,
        int cooldownHours,
        bool fallbackToLegacyTimestamp = false)
    {
        if (state is null)
        {
            return true;
        }

        var normalizedFp = NormalizeFingerprint(fingerprint);
        if (state.AlertStates is not null &&
            state.AlertStates.TryGetValue(category, out var entry))
        {
            // Different failure reason/scope always breaks through immediately!
            if (!string.Equals(entry.Fingerprint, normalizedFp, StringComparison.Ordinal))
            {
                return true;
            }

            return (nowUtc - entry.LastSentUtc).TotalHours >= cooldownHours;
        }

        // Backward compatibility with legacy state files that only populated LastAlertSentUtc
        if (fallbackToLegacyTimestamp &&
            (state.AlertStates is null || state.AlertStates.Count == 0) &&
            state.LastAlertSentUtc.HasValue)
        {
            return (nowUtc - state.LastAlertSentUtc.Value).TotalHours >= cooldownHours;
        }

        return true;
    }

    public static void RecordAlertSent(
        AutomationRunState state,
        string category,
        string fingerprint,
        DateTime nowUtc)
    {
        state.AlertStates ??= new Dictionary<string, AlertThrottleEntry>(StringComparer.OrdinalIgnoreCase);
        var normalizedFp = NormalizeFingerprint(fingerprint);

        if (state.AlertStates.TryGetValue(category, out var existing) &&
            string.Equals(existing.Fingerprint, normalizedFp, StringComparison.Ordinal))
        {
            existing.LastSentUtc = nowUtc;
            existing.SendCount++;
        }
        else
        {
            state.AlertStates[category] = new AlertThrottleEntry
            {
                Fingerprint = normalizedFp,
                LastSentUtc = nowUtc,
                SendCount = 1
            };
        }

        state.LastAlertSentUtc = nowUtc;
    }

    public static void ResetAll(AutomationRunState state)
    {
        state.AlertStates?.Clear();
    }

    public static void ResetCategory(AutomationRunState state, string category)
    {
        state.AlertStates?.Remove(category);
    }

    public static string BuildFingerprint(params string?[] parts)
    {
        var raw = string.Join("|", parts.Select(p => (p ?? string.Empty).Trim().ToLowerInvariant()));
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexString(hash)[..16];
    }

    private static string NormalizeFingerprint(string? fp) =>
        string.IsNullOrWhiteSpace(fp) ? "default" : fp.Trim();
}
