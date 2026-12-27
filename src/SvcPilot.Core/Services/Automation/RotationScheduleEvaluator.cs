using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Pure, deterministic, time-zone-aware scheduler that decides whether to trigger a preferred-day
/// rotation (including cross-midnight windows), send a missed-window notice, send an emergency
/// expiration alert, send a critical lockout alert, or wait quietly.
/// </summary>
public static class RotationScheduleEvaluator
{
    private const int EmergencyAlertCooldownHours = AlertThrottleService.DefaultUrgentCooldownHours;
    private const int CriticalAlertCooldownHours = AlertThrottleService.DefaultCriticalCooldownHours;
    private const int MissedWindowCooldownHours = AlertThrottleService.DefaultMissedWindowCooldownHours;
    private const int MissedWindowGraceHours = 6;

    public static ScheduleDecision Evaluate(
        AutomationConfig config,
        AccountHealthInfo adHealth,
        AutomationRunState? lastRun,
        DateTime nowLocal)
    {
        if (!config.Enabled)
        {
            return new ScheduleDecision(ScheduleAction.None, "Automation is disabled in automation.json.");
        }

        if (!adHealth.IsFound)
        {
            return new ScheduleDecision(
                ScheduleAction.None,
                $"AD account lookup unavailable: {adHealth.StatusMessage}");
        }

        var nowUtc = nowLocal.Kind == DateTimeKind.Utc ? nowLocal : nowLocal.ToUniversalTime();
        var nowInScheduleTz = ConvertToScheduleTime(nowUtc, nowLocal, config.TimeZoneId);

        // 1. Account locked out, disabled, or flagged 'must change password at next logon' -> immediate alert
        // Uses independent Critical category so prior Aborted/Urgent alerts NEVER silence a real lockout!
        if (adHealth.IsLockedOut || !adHealth.IsEnabled || adHealth.PasswordMustChangeAtNextLogon)
        {
            var issue = adHealth.IsLockedOut
                ? "LOCKED OUT"
                : !adHealth.IsEnabled
                    ? "DISABLED"
                    : "flagged 'User must change password at next logon' (pwdLastSet=0)";
            var critFingerprint = AlertThrottleService.BuildFingerprint("critical", adHealth.AccountInput, issue);

            if (!AlertThrottleService.ShouldSendAlert(
                    lastRun,
                    AlertThrottleService.CategoryCritical,
                    critFingerprint,
                    nowUtc,
                    CriticalAlertCooldownHours,
                    fallbackToLegacyTimestamp: false))
            {
                return new ScheduleDecision(ScheduleAction.None, $"Critical account alert already sent within the last {CriticalAlertCooldownHours} hours.");
            }

            return new ScheduleDecision(
                ScheduleAction.SendAccountCriticalAlert,
                $"Account '{adHealth.AccountInput}' is currently {issue} in Active Directory.");
        }

        if (adHealth.IsGmsa || adHealth.PasswordNeverExpires || adHealth.DaysUntilPasswordExpires is not int daysLeft)
        {
            return new ScheduleDecision(
                ScheduleAction.None,
                "Account password does not expire or expiry date could not be determined.");
        }

        // 2. Idempotency guard: never rotate twice inside MinimumHoursBetweenRotations
        var minHours = Math.Clamp(config.MinimumHoursBetweenRotations, 1, 720);
        if (IsWithinCooldown(lastRun?.LastSuccessfulRotationUtc, nowUtc, minHours))
        {
            return new ScheduleDecision(
                ScheduleAction.None,
                $"Account was already rotated within the last {minHours} hour(s).");
        }

        // 3. Preferred maintenance day window (supports same-day AND cross-midnight windows like Fri 22:00 -> Sat 02:00)
        var startHour = Math.Clamp(config.RotationWindowStartHour, 0, 23);
        var endHour = Math.Clamp(config.RotationWindowEndHour, 0, 24);
        var preferredThreshold = Math.Clamp(
            config.RotateOnPreferredDayWhenDaysLeftAtMost,
            AutomationConfig.MinRotateWhenDaysLeft,
            AutomationConfig.MaxRotateWhenDaysLeft);

        if (IsInsidePreferredWindow(nowInScheduleTz, config.PreferredRotationDay, startHour, endHour) &&
            daysLeft <= preferredThreshold)
        {
            return new ScheduleDecision(
                ScheduleAction.RunScheduledRotation,
                $"Preferred {config.PreferredRotationDay} window ({startHour:D2}:00–{endHour:D2}:00) reached with {daysLeft} day(s) until password expiry.");
        }

        // 4. Daily emergency safety alert if expiry is imminent (<= 2 days) and preferred window was missed or aborted
        var emergencyThreshold = Math.Clamp(config.EmergencyAlertDaysLeftThreshold, 0, 14);
        if (daysLeft <= emergencyThreshold)
        {
            var urgentFingerprint = AlertThrottleService.BuildFingerprint(
                "urgent",
                adHealth.AccountInput,
                adHealth.PasswordExpiresOn?.ToString("yyyy-MM-dd") ?? daysLeft.ToString());

            if (!AlertThrottleService.ShouldSendAlert(
                    lastRun,
                    AlertThrottleService.CategoryUrgent,
                    urgentFingerprint,
                    nowUtc,
                    EmergencyAlertCooldownHours,
                    fallbackToLegacyTimestamp: true))
            {
                return new ScheduleDecision(ScheduleAction.None, $"Emergency expiry alert already sent within the last {EmergencyAlertCooldownHours} hours.");
            }

            return new ScheduleDecision(
                ScheduleAction.SendEmergencyExpiryAlert,
                $"URGENT: Password for '{adHealth.AccountInput}' expires in {daysLeft} day(s) ({adHealth.PasswordExpiresOn:yyyy-MM-dd}) outside the {config.PreferredRotationDay} rotation window.");
        }

        // 5. Missed-window notification: right after the preferred window closes while account was eligible to rotate
        var missedFingerprint = AlertThrottleService.BuildFingerprint(
            "missed",
            adHealth.AccountInput,
            nowInScheduleTz.ToString("yyyy-MM-dd"));
        if (config.NotifyOnMissedWindow &&
            daysLeft <= preferredThreshold &&
            IsWithinMissedWindowGracePeriod(nowInScheduleTz, config.PreferredRotationDay, startHour, endHour) &&
            AlertThrottleService.ShouldSendAlert(
                lastRun,
                AlertThrottleService.CategoryMissedWindow,
                missedFingerprint,
                nowUtc,
                MissedWindowCooldownHours,
                fallbackToLegacyTimestamp: true))
        {
            return new ScheduleDecision(
                ScheduleAction.SendMissedWindowAlert,
                $"Preferred {config.PreferredRotationDay} maintenance window ({startHour:D2}:00–{endHour:D2}:00) passed without rotating '{adHealth.AccountInput}' ({daysLeft} day(s) left). Verify VM uptime or previous pre-flight alerts.");
        }

        return new ScheduleDecision(
            ScheduleAction.None,
            $"No action needed ({daysLeft} day(s) left; next check for {config.PreferredRotationDay} rotation when <= {preferredThreshold} days remain).");
    }

    public static bool IsInsidePreferredWindow(
        DateTime nowInTz,
        DayOfWeek preferredDay,
        int startHour,
        int endHour)
    {
        if (startHour == endHour)
        {
            return nowInTz.DayOfWeek == preferredDay;
        }

        if (startHour < endHour)
        {
            // Normal same-day window, e.g., Friday 02:00 -> 05:00
            return nowInTz.DayOfWeek == preferredDay &&
                   nowInTz.Hour >= startHour &&
                   nowInTz.Hour < endHour;
        }

        // Cross-midnight window, e.g., Friday 22:00 -> Saturday 02:00
        var nextDay = (DayOfWeek)(((int)preferredDay + 1) % 7);
        return (nowInTz.DayOfWeek == preferredDay && nowInTz.Hour >= startHour) ||
               (nowInTz.DayOfWeek == nextDay && nowInTz.Hour < endHour);
    }

    private static bool IsWithinMissedWindowGracePeriod(
        DateTime nowInTz,
        DayOfWeek preferredDay,
        int startHour,
        int endHour)
    {
        if (startHour == endHour)
        {
            return false;
        }

        var windowEndDay = startHour < endHour
            ? preferredDay
            : (DayOfWeek)(((int)preferredDay + 1) % 7);
        var normalizedEndHour = endHour % 24;
        if (endHour == 24)
        {
            windowEndDay = (DayOfWeek)(((int)preferredDay + 1) % 7);
            normalizedEndHour = 0;
        }

        var daysSinceEndDay = ((int)nowInTz.DayOfWeek - (int)windowEndDay + 7) % 7;
        var windowEndDate = nowInTz.Date.AddDays(-daysSinceEndDay).AddHours(normalizedEndHour);
        var elapsed = nowInTz - windowEndDate;
        return elapsed >= TimeSpan.Zero && elapsed < TimeSpan.FromHours(MissedWindowGraceHours);
    }

    private static DateTime ConvertToScheduleTime(DateTime nowUtc, DateTime fallbackLocal, string? timeZoneId)
    {
        if (string.IsNullOrWhiteSpace(timeZoneId))
        {
            return fallbackLocal;
        }

        try
        {
            var tz = TimeZoneInfo.FindSystemTimeZoneById(timeZoneId.Trim());
            return TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(nowUtc, DateTimeKind.Utc), tz);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(RotationScheduleEvaluator), $"Invalid TimeZoneId '{timeZoneId}'; falling back to local VM time", ex);
            return fallbackLocal;
        }
    }

    private static bool IsWithinCooldown(DateTime? lastUtc, DateTime nowUtc, int cooldownHours) =>
        lastUtc.HasValue && (nowUtc - lastUtc.Value).TotalHours < cooldownHours;
}
