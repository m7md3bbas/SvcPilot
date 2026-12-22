using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Pure, deterministic scheduler that decides whether to trigger a Friday rotation,
/// send an emergency expiration alert, send a critical lockout alert, or wait quietly.
/// </summary>
public static class RotationScheduleEvaluator
{
    private const int EmergencyAlertCooldownHours = 12;
    private const int CriticalAlertCooldownHours = 6;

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

        var nowUtc = nowLocal.ToUniversalTime();

        // 1. Account locked out or disabled -> immediate alert (throttled to avoid alert spam)
        if (adHealth.IsLockedOut || !adHealth.IsEnabled)
        {
            if (IsWithinCooldown(lastRun?.LastAlertSentUtc, nowUtc, CriticalAlertCooldownHours))
            {
                return new ScheduleDecision(ScheduleAction.None, "Critical account alert already sent recently.");
            }

            var issue = adHealth.IsLockedOut ? "LOCKED OUT" : "DISABLED";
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

        // 3. Preferred maintenance day window (e.g., Friday 02:00 - 05:00 when <= 7 days remain)
        var startHour = Math.Clamp(config.RotationWindowStartHour, 0, 23);
        var endHour = Math.Clamp(config.RotationWindowEndHour, 1, 24);
        var inPreferredDay = nowLocal.DayOfWeek == config.PreferredRotationDay;
        var inWindow = startHour < endHour
            ? nowLocal.Hour >= startHour && nowLocal.Hour < endHour
            : nowLocal.Hour >= startHour || nowLocal.Hour < endHour;

        var preferredThreshold = Math.Clamp(config.RotateOnPreferredDayWhenDaysLeftAtMost, 1, 30);

        if (inPreferredDay && inWindow && daysLeft <= preferredThreshold)
        {
            return new ScheduleDecision(
                ScheduleAction.RunScheduledRotation,
                $"Preferred {config.PreferredRotationDay} window ({startHour:D2}:00–{endHour:D2}:00) reached with {daysLeft} day(s) until password expiry.");
        }

        // 4. Daily emergency safety alert if expiry is imminent (<= 2 days) and Friday was missed or aborted
        var emergencyThreshold = Math.Clamp(config.EmergencyAlertDaysLeftThreshold, 0, 14);
        if (daysLeft <= emergencyThreshold)
        {
            if (IsWithinCooldown(lastRun?.LastAlertSentUtc, nowUtc, EmergencyAlertCooldownHours))
            {
                return new ScheduleDecision(ScheduleAction.None, "Emergency expiry alert already sent within the last 12 hours.");
            }

            return new ScheduleDecision(
                ScheduleAction.SendEmergencyExpiryAlert,
                $"URGENT: Password for '{adHealth.AccountInput}' expires in {daysLeft} day(s) ({adHealth.PasswordExpiresOn:yyyy-MM-dd}) outside the {config.PreferredRotationDay} rotation window.");
        }

        return new ScheduleDecision(
            ScheduleAction.None,
            $"No action needed ({daysLeft} day(s) left; next check for {config.PreferredRotationDay} rotation when <= {preferredThreshold} days remain).");
    }

    private static bool IsWithinCooldown(DateTime? lastUtc, DateTime nowUtc, int cooldownHours) =>
        lastUtc.HasValue && (nowUtc - lastUtc.Value).TotalHours < cooldownHours;
}
