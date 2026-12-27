using System.Net;
using System.Text;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

public interface IAutomationNotifier
{
    Task<(bool Sent, string StatusMessage)> SendReportAsync(
        AutomationConfig config,
        AutomationRunReport report,
        ReadOnlyMemory<char> rotatedPasswordIfAllowed,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Formats clear, human-readable Outlook/HTML and plain-text reports for IT teams.
/// Pure string formatting in SvcPilot.Core (zero network calls) so desktop SvcPilot.exe stays 100% offline.
/// </summary>
public static class EmailReportFormatter
{
    public static string BuildSubject(AutomationRunReport report)
    {
        var acct = string.IsNullOrWhiteSpace(report.TargetAccount) ? "Service Account" : report.TargetAccount;
        if (report.Status == AutomationRunStatus.Succeeded && !report.AdPasswordRotated && report.TotalServicesTargeted == 0)
        {
            return $"[SvcPilot TEST] Email notification test succeeded — {acct}";
        }

        if (report.WasReconciliationResume)
        {
            return report.Status == AutomationRunStatus.Succeeded
                ? $"[SvcPilot RECONCILED] All remaining service(s) updated & verified Running — {acct}"
                : $"[SvcPilot INCOMPLETE JOB] {report.RemainingIncompleteCount} service(s) still pending (reconcile #{report.ReconciliationAttempt}) — {acct}";
        }

        return report.Status switch
        {
            AutomationRunStatus.Succeeded => report.AdPasswordRotated
                ? (report.PostVerificationPerformed
                    ? $"[SvcPilot OK] Password rotated & {report.ServicesSucceeded} service(s) verified Running — {acct}"
                    : $"[SvcPilot OK] Password rotated & {report.ServicesSucceeded} service(s) updated — {acct}")
                : $"[SvcPilot OK] {report.ServicesSucceeded} service(s) updated — {acct}",
            AutomationRunStatus.PartialFailure =>
                $"[SvcPilot ACTION REQUIRED] {report.ServicesFailed} service failure(s) after {(report.AdPasswordRotated ? "rotation" : "update")} — {acct}",
            AutomationRunStatus.AbortedBeforeAdChange =>
                $"[SvcPilot ABORTED] Rotation skipped before AD change — {acct}",
            AutomationRunStatus.EmergencyAlertSent =>
                $"[SvcPilot URGENT] Password expires in {report.DaysUntilPasswordExpires} day(s) — {acct}",
            AutomationRunStatus.CriticalAlertSent =>
                $"[SvcPilot CRITICAL] Account locked out or disabled — {acct}",
            _ =>
                $"[SvcPilot ALERT] Automation run error — {acct}"
        };
    }

    public static string BuildHtmlBody(
        AutomationConfig config,
        AutomationRunReport report,
        ReadOnlySpan<char> rotatedPasswordIfAllowed)
    {
        var isTestEmail = report.Status == AutomationRunStatus.Succeeded &&
                          !report.AdPasswordRotated &&
                          report.TotalServicesTargeted == 0;

        var (bannerBg, bannerBorder, bannerFg, title) = isTestEmail
            ? ("#ECFDF5", "#A7F3D0", "#065F46", "Email Notification Test Succeeded")
            : report.WasReconciliationResume && report.Status == AutomationRunStatus.Succeeded
                ? ("#ECFDF5", "#A7F3D0", "#065F46", "Reconciliation Complete — All Remaining Services Updated & Verified")
            : report.WasReconciliationResume && report.Status == AutomationRunStatus.PartialFailure
                ? ("#FEF2F2", "#FECACA", "#991B1B", "Incomplete Rotation Job — Automatic Reconciliation Still Has Pending Services")
            : report.Status switch
        {
            AutomationRunStatus.Succeeded => report.AdPasswordRotated
                ? ("#ECFDF5", "#A7F3D0", "#065F46", report.PostVerificationPerformed
                    ? "Rotation Complete — All Services Verified Running"
                    : "Rotation Complete — All Services Updated")
                : ("#ECFDF5", "#A7F3D0", "#065F46", "Batch Update Complete — All Services Updated"),
            AutomationRunStatus.PartialFailure => ("#FEF2F2", "#FECACA", "#991B1B", "Action Required — One or More Services Failed"),
            AutomationRunStatus.AbortedBeforeAdChange => ("#FFFBEB", "#FDE68A", "#92400E", "Rotation Aborted Safely Before Changing Active Directory"),
            AutomationRunStatus.EmergencyAlertSent => ("#FFFBEB", "#FDE68A", "#92400E", "Urgent — Service Account Password Expiring Soon"),
            AutomationRunStatus.CriticalAlertSent => ("#FEF2F2", "#FECACA", "#991B1B", "Critical — Active Directory Account Locked Out or Disabled"),
            _ => ("#FEF2F2", "#FECACA", "#991B1B", "SvcPilot Automation Error")
        };

        var sb = new StringBuilder(2048);
        sb.AppendLine("<!DOCTYPE html><html><body style=\"font-family:'Segoe UI',Arial,sans-serif;color:#111827;font-size:14px;line-height:1.5;\">");
        sb.AppendLine($"<div style=\"background:{bannerBg};border:1px solid {bannerBorder};border-radius:8px;padding:14px 18px;margin-bottom:16px;\">");
        sb.AppendLine($"<div style=\"font-size:16px;font-weight:700;color:{bannerFg};\">{Enc(title)}</div>");
        sb.AppendLine($"<div style=\"margin-top:4px;color:{bannerFg};\">{Enc(report.Summary)}</div>");
        sb.AppendLine("</div>");

        sb.AppendLine("<table style=\"border-collapse:collapse;width:100%;max-width:720px;margin-bottom:16px;\">");
        AppendKvRow(sb, "Account", report.TargetAccount);
        if (!string.IsNullOrWhiteSpace(report.JobId))
        {
            AppendKvRow(sb, "Job ID", report.WasReconciliationResume
                ? $"{report.JobId} (Reconciliation Attempt #{report.ReconciliationAttempt})"
                : report.JobId);
        }

        AppendKvRow(sb, "Run Time", $"{report.StartedAt:yyyy-MM-dd HH:mm:ss} → {report.CompletedAt:HH:mm:ss} ({Math.Max(1, (int)(report.CompletedAt - report.StartedAt).TotalSeconds)}s)");
        AppendKvRow(sb, "AD Password Changed", report.AdPasswordRotated
            ? (report.PostVerificationPerformed ? "Yes (20-char Strong password)" : "Yes")
            : (report.WasReconciliationResume ? "No (reusing previously rotated password from vault)" : "No (AD untouched)"));
        if (report.NextPasswordExpiresOn is DateTime nextExp)
        {
            AppendKvRow(sb, "Next Expiry", $"{nextExp:yyyy-MM-dd} ({report.DaysUntilPasswordExpires} day(s) left)");
        }

        if (report.TotalServicesTargeted > 0)
        {
            var policyNotes = new List<string>();
            if (report.ServicesPasswordOnly > 0)
            {
                policyNotes.Add($"{report.ServicesPasswordOnly} password-only");
            }

            if (report.ServicesExcludedByPolicy > 0)
            {
                policyNotes.Add($"{report.ServicesExcludedByPolicy} excluded by policy");
            }

            var policySuffix = policyNotes.Count > 0 ? $" ({string.Join(", ", policyNotes)})" : string.Empty;
            AppendKvRow(sb, "Services Summary",
                $"{report.ServicesSucceeded} succeeded, {report.ServicesFailed} failed, {report.ServicesSkippedGmsa} skipped (gMSA) across {report.TotalServersChecked} server(s) ({report.WavesExecuted} wave(s)){policySuffix}");
        }

        if (report.PostVerificationPerformed)
        {
            var verifyText = report.PostVerificationPassed
                ? (report.ServicesRecoveredOnPostCheck > 0
                    ? $"Passed ({report.ServicesRecoveredOnPostCheck} service(s) auto-recovered on post-check retry)"
                    : "Passed — all Automatic services verified Running")
                : "FAILED — see failed services table below";
            AppendKvRow(sb, "Post-Rotation Health Check", verifyText);
        }

        if (report.CircuitBreakerTripped && !string.IsNullOrWhiteSpace(report.CircuitBreakerReason))
        {
            AppendKvRow(sb, "Circuit Breaker", report.CircuitBreakerReason);
        }

        sb.AppendLine("</table>");

        if (config.Email.IncludeNewPasswordInEmail && report.AdPasswordRotated && !rotatedPasswordIfAllowed.IsEmpty)
        {
            var pwdText = new string(rotatedPasswordIfAllowed);
            sb.AppendLine("<div style=\"background:#F8FAFC;border:1px solid #CBD5E1;border-radius:6px;padding:12px 16px;margin-bottom:16px;\">");
            sb.AppendLine("<div style=\"font-weight:700;margin-bottom:4px;\">New Service Account Password (Confidential — IT Team Only)</div>");
            sb.AppendLine($"<div style=\"font-family:Consolas,monospace;font-size:15px;background:#FFFFFF;border:1px solid #E2E8F0;padding:8px 10px;border-radius:4px;\">{Enc(pwdText)}</div>");
            sb.AppendLine("</div>");
        }

        if (report.EscalationFinalNotice)
        {
            sb.AppendLine("<div style=\"background:#FFFBEB;border:1px solid #FDE68A;border-radius:6px;padding:10px 14px;margin-bottom:16px;color:#92400E;font-size:13px;\">");
            sb.AppendLine("<strong>Alert cap reached — no further repeated emails will be sent for this job.</strong> ");
            sb.AppendLine("Open <em>SvcPilot → VM Automation</em> to click <strong>Retry Remaining Now</strong>, <strong>Exclude Failed &amp; Dismiss</strong>, or <strong>Dismiss Job</strong>.");
            sb.AppendLine("</div>");
        }

        if (report.PolicyWarnings.Count > 0)
        {
            sb.AppendLine("<div style=\"background:#FFFBEB;border:1px solid #FDE68A;border-radius:6px;padding:10px 14px;margin-bottom:16px;color:#92400E;font-size:12.5px;\">");
            sb.AppendLine("<div style=\"font-weight:700;margin-bottom:4px;\">Service Policy Warnings</div><ul style=\"margin:0;padding-left:18px;\">");
            foreach (var warning in report.PolicyWarnings)
            {
                sb.AppendLine($"<li>{Enc(warning)}</li>");
            }
            sb.AppendLine("</ul></div>");
        }

        if (report.Failures.Count > 0)
        {
            sb.AppendLine("<h3 style=\"color:#991B1B;margin:16px 0 8px 0;\">Failed / Stopped Services Requiring Attention</h3>");
            sb.AppendLine("<table style=\"border-collapse:collapse;width:100%;font-size:13px;\">");
            sb.AppendLine("<tr style=\"background:#F3F4F6;text-align:left;\">");
            sb.AppendLine("<th style=\"border:1px solid #E5E7EB;padding:8px;\">Wave</th>");
            sb.AppendLine("<th style=\"border:1px solid #E5E7EB;padding:8px;\">Server</th>");
            sb.AppendLine("<th style=\"border:1px solid #E5E7EB;padding:8px;\">Service</th>");
            sb.AppendLine("<th style=\"border:1px solid #E5E7EB;padding:8px;\">State</th>");
            sb.AppendLine("<th style=\"border:1px solid #E5E7EB;padding:8px;\">Reason &amp; Suggested Action</th>");
            sb.AppendLine("</tr>");

            foreach (var f in report.Failures)
            {
                var srv = string.IsNullOrWhiteSpace(f.ServerLabel) || f.ServerLabel.Equals(f.ServerName, StringComparison.OrdinalIgnoreCase)
                    ? f.ServerName
                    : $"{f.ServerLabel} ({f.ServerName})";
                var svc = string.IsNullOrWhiteSpace(f.DisplayName) ? f.ServiceName : $"{f.DisplayName} ({f.ServiceName})";
                var detail = string.IsNullOrWhiteSpace(f.SuggestedAction)
                    ? f.ErrorMessage
                    : $"{f.ErrorMessage} — Next step: {f.SuggestedAction}";

                sb.AppendLine("<tr>");
                sb.AppendLine($"<td style=\"border:1px solid #E5E7EB;padding:8px;\">Wave {f.Wave}</td>");
                sb.AppendLine($"<td style=\"border:1px solid #E5E7EB;padding:8px;font-weight:600;\">{Enc(srv)}</td>");
                sb.AppendLine($"<td style=\"border:1px solid #E5E7EB;padding:8px;\">{Enc(svc)}</td>");
                sb.AppendLine($"<td style=\"border:1px solid #E5E7EB;padding:8px;color:#B91C1C;font-weight:600;\">{Enc(f.CurrentState)}</td>");
                sb.AppendLine($"<td style=\"border:1px solid #E5E7EB;padding:8px;\">{Enc(detail)}</td>");
                sb.AppendLine("</tr>");
            }

            sb.AppendLine("</table>");
            sb.AppendLine("<p style=\"color:#4B5563;font-size:12px;margin:8px 0 0 0;\"><strong>Tip:</strong> If any service above is intentionally stopped or non-critical, set it to <em>Password Only</em> (updates password without restarting/alerting) or <em>Excluded</em> under <em>SvcPilot → VM Automation → Service Health &amp; Rotation Policy</em>.</p>");
        }

        if (!string.IsNullOrWhiteSpace(report.AuditCsvPath))
        {
            sb.AppendLine($"<p style=\"color:#6B7280;font-size:12px;margin-top:14px;\">Audit CSV on VM: <code>{Enc(report.AuditCsvPath)}</code></p>");
        }

        sb.AppendLine("<p style=\"color:#9CA3AF;font-size:11px;margin-top:16px;\">Sent automatically by SvcPilot Automation Service.</p>");
        sb.AppendLine("</body></html>");
        return sb.ToString();
    }

    public static string BuildUpdateAvailableSubject(ReleaseUpdateInfo info) =>
        $"[SvcPilot UPDATE] New release v{info.LatestVersion} available (installed: v{info.CurrentVersion}) — {Environment.MachineName}";

    public static string BuildUpdateAvailableHtmlBody(ReleaseUpdateInfo info, string machineName)
    {
        var host = string.IsNullOrWhiteSpace(machineName) ? Environment.MachineName : machineName;
        var installerFile = string.IsNullOrWhiteSpace(info.InstallerFileName)
            ? $"SvcPilot-Setup-v{info.LatestVersion}-win-x64.exe"
            : info.InstallerFileName;

        var pushCmd = string.IsNullOrWhiteSpace(info.InstallerSha256)
            ? $".\\scripts\\Update-SvcPilotRemote.ps1 -Computers \"{host}\" -InstallerPath \"C:\\Path\\To\\{installerFile}\""
            : $".\\scripts\\Update-SvcPilotRemote.ps1 -Computers \"{host}\" -InstallerPath \"C:\\Path\\To\\{installerFile}\" -ExpectedSha256 \"{info.InstallerSha256}\"";

        var sb = new StringBuilder(1536);
        sb.AppendLine("<!DOCTYPE html><html><body style=\"font-family:'Segoe UI',Arial,sans-serif;color:#111827;font-size:14px;line-height:1.5;\">");
        sb.AppendLine("<div style=\"background:#EFF6FF;border:1px solid #BFDBFE;border-radius:8px;padding:14px 18px;margin-bottom:16px;\">");
        sb.AppendLine($"<div style=\"font-size:16px;font-weight:700;color:#1E40AF;\">New SvcPilot Release Available: v{Enc(info.LatestVersion)}</div>");
        sb.AppendLine("<div style=\"margin-top:4px;color:#1E40AF;\">Read-only notification only — SvcPilot never auto-downloads or auto-installs unsigned binaries in the background.</div>");
        sb.AppendLine("</div>");

        sb.AppendLine("<table style=\"border-collapse:collapse;width:100%;max-width:740px;margin-bottom:16px;\">");
        AppendKvRow(sb, "Management VM", host);
        AppendKvRow(sb, "Installed Version", $"v{info.CurrentVersion}");
        AppendKvRow(sb, "Latest Release", string.IsNullOrWhiteSpace(info.ReleaseName) ? $"v{info.LatestVersion}" : $"{info.ReleaseName} (v{info.LatestVersion})");
        if (info.PublishedAtUtc is DateTime pub)
        {
            AppendKvRow(sb, "Published (UTC)", $"{pub:yyyy-MM-dd HH:mm} UTC");
        }

        if (!string.IsNullOrWhiteSpace(info.ReleaseUrl))
        {
            sb.AppendLine("<tr>");
            sb.AppendLine("<td style=\"border-bottom:1px solid #E5E7EB;padding:6px 12px 6px 0;font-weight:600;color:#374151;width:210px;\">Release Page</td>");
            sb.AppendLine($"<td style=\"border-bottom:1px solid #E5E7EB;padding:6px 0;\"><a href=\"{Enc(info.ReleaseUrl)}\">{Enc(info.ReleaseUrl)}</a></td>");
            sb.AppendLine("</tr>");
        }

        if (!string.IsNullOrWhiteSpace(info.InstallerDownloadUrl))
        {
            AppendKvRow(sb, "Installer Asset", info.InstallerDownloadUrl);
        }

        if (!string.IsNullOrWhiteSpace(info.InstallerSha256))
        {
            AppendKvRow(sb, "Installer SHA-256", info.InstallerSha256);
        }

        sb.AppendLine("</table>");

        if (!string.IsNullOrWhiteSpace(info.ReleaseNotesSummary))
        {
            sb.AppendLine("<div style=\"background:#F9FAFB;border:1px solid #E5E7EB;border-radius:6px;padding:12px 14px;margin-bottom:16px;\">");
            sb.AppendLine("<div style=\"font-weight:700;margin-bottom:6px;color:#374151;\">Release Highlights</div>");
            sb.AppendLine($"<pre style=\"margin:0;white-space:pre-wrap;font-family:'Segoe UI',Arial,sans-serif;font-size:13px;color:#374151;\">{Enc(info.ReleaseNotesSummary)}</pre>");
            sb.AppendLine("</div>");
        }

        sb.AppendLine("<div style=\"background:#F8FAFC;border:1px solid #CBD5E1;border-radius:6px;padding:12px 14px;margin-bottom:14px;\">");
        sb.AppendLine("<div style=\"font-weight:700;margin-bottom:6px;color:#111827;\">How to Upgrade Safely (Admin-Initiated Silent Push)</div>");
        sb.AppendLine("<div style=\"font-size:12.5px;color:#4B5563;margin-bottom:6px;\">Run from your IT workstation after downloading and reviewing the installer:</div>");
        sb.AppendLine($"<div style=\"font-family:Consolas,monospace;font-size:12.5px;background:#FFFFFF;border:1px solid #E2E8F0;padding:8px 10px;border-radius:4px;\">{Enc(pushCmd)}</div>");
        sb.AppendLine("</div>");

        sb.AppendLine("<p style=\"color:#9CA3AF;font-size:11px;margin-top:16px;\">Sent automatically by SvcPilot Automation Service (passive read-only update check — you will not be alerted again for this version).</p>");
        sb.AppendLine("</body></html>");
        return sb.ToString();
    }

    /// <summary>
    /// Guards <c>SvcPilot.Service.exe --send-batch-report</c> against emailing a stale password from
    /// <c>vault.dpapi</c>: the vaulted secret may only be attached when emailing passwords is enabled,
    /// AD actually rotated, and the caller confirmed <c>vault.dpapi</c> was updated with the new secret.
    /// </summary>
    public static bool ShouldIncludeVaultPasswordInManualReport(AutomationConfig config, AutomationRunReport report) =>
        config.Email.IncludeNewPasswordInEmail &&
        report.AdPasswordRotated &&
        report.VaultUpdatedAfterRotation;

    /// <summary>
    /// Converts a completed manual Desktop <see cref="BatchUpdateReport"/> into a non-sensitive
    /// <see cref="AutomationRunReport"/> (containing zero passwords) so <c>SvcPilot.Service.exe</c>
    /// can email IT recipients and audit the run while keeping <c>SvcPilot.exe</c> 100% offline.
    /// </summary>
    public static AutomationRunReport BuildFromManualBatchReport(
        BatchUpdateReport batchReport,
        string targetAccount,
        IReadOnlyList<TargetServer> servers,
        string? auditCsvPath,
        AccountHealthInfo? updatedAdHealth,
        bool vaultSynced)
    {
        var touchedServers = batchReport.Outcomes
            .Select(o => o.ServerName)
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Count();

        var adRotated = batchReport.AdPasswordChangePerformed && batchReport.AdPasswordChangeSucceeded;
        var abortedBeforeAd = batchReport.LockBlocked ||
            (batchReport.AdPasswordChangePerformed && !batchReport.AdPasswordChangeSucceeded);

        var status = abortedBeforeAd
            ? AutomationRunStatus.AbortedBeforeAdChange
            : (batchReport.FailedCount == 0 && !batchReport.CircuitBreakerTripped
                ? AutomationRunStatus.Succeeded
                : AutomationRunStatus.PartialFailure);

        var report = new AutomationRunReport
        {
            StartedAt = batchReport.StartedAt,
            CompletedAt = batchReport.CompletedAt,
            TargetAccount = targetAccount,
            Status = status,
            AdPasswordRotated = adRotated,
            VaultUpdatedAfterRotation = vaultSynced,
            TotalServersChecked = touchedServers,
            TotalServicesTargeted = batchReport.TotalTargeted,
            ServicesSucceeded = batchReport.SucceededCount,
            ServicesFailed = batchReport.FailedCount,
            ServicesSkippedGmsa = batchReport.SkippedCount,
            WavesExecuted = batchReport.WavesExecuted,
            TotalRetries = batchReport.TotalRetryCount,
            CircuitBreakerTripped = batchReport.CircuitBreakerTripped,
            CircuitBreakerReason = batchReport.CircuitBreakerReason,
            AuditCsvPath = auditCsvPath,
            NextPasswordExpiresOn = updatedAdHealth?.IsFound == true ? updatedAdHealth.PasswordExpiresOn : null,
            DaysUntilPasswordExpires = updatedAdHealth?.IsFound == true ? updatedAdHealth.DaysUntilPasswordExpires : null
        };

        var labelByHost = servers
            .GroupBy(s => s.Hostname, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().EffectiveLabel, StringComparer.OrdinalIgnoreCase);

        foreach (var failed in batchReport.Outcomes.Where(o => !o.Success && !o.Skipped))
        {
            report.Failures.Add(new ServiceFailureDetail
            {
                ServerName = failed.ServerName,
                ServerLabel = labelByHost.TryGetValue(failed.ServerName, out var lbl) ? lbl : failed.ServerName,
                Wave = TargetServer.NormalizeWave(failed.ExecutionWave),
                ServiceName = failed.ServiceName,
                DisplayName = failed.DisplayName,
                CurrentState = failed.AfterState,
                Attempts = Math.Max(1, failed.Attempts),
                ErrorMessage = failed.Message,
                SuggestedAction = BuildSuggestedAction(failed.Message)
            });
        }

        report.Summary = status switch
        {
            AutomationRunStatus.AbortedBeforeAdChange =>
                $"Manual update aborted before changing AD for '{targetAccount}': {(batchReport.LockBlocked ? batchReport.LockStatusMessage : batchReport.AdPasswordChangeMessage)}",
            AutomationRunStatus.Succeeded =>
                $"{(adRotated ? "Manual rotation" : "Manual credential update")} completed for '{targetAccount}' from {Environment.MachineName}. {batchReport.SucceededCount} service(s) across {touchedServers} server(s) updated{(vaultSynced ? " and machine vault synced" : string.Empty)}.",
            _ =>
                $"{(adRotated ? "Manual rotation" : "Manual credential update")} for '{targetAccount}' from {Environment.MachineName} finished with {batchReport.FailedCount} failure(s) ({batchReport.SucceededCount}/{batchReport.TotalTargeted} succeeded)."
        };

        return report;
    }

    public static string BuildSuggestedAction(string errorMessage)
    {
        var category = ResilienceClassifier.Classify(errorMessage);
        return category switch
        {
            FailureCategory.AuthenticationOrLockout =>
                "Verify account is unlocked in AD and check whether the service has the updated password.",
            FailureCategory.ServerUnreachable =>
                "Check server power, VPN/firewall (TCP 135 + WMI), and ensure Windows Management Instrumentation is running.",
            FailureCategory.SafetyBlocked =>
                "Check SQL Server Configuration Manager / SQL WMI provider or service StartMode (Disabled/gMSA).",
            FailureCategory.InvalidConfiguration =>
                "Verify the service account format (SQL Server WMI requires DOMAIN\\username rather than user@domain) and confirm the account exists with 'Log on as a service' rights.",
            _ =>
                "Inspect Windows Event Viewer (System log Events 7000/7024/7031) on the target server and start the service after verifying dependencies (e.g., SQL Server)."
        };
    }

    private static void AppendKvRow(StringBuilder sb, string key, string value)
    {
        sb.AppendLine("<tr>");
        sb.AppendLine($"<td style=\"border-bottom:1px solid #E5E7EB;padding:6px 12px 6px 0;font-weight:600;color:#374151;width:210px;\">{Enc(key)}</td>");
        sb.AppendLine($"<td style=\"border-bottom:1px solid #E5E7EB;padding:6px 0;color:#111827;\">{Enc(value)}</td>");
        sb.AppendLine("</tr>");
    }

    private static string Enc(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);
}
