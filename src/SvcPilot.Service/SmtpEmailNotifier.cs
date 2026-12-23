using System.Net;
using System.Net.Mail;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Service;

/// <summary>
/// Sends Outlook/Exchange/Microsoft 365 HTML email reports via SMTP.
/// Lives strictly inside SvcPilot.Service so the portable desktop GUI (SvcPilot.exe) stays 100% offline.
/// </summary>
public sealed class SmtpEmailNotifier : IAutomationNotifier
{
    private readonly IMachineVaultStore _vault;

    public SmtpEmailNotifier(IMachineVaultStore vault)
    {
        _vault = vault;
    }

    public async Task<(bool Sent, string StatusMessage)> SendReportAsync(
        AutomationConfig config,
        AutomationRunReport report,
        ReadOnlyMemory<char> rotatedPasswordIfAllowed,
        CancellationToken cancellationToken = default)
    {
        var subject = EmailReportFormatter.BuildSubject(report);
        var htmlBody = EmailReportFormatter.BuildHtmlBody(config, report, rotatedPasswordIfAllowed.Span);
        var highPriority = report.Status is AutomationRunStatus.PartialFailure
            or AutomationRunStatus.CriticalAlertSent
            or AutomationRunStatus.EmergencyAlertSent
            or AutomationRunStatus.Error;
        var attachmentPath = config.Email.AttachAuditCsv &&
                             !string.IsNullOrWhiteSpace(report.AuditCsvPath) &&
                             File.Exists(report.AuditCsvPath)
            ? report.AuditCsvPath
            : null;

        var result = await SendHtmlEmailAsync(
            config.Email,
            subject,
            htmlBody,
            highPriority,
            attachmentPath,
            cancellationToken);

        if (result.Sent &&
            config.Email.IncludeNewPasswordInEmail &&
            report.AdPasswordRotated &&
            !rotatedPasswordIfAllowed.IsEmpty)
        {
            var recipientCount = config.Email.ToAddresses.Count(a => !string.IsNullOrWhiteSpace(a));
            WindowsEventAudit.WritePasswordEmailedAudit(report.TargetAccount, recipientCount, config.Email.SmtpHost);
        }

        return result;
    }

    public Task<(bool Sent, string StatusMessage)> SendUpdateAvailableEmailAsync(
        AutomationConfig config,
        ReleaseUpdateInfo info,
        CancellationToken cancellationToken = default)
    {
        var subject = EmailReportFormatter.BuildUpdateAvailableSubject(info);
        var htmlBody = EmailReportFormatter.BuildUpdateAvailableHtmlBody(info, Environment.MachineName);
        return SendHtmlEmailAsync(
            config.Email,
            subject,
            htmlBody,
            highPriority: false,
            attachmentPath: null,
            cancellationToken);
    }

    private async Task<(bool Sent, string StatusMessage)> SendHtmlEmailAsync(
        EmailNotificationConfig email,
        string subject,
        string htmlBody,
        bool highPriority,
        string? attachmentPath,
        CancellationToken cancellationToken)
    {
        if (!email.Enabled)
        {
            return (false, "Email notifications disabled.");
        }

        if (string.IsNullOrWhiteSpace(email.SmtpHost) ||
            string.IsNullOrWhiteSpace(email.FromAddress) ||
            email.ToAddresses.Count == 0)
        {
            return (false, "Email notification skipped: configure SmtpHost, FromAddress, and ToAddresses in automation.json.");
        }

        using var message = new MailMessage
        {
            From = new MailAddress(email.FromAddress.Trim(), "SvcPilot Automation"),
            Subject = subject,
            Body = htmlBody,
            IsBodyHtml = true,
            Priority = highPriority ? MailPriority.High : MailPriority.Normal
        };

        var recipientCount = 0;
        foreach (var to in email.ToAddresses)
        {
            if (!string.IsNullOrWhiteSpace(to))
            {
                message.To.Add(to.Trim());
                recipientCount++;
            }
        }

        if (recipientCount == 0)
        {
            return (false, "Email notification skipped: no valid recipient addresses.");
        }

        if (!string.IsNullOrWhiteSpace(attachmentPath) && File.Exists(attachmentPath))
        {
            message.Attachments.Add(new Attachment(attachmentPath));
        }

        using var smtp = new SmtpClient(email.SmtpHost.Trim(), Math.Clamp(email.SmtpPort, 1, 65535))
        {
            EnableSsl = email.UseStartTls,
            DeliveryMethod = SmtpDeliveryMethod.Network,
            Timeout = 30_000
        };

        const int maxSendAttempts = 3;
        char[] smtpPwdChars = Array.Empty<char>();
        try
        {
            if (!string.IsNullOrWhiteSpace(email.SmtpUsername))
            {
                if (_vault.TryGetSecret(MachineVaultStore.SlotSmtpAuth, out _, out smtpPwdChars) &&
                    smtpPwdChars.Length > 0)
                {
                    smtp.UseDefaultCredentials = false;
                    smtp.Credentials = new NetworkCredential(email.SmtpUsername.Trim(), new string(smtpPwdChars));
                }
                else
                {
                    return (false, "SMTP username is set in automation.json, but no SMTP password is saved in vault. Run 'SvcPilot.Service.exe --set-smtp-password'.");
                }
            }
            else
            {
                // Empty SmtpUsername explicitly selects unauthenticated internal SMTP relay / Direct Send
                smtp.UseDefaultCredentials = false;
            }

            for (var attempt = 1; attempt <= maxSendAttempts; attempt++)
            {
                try
                {
                    await smtp.SendMailAsync(message, cancellationToken);
                    var retryNote = attempt > 1 ? $" (succeeded on attempt {attempt}/{maxSendAttempts})" : string.Empty;
                    return (true, $"Sent Outlook/SMTP notification to {recipientCount} recipient(s) via {email.SmtpHost}{retryNote}.");
                }
                catch (SmtpException ex) when (attempt < maxSendAttempts && IsTransientSmtpError(ex))
                {
                    var delaySec = 5 * (1 << (attempt - 1));
                    AppDiagnostics.Warn(nameof(SmtpEmailNotifier), $"Transient SMTP failure on attempt {attempt}/{maxSendAttempts} via {email.SmtpHost}:{email.SmtpPort}; retrying in {delaySec}s", ex);
                    await Task.Delay(TimeSpan.FromSeconds(delaySec), cancellationToken);
                }
                catch (IOException ex) when (attempt < maxSendAttempts)
                {
                    var delaySec = 5 * (1 << (attempt - 1));
                    AppDiagnostics.Warn(nameof(SmtpEmailNotifier), $"Transient SMTP network I/O failure on attempt {attempt}/{maxSendAttempts} via {email.SmtpHost}:{email.SmtpPort}; retrying in {delaySec}s", ex);
                    await Task.Delay(TimeSpan.FromSeconds(delaySec), cancellationToken);
                }
            }

            return (false, $"SMTP delivery failed ({email.SmtpHost}:{email.SmtpPort}) after {maxSendAttempts} attempts.");
        }
        catch (SmtpException ex)
        {
            AppDiagnostics.Warn(nameof(SmtpEmailNotifier), $"SMTP delivery failed via {email.SmtpHost}:{email.SmtpPort}", ex);
            return (false, $"SMTP delivery failed ({email.SmtpHost}:{email.SmtpPort}): {ex.Message}");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            AppDiagnostics.Warn(nameof(SmtpEmailNotifier), $"Unexpected email error via {email.SmtpHost}:{email.SmtpPort}", ex);
            return (false, $"Email delivery failed: {ex.Message}");
        }
        finally
        {
            if (smtpPwdChars.Length > 0)
            {
                Array.Clear(smtpPwdChars, 0, smtpPwdChars.Length);
            }
        }
    }

    internal static bool IsTransientSmtpError(SmtpException ex)
    {
        var msg = ex.Message ?? string.Empty;

        // Permanent authentication, policy, or IP-reputation rejections must fail fast without retrying
        if (msg.Contains("5.7.139", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("5.7.57", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("535 ", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("authentication unsuccessful", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("spamhaus", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("5.7.1", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return ex.StatusCode is
            SmtpStatusCode.ServiceNotAvailable or
            SmtpStatusCode.ServiceClosingTransmissionChannel or
            SmtpStatusCode.MailboxBusy or
            SmtpStatusCode.InsufficientStorage or
            SmtpStatusCode.LocalErrorInProcessing or
            SmtpStatusCode.GeneralFailure or
            SmtpStatusCode.TransactionFailed;
    }
}
