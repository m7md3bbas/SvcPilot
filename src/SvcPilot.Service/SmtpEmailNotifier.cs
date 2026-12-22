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
        var email = config.Email;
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
            Subject = EmailReportFormatter.BuildSubject(report),
            Body = EmailReportFormatter.BuildHtmlBody(config, report, rotatedPasswordIfAllowed.Span),
            IsBodyHtml = true,
            Priority = report.Status is AutomationRunStatus.PartialFailure
                or AutomationRunStatus.CriticalAlertSent
                or AutomationRunStatus.EmergencyAlertSent
                or AutomationRunStatus.Error
                ? MailPriority.High
                : MailPriority.Normal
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

        if (email.AttachAuditCsv &&
            !string.IsNullOrWhiteSpace(report.AuditCsvPath) &&
            File.Exists(report.AuditCsvPath))
        {
            message.Attachments.Add(new Attachment(report.AuditCsvPath));
        }

        using var smtp = new SmtpClient(email.SmtpHost.Trim(), Math.Clamp(email.SmtpPort, 1, 65535))
        {
            EnableSsl = email.UseStartTls,
            DeliveryMethod = SmtpDeliveryMethod.Network,
            Timeout = 30_000
        };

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

            await smtp.SendMailAsync(message, cancellationToken);
            return (true, $"Sent Outlook/SMTP notification to {recipientCount} recipient(s) via {email.SmtpHost}.");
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
}
