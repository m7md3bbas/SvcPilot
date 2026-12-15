using System.Text;
using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.Core.Services;

/// <summary>
/// Writes RFC-4180 CSV audit trails and discovery reports.
/// Passwords are NEVER accepted or logged by this class.
/// </summary>
public static class AuditLogger
{
    public static string ExportBatchReportCsv(BatchUpdateReport report, string outputDirectory)
    {
        Directory.CreateDirectory(outputDirectory);
        var modeTag = report.WasDryRun ? "dryrun" : "batch";
        var filePath = Path.Combine(
            outputDirectory,
            $"serviceaccountguard_{modeTag}_{DateTime.Now:yyyyMMdd_HHmmss}.csv");

        var sb = new StringBuilder();
        sb.AppendLine("Timestamp,InitiatedBy,Mode,Server,ServiceName,DisplayName,ServiceKind,AccountUsed,UpdateMethod,BeforeState,AfterState,StateRegression,RestartRequested,Success,Message");

        foreach (var o in report.Outcomes)
        {
            sb.AppendLine(string.Join(",",
                Csv(o.Timestamp.ToString("yyyy-MM-dd HH:mm:ss")),
                Csv(report.InitiatedBy),
                Csv(o.WasDryRun ? "DryRun" : "Live"),
                Csv(o.ServerName),
                Csv(o.ServiceName),
                Csv(o.DisplayName),
                Csv(o.ServiceKind.ToString()),
                Csv(o.AccountUsed),
                Csv(o.UpdateMethod),
                Csv(o.BeforeState),
                Csv(o.AfterState),
                Csv(o.HasStateRegression ? "YES" : "NO"),
                Csv(o.RestartRequested ? "YES" : "NO"),
                Csv(o.Success ? "SUCCESS" : "FAILED"),
                Csv(o.Message)));
        }

        AtomicFileWriter.WriteAllText(filePath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        return filePath;
    }

    public static string ExportScanSnapshotCsv(IEnumerable<ServiceItem> services, string outputDirectory)
    {
        Directory.CreateDirectory(outputDirectory);
        var filePath = Path.Combine(
            outputDirectory,
            $"serviceaccountguard_scan_{DateTime.Now:yyyyMMdd_HHmmss}.csv");

        var sb = new StringBuilder();
        sb.AppendLine("ScannedAt,ServerLabel,Server,ServiceName,DisplayName,ServiceKind,StartMode,State,StoppedAutoAlert,AccountName,GmsaHint,DependentServices,SqlWmiNamespace");

        var stamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
        foreach (var s in services)
        {
            sb.AppendLine(string.Join(",",
                Csv(stamp),
                Csv(s.ServerLabel),
                Csv(s.ServerName),
                Csv(s.ServiceName),
                Csv(s.DisplayName),
                Csv(s.KindLabel),
                Csv(s.StartMode),
                Csv(s.State),
                Csv(s.IsStoppedAutoAlert ? "ALERT" : "OK"),
                Csv(s.AccountName),
                Csv(s.GmsaMigrationHint),
                Csv(s.DependentSummary),
                Csv(s.SqlWmiNamespace ?? string.Empty)));
        }

        AtomicFileWriter.WriteAllText(filePath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        return filePath;
    }

    private static string Csv(string? value)
    {
        var safe = value ?? string.Empty;

        // Guard against Excel CSV formula injection
        if (safe.Length > 0 && (safe[0] is '=' or '+' or '-' or '@'))
        {
            safe = "'" + safe;
        }

        if (safe.Contains('"') || safe.Contains(',') || safe.Contains('\n') || safe.Contains('\r'))
        {
            return $"\"{safe.Replace("\"", "\"\"")}\"";
        }

        return safe;
    }
}
