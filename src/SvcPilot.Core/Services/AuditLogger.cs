using System.Text;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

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
            $"svcpilot_{modeTag}_{DateTime.Now:yyyyMMdd_HHmmss}.csv");

        var sb = new StringBuilder();
        sb.AppendLine("Timestamp,InitiatedBy,Mode,Wave,Server,ServiceName,DisplayName,ServiceKind,AccountUsed,UpdateMethod,BeforeState,AfterState,StateRegression,RestartRequested,Attempts,Success,Message");

        foreach (var o in report.Outcomes)
        {
            var status = o.Skipped
                ? "SKIPPED"
                : o.CircuitBreakerHalted
                    ? "HALTED"
                    : (o.Success ? "SUCCESS" : "FAILED");

            sb.AppendLine(string.Join(",",
                Csv(o.Timestamp.ToString("yyyy-MM-dd HH:mm:ss")),
                Csv(report.InitiatedBy),
                Csv(o.WasDryRun ? "DryRun" : "Live"),
                Csv($"Wave {o.ExecutionWave}"),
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
                Csv(o.Attempts.ToString()),
                Csv(status),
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
            $"svcpilot_scan_{DateTime.Now:yyyyMMdd_HHmmss}.csv");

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

    /// <summary>
    /// Removes SvcPilot CSV audit snapshots older than <paramref name="retentionDays"/> days.
    /// Set <paramref name="retentionDays"/> &lt;= 0 to disable automatic cleanup.
    /// </summary>
    public static int PruneOldAuditFiles(string auditDirectory, int retentionDays)
    {
        if (retentionDays <= 0 || string.IsNullOrWhiteSpace(auditDirectory) || !Directory.Exists(auditDirectory))
        {
            return 0;
        }

        var safeDays = Math.Clamp(retentionDays, 7, 3650);
        var cutoffUtc = DateTime.UtcNow.AddDays(-safeDays);
        var deleted = 0;

        try
        {
            foreach (var file in Directory.EnumerateFiles(auditDirectory, "svcpilot_*.csv"))
            {
                try
                {
                    var lastWriteUtc = File.GetLastWriteTimeUtc(file);
                    if (lastWriteUtc < cutoffUtc)
                    {
                        File.Delete(file);
                        deleted++;
                    }
                }
                catch (Exception ex)
                {
                    AppDiagnostics.Warn(nameof(AuditLogger), $"Could not prune expired audit file '{file}'", ex);
                }
            }
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(AuditLogger), $"Audit retention scan failed in '{auditDirectory}'", ex);
        }

        return deleted;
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
