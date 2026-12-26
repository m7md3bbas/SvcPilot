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

        AtomicFileWriter.WriteStream(
            filePath,
            writer =>
            {
                writer.WriteLine("Timestamp,InitiatedBy,Mode,Wave,Server,ServiceName,DisplayName,ServiceKind,AccountUsed,UpdateMethod,BeforeState,AfterState,StateRegression,RestartRequested,Attempts,Success,Message");

                foreach (var o in report.Outcomes)
                {
                    var status = o.Skipped
                        ? "SKIPPED"
                        : o.CircuitBreakerHalted
                            ? "HALTED"
                            : (o.Success ? "SUCCESS" : "FAILED");

                    WriteCsvField(writer, o.Timestamp.ToString("yyyy-MM-dd HH:mm:ss")); writer.Write(',');
                    WriteCsvField(writer, report.InitiatedBy); writer.Write(',');
                    WriteCsvField(writer, o.WasDryRun ? "DryRun" : "Live"); writer.Write(',');
                    WriteCsvField(writer, $"Wave {o.ExecutionWave}"); writer.Write(',');
                    WriteCsvField(writer, o.ServerName); writer.Write(',');
                    WriteCsvField(writer, o.ServiceName); writer.Write(',');
                    WriteCsvField(writer, o.DisplayName); writer.Write(',');
                    WriteCsvField(writer, o.ServiceKind.ToString()); writer.Write(',');
                    WriteCsvField(writer, o.AccountUsed); writer.Write(',');
                    WriteCsvField(writer, o.UpdateMethod); writer.Write(',');
                    WriteCsvField(writer, o.BeforeState); writer.Write(',');
                    WriteCsvField(writer, o.AfterState); writer.Write(',');
                    WriteCsvField(writer, o.HasStateRegression ? "YES" : "NO"); writer.Write(',');
                    WriteCsvField(writer, o.RestartRequested ? "YES" : "NO"); writer.Write(',');
                    WriteCsvField(writer, o.Attempts.ToString()); writer.Write(',');
                    WriteCsvField(writer, status); writer.Write(',');
                    WriteCsvField(writer, o.Message);
                    writer.WriteLine();
                }
            },
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

        return filePath;
    }

    public static string ExportScanSnapshotCsv(IEnumerable<ServiceItem> services, string outputDirectory)
    {
        Directory.CreateDirectory(outputDirectory);
        var filePath = Path.Combine(
            outputDirectory,
            $"svcpilot_scan_{DateTime.Now:yyyyMMdd_HHmmss}.csv");

        var stamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
        AtomicFileWriter.WriteStream(
            filePath,
            writer =>
            {
                writer.WriteLine("ScannedAt,ServerLabel,Server,ServiceName,DisplayName,ServiceKind,StartMode,State,StoppedAutoAlert,AccountName,GmsaHint,DependentServices,SqlWmiNamespace");

                foreach (var s in services)
                {
                    WriteCsvField(writer, stamp); writer.Write(',');
                    WriteCsvField(writer, s.ServerLabel); writer.Write(',');
                    WriteCsvField(writer, s.ServerName); writer.Write(',');
                    WriteCsvField(writer, s.ServiceName); writer.Write(',');
                    WriteCsvField(writer, s.DisplayName); writer.Write(',');
                    WriteCsvField(writer, s.KindLabel); writer.Write(',');
                    WriteCsvField(writer, s.StartMode); writer.Write(',');
                    WriteCsvField(writer, s.State); writer.Write(',');
                    WriteCsvField(writer, s.IsStoppedAutoAlert ? "ALERT" : "OK"); writer.Write(',');
                    WriteCsvField(writer, s.AccountName); writer.Write(',');
                    WriteCsvField(writer, s.GmsaMigrationHint); writer.Write(',');
                    WriteCsvField(writer, s.DependentSummary); writer.Write(',');
                    WriteCsvField(writer, s.SqlWmiNamespace ?? string.Empty);
                    writer.WriteLine();
                }
            },
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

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

    private static void WriteCsvField(StreamWriter writer, string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return;
        }

        var needsFormulaGuard = value[0] is '=' or '+' or '-' or '@';
        var needsQuotes = false;
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] is '"' or ',' or '\n' or '\r')
            {
                needsQuotes = true;
                break;
            }
        }

        if (!needsQuotes)
        {
            if (needsFormulaGuard)
            {
                writer.Write('\'');
            }

            writer.Write(value);
            return;
        }

        writer.Write('"');
        if (needsFormulaGuard)
        {
            writer.Write('\'');
        }

        for (var i = 0; i < value.Length; i++)
        {
            var ch = value[i];
            if (ch == '"')
            {
                writer.Write("\"\"");
            }
            else
            {
                writer.Write(ch);
            }
        }

        writer.Write('"');
    }
}
