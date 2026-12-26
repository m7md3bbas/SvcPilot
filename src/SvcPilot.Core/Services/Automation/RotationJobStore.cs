using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Persists crash-safe active rotation job checkpoints (<c>active-job.json</c>) and
/// append-only execution history (<c>job-history.jsonl</c>).
/// Never accepts or writes any password or credential secret.
/// </summary>
public static class RotationJobStore
{
    private static readonly JsonSerializerOptions IndentedJson = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter(allowIntegerValues: true) }
    };

    private static readonly JsonSerializerOptions CompactJson = new()
    {
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter(allowIntegerValues: true) }
    };

    public static RotationJobRecord? LoadActiveJob(string filePath)
    {
        var backupPath = filePath + ".bak";
        if (!File.Exists(filePath) && !File.Exists(backupPath))
        {
            return null;
        }

        if (File.Exists(filePath) && TryReadJobFile(filePath, out var job))
        {
            return job;
        }

        if (File.Exists(backupPath) && TryReadJobFile(backupPath, out var backupJob))
        {
            AppDiagnostics.Warn(nameof(RotationJobStore), $"Recovered active job checkpoint from backup '{backupPath}'.");
            return backupJob;
        }

        AppDiagnostics.Error(nameof(RotationJobStore), $"Could not parse active job checkpoint at '{filePath}'.");
        return null;
    }

    public static void SaveActiveJob(string filePath, RotationJobRecord job)
    {
        job.LastUpdatedUtc = DateTime.UtcNow;
        var json = JsonSerializer.Serialize(job, IndentedJson);
        AtomicFileWriter.WriteAllText(filePath, json, keepBackup: true);
    }

    public static void ClearActiveJob(string filePath)
    {
        TryDelete(filePath);
        TryDelete(filePath + ".bak");
    }

    public static void AppendJobHistory(
        string historyPath,
        RotationJobRecord job,
        AutomationRunReport report)
    {
        try
        {
            var dir = Path.GetDirectoryName(historyPath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var entry = new
            {
                job.JobId,
                TimestampUtc = DateTime.UtcNow,
                job.TargetAccount,
                Phase = job.Phase.ToString(),
                Status = report.Status.ToString(),
                report.AdPasswordRotated,
                report.WasReconciliationResume,
                report.ReconciliationAttempt,
                TotalServices = job.Services.Count,
                Succeeded = job.SucceededCount,
                RemainingIncomplete = job.PendingOrFailedCount,
                report.ServicesRecoveredOnPostCheck,
                report.CircuitBreakerTripped,
                report.Summary,
                report.AuditCsvPath
            };

            var line = JsonSerializer.Serialize(entry, CompactJson) + Environment.NewLine;
            File.AppendAllText(historyPath, line, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(RotationJobStore), $"Could not append job history to '{historyPath}'", ex);
        }
    }

    public static RotationJobRecord CreateFromMatchedServices(
        string targetAccount,
        IEnumerable<ServiceItem> matchedServices)
    {
        var now = DateTime.UtcNow;
        var job = new RotationJobRecord
        {
            JobId = $"{DateTime.UtcNow:yyyyMMddHHmmss}-{Guid.NewGuid().ToString("N")[..6]}",
            TargetAccount = targetAccount.Trim(),
            Phase = RotationJobPhase.PendingAdChange,
            AdPasswordChanged = false,
            StartedUtc = now,
            LastUpdatedUtc = now
        };

        foreach (var svc in matchedServices)
        {
            job.Services.Add(new ServiceJobEntry
            {
                ServerName = svc.ServerName,
                ServerLabel = svc.ServerLabel,
                ExecutionWave = TargetServer.NormalizeWave(svc.ServerExecutionWave),
                ServiceName = svc.ServiceName,
                DisplayName = svc.DisplayName,
                ServiceKind = svc.Kind,
                SqlWmiNamespace = svc.SqlWmiNamespace,
                SqlServiceTypeName = svc.SqlServiceTypeName,
                AccountName = svc.AccountName,
                OriginalState = svc.State,
                StartMode = svc.StartMode,
                DependentServices = [.. svc.DependentServices],
                Status = svc.IsGmsaAccount ? ServiceJobEntryStatus.SkippedGmsa : ServiceJobEntryStatus.Pending,
                LastState = svc.State,
                UpdatedUtc = now
            });
        }

        return job;
    }

    public static Dictionary<string, ServiceJobEntry> BuildServiceIndex(RotationJobRecord job)
    {
        var map = new Dictionary<string, ServiceJobEntry>(job.Services.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var entry in job.Services)
        {
            map[entry.UniqueKey] = entry;
        }

        return map;
    }

    public static void ApplyOutcomes(RotationJobRecord job, IEnumerable<ServiceUpdateOutcome> outcomes) =>
        ApplyOutcomes(BuildServiceIndex(job), outcomes);

    public static void ApplyOutcomes(
        Dictionary<string, ServiceJobEntry> byKey,
        IEnumerable<ServiceUpdateOutcome> outcomes)
    {
        var now = DateTime.UtcNow;

        foreach (var o in outcomes)
        {
            var key = ServiceItem.BuildUniqueKey(o.ServerName, o.ServiceName);
            if (!byKey.TryGetValue(key, out var entry))
            {
                continue;
            }

            entry.Attempts += Math.Max(0, o.Attempts);
            entry.LastState = o.AfterState;
            entry.LastMessage = o.Message;
            entry.UpdatedUtc = now;

            if (o.Skipped)
            {
                entry.Status = ServiceJobEntryStatus.SkippedGmsa;
            }
            else if (o.Success)
            {
                entry.Status = ServiceJobEntryStatus.Succeeded;
            }
            else
            {
                entry.Status = ServiceJobEntryStatus.Failed;
            }
        }
    }

    private static bool TryReadJobFile(string path, out RotationJobRecord? job)
    {
        job = null;
        try
        {
            var json = File.ReadAllText(path);
            if (string.IsNullOrWhiteSpace(json))
            {
                return false;
            }

            job = JsonSerializer.Deserialize<RotationJobRecord>(json, IndentedJson);
            return job is not null && !string.IsNullOrWhiteSpace(job.TargetAccount);
        }
        catch
        {
            return false;
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Best-effort cleanup
        }
    }
}
