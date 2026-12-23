using System.Text.Json;
using System.Text.Json.Serialization;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Service;

public sealed class AutomationConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter(allowIntegerValues: true) }
    };

    public string FilePath { get; }

    public AutomationConfigStore(string? customFilePath = null)
    {
        FilePath = customFilePath ?? Path.Combine(
            AutomationConfig.DefaultBaseDirectory,
            "automation.json");
    }

    public AutomationConfig LoadOrCreateDefault()
    {
        if (!File.Exists(FilePath))
        {
            var fresh = CreateDefaultForConfigPath(FilePath);
            Save(fresh);
            return fresh;
        }

        try
        {
            var json = File.ReadAllText(FilePath);
            return JsonSerializer.Deserialize<AutomationConfig>(json, JsonOptions) ?? CreateDefaultForConfigPath(FilePath);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Error(nameof(AutomationConfigStore), $"Could not parse '{FilePath}'; using safe disabled defaults", ex);
            return CreateDefaultForConfigPath(FilePath);
        }
    }

    /// <summary>
    /// Creates a starter configuration whose inventory, vault, audit, state, job, and health paths
    /// all live inside the same directory as <paramref name="configFilePath"/>, enabling isolated
    /// multi-AD / multi-instance deployments via <c>--config</c>.
    /// </summary>
    public static AutomationConfig CreateDefaultForConfigPath(string configFilePath)
    {
        var baseDir = Path.GetDirectoryName(configFilePath);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            return new AutomationConfig();
        }

        return new AutomationConfig
        {
            ServerInventoryPath = Path.Combine(baseDir, "servers.json"),
            VaultFilePath = Path.Combine(baseDir, "vault.dpapi"),
            AuditLogDirectory = Path.Combine(baseDir, "AuditLogs"),
            StateFilePath = Path.Combine(baseDir, "last-run.json"),
            ActiveJobFilePath = Path.Combine(baseDir, "active-job.json"),
            JobHistoryFilePath = Path.Combine(baseDir, "job-history.jsonl"),
            HealthFilePath = Path.Combine(baseDir, "health.json")
        };
    }

    public void Save(AutomationConfig config)
    {
        var json = JsonSerializer.Serialize(config, JsonOptions);
        AtomicFileWriter.WriteAllText(FilePath, json);
    }
}
