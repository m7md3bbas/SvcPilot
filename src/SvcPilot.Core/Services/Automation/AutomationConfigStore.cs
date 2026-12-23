using System.Text.Json;
using System.Text.Json.Serialization;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Reads and atomically writes <c>automation.json</c> with readable enum strings,
/// backward-compatible numeric enum parsing, and trailing-comma tolerance.
/// Shared by both <c>SvcPilot.Service</c> and the Desktop Automation UI tab.
/// </summary>
public sealed class AutomationConfigStore
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        AllowTrailingCommas = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        Converters = { new JsonStringEnumConverter(allowIntegerValues: true) }
    };

    public string FilePath { get; }

    public AutomationConfigStore(string? customFilePath = null)
    {
        FilePath = string.IsNullOrWhiteSpace(customFilePath)
            ? Path.Combine(AutomationConfig.DefaultBaseDirectory, "automation.json")
            : customFilePath.Trim();
    }

    public AutomationConfig LoadOrCreateDefault()
    {
        if (!File.Exists(FilePath))
        {
            var fresh = CreateDefaultForConfigPath(FilePath);
            Save(fresh);
            return fresh;
        }

        if (TryLoad(out var loaded, out _))
        {
            return loaded;
        }

        return CreateDefaultForConfigPath(FilePath);
    }

    public bool TryLoad(out AutomationConfig config, out string? errorMessage)
    {
        errorMessage = null;
        if (!File.Exists(FilePath))
        {
            config = CreateDefaultForConfigPath(FilePath);
            return true;
        }

        try
        {
            var json = File.ReadAllText(FilePath);
            config = JsonSerializer.Deserialize<AutomationConfig>(json, JsonOptions)
                ?? CreateDefaultForConfigPath(FilePath);
            return true;
        }
        catch (Exception ex)
        {
            AppDiagnostics.Error(nameof(AutomationConfigStore), $"Could not parse '{FilePath}'", ex);
            errorMessage = ex.Message;
            config = CreateDefaultForConfigPath(FilePath);
            return false;
        }
    }

    public void Save(AutomationConfig config)
    {
        var json = JsonSerializer.Serialize(config, JsonOptions);
        AtomicFileWriter.WriteAllText(FilePath, json, keepBackup: true);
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
            HealthFilePath = Path.Combine(baseDir, "health.json"),
            UpdateStateFilePath = Path.Combine(baseDir, "update-state.json")
        };
    }
}
