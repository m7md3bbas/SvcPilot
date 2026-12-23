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
            var fresh = new AutomationConfig();
            Save(fresh);
            return fresh;
        }

        try
        {
            var json = File.ReadAllText(FilePath);
            return JsonSerializer.Deserialize<AutomationConfig>(json, JsonOptions) ?? new AutomationConfig();
        }
        catch (Exception ex)
        {
            AppDiagnostics.Error(nameof(AutomationConfigStore), $"Could not parse '{FilePath}'; using safe disabled defaults", ex);
            return new AutomationConfig();
        }
    }

    public void Save(AutomationConfig config)
    {
        var json = JsonSerializer.Serialize(config, JsonOptions);
        AtomicFileWriter.WriteAllText(FilePath, json);
    }
}
