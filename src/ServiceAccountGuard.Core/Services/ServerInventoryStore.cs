using System.Text.Json;
using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.Core.Services;

public sealed class ServerInventoryStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public string FilePath { get; }

    public ServerInventoryStore(string? customFilePath = null)
    {
        FilePath = customFilePath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ServiceAccountGuard",
            "servers.json");
    }

    public List<TargetServer> Load()
    {
        if (!File.Exists(FilePath))
        {
            return new List<TargetServer>();
        }

        var json = File.ReadAllText(FilePath);
        return JsonSerializer.Deserialize<List<TargetServer>>(json, JsonOptions)
            ?? new List<TargetServer>();
    }

    public void Save(IEnumerable<TargetServer> servers)
    {
        var dir = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var json = JsonSerializer.Serialize(servers.ToList(), JsonOptions);
        File.WriteAllText(FilePath, json);
    }

    /// <summary>
    /// Imports servers from JSON, CSV (Hostname,DisplayName,EnvironmentTag), or plain text (one hostname per line).
    /// </summary>
    public static List<TargetServer> ImportFromFile(string importPath)
    {
        var ext = Path.GetExtension(importPath).ToLowerInvariant();
        var content = File.ReadAllText(importPath);

        if (ext == ".json")
        {
            return JsonSerializer.Deserialize<List<TargetServer>>(content, JsonOptions)
                ?? new List<TargetServer>();
        }

        var imported = new List<TargetServer>();
        var lines = content.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries);

        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#'))
            {
                continue;
            }

            // Skip CSV header row if present
            if (line.StartsWith("hostname", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("server", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var parts = line.Split(',');
            var hostname = parts[0].Trim().Trim('"');
            if (string.IsNullOrWhiteSpace(hostname))
            {
                continue;
            }

            imported.Add(new TargetServer
            {
                Hostname = hostname,
                DisplayName = parts.Length > 1 ? parts[1].Trim().Trim('"') : string.Empty,
                EnvironmentTag = parts.Length > 2 && !string.IsNullOrWhiteSpace(parts[2])
                    ? parts[2].Trim().Trim('"')
                    : "Production",
                Enabled = true
            });
        }

        return imported;
    }
}
