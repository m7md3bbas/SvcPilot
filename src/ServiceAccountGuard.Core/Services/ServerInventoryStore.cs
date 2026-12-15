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

        try
        {
            var json = File.ReadAllText(FilePath);
            return JsonSerializer.Deserialize<List<TargetServer>>(json, JsonOptions)
                ?? new List<TargetServer>();
        }
        catch (Exception ex)
        {
            AppDiagnostics.Error(nameof(ServerInventoryStore), $"Corrupted server inventory at '{FilePath}'; resetting to empty list", ex);
            TryBackupCorruptFile();
            return new List<TargetServer>();
        }
    }

    public void Save(IEnumerable<TargetServer> servers)
    {
        var json = JsonSerializer.Serialize(servers.ToList(), JsonOptions);
        AtomicFileWriter.WriteAllText(FilePath, json);
    }

    private void TryBackupCorruptFile()
    {
        try
        {
            var backup = $"{FilePath}.{DateTime.Now:yyyyMMdd_HHmmss}.corrupt";
            File.Move(FilePath, backup, overwrite: true);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(ServerInventoryStore), "Failed backing up corrupt servers.json", ex);
        }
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
        var seenHostnames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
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

            var parts = ParseCsvLine(line);
            var hostname = parts.Count > 0 ? parts[0].Trim() : string.Empty;
            if (string.IsNullOrWhiteSpace(hostname) || !seenHostnames.Add(hostname))
            {
                continue;
            }

            imported.Add(new TargetServer
            {
                Hostname = hostname,
                DisplayName = parts.Count > 1 ? parts[1].Trim() : string.Empty,
                EnvironmentTag = parts.Count > 2 && !string.IsNullOrWhiteSpace(parts[2])
                    ? parts[2].Trim()
                    : "Production",
                Enabled = true
            });
        }

        return imported;
    }

    private static List<string> ParseCsvLine(string line)
    {
        var fields = new List<string>(3);
        var current = new System.Text.StringBuilder();
        var inQuotes = false;

        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (c == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                }
                else
                {
                    inQuotes = !inQuotes;
                }
            }
            else if (c == ',' && !inQuotes)
            {
                fields.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(c);
            }
        }

        fields.Add(current.ToString());
        return fields;
    }
}
