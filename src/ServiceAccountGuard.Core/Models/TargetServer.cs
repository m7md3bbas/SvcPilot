using System.Text.Json.Serialization;

namespace ServiceAccountGuard.Core.Models;

public sealed class TargetServer
{
    public string Hostname { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string EnvironmentTag { get; set; } = "Production";
    public bool Enabled { get; set; } = true;

    [JsonIgnore]
    public string EffectiveLabel => string.IsNullOrWhiteSpace(DisplayName)
        ? Hostname
        : $"{DisplayName} ({Hostname})";
}
