using System.Text.Json.Serialization;

namespace SvcPilot.Core.Models;

public sealed class TargetServer
{
    public const int MinWave = 1;
    public const int MaxWave = 3;

    public string Hostname { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string EnvironmentTag { get; set; } = "Production";
    public int ExecutionWave { get; set; } = MinWave;
    public bool Enabled { get; set; } = true;

    [JsonIgnore]
    public string EffectiveLabel => string.IsNullOrWhiteSpace(DisplayName)
        ? Hostname
        : $"{DisplayName} ({Hostname})";

    [JsonIgnore]
    public string WaveLabel => GetWaveLabel(ExecutionWave);

    public static int NormalizeWave(int wave) =>
        wave < MinWave || wave > MaxWave ? MinWave : wave;

    public static string GetWaveLabel(int wave) => NormalizeWave(wave) switch
    {
        1 => "Wave 1 (DB / Core)",
        2 => "Wave 2 (App / ERP)",
        3 => "Wave 3 (Edge / Worker)",
        _ => "Wave 1 (DB / Core)"
    };
}
