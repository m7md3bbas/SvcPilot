namespace ServiceAccountGuard.Core.Models;

public sealed class ServerScanResult
{
    public TargetServer Server { get; set; } = new();
    public bool Reachable { get; set; }
    public string? ErrorMessage { get; set; }
    public List<ServiceItem> Services { get; set; } = new();
    public DateTime ScannedAt { get; set; } = DateTime.Now;
    public long DurationMs { get; set; }
}
