using System.Text.Json.Serialization;

namespace SvcPilot.Core.Models;

/// <summary>
/// Controls how SvcPilot coordinates concurrent batch credential updates across admins.
/// </summary>
public enum TeamLockMode
{
    /// <summary>
    /// Always-on local machine named mutex only (default for single-admin / solo use).
    /// Performs zero writes to remote servers or network shares.
    /// </summary>
    LocalOnly = 0,

    /// <summary>
    /// Zero-share distributed locking using WMI Registry leases (HKLM\SOFTWARE\SvcPilot\Locks)
    /// directly on each target server over the existing WMI/RPC + Connect As channel,
    /// plus an optional Coordinator Server for AD-account-wide locking.
    /// </summary>
    TargetServerWmi = 1,

    /// <summary>
    /// Distributed locking using strictly atomic FileMode.CreateNew lease files
    /// in a Windows SMB/UNC shared network folder.
    /// </summary>
    SharedFolder = 2
}

/// <summary>
/// Non-sensitive lease metadata stored in a distributed lock (WMI Registry value or SMB lock file).
/// Passwords and credentials are NEVER stored in lease files.
/// </summary>
public sealed class LockLease
{
    public string LockId { get; set; } = string.Empty;
    public string ResourceType { get; set; } = "Server";
    public string ResourceKey { get; set; } = string.Empty;
    public string HostLocation { get; set; } = string.Empty;
    public string StorageKey { get; set; } = string.Empty;
    public string LockedBy { get; set; } = string.Empty;
    public string Machine { get; set; } = string.Empty;
    public DateTime AcquiredUtc { get; set; }
    public DateTime ExpiresUtc { get; set; }

    [JsonIgnore]
    public bool IsExpiredNow => IsExpired(DateTime.UtcNow);

    public bool IsExpired(DateTime utcNow) => ExpiresUtc <= utcNow;

    public TimeSpan GetRemaining(DateTime utcNow) =>
        ExpiresUtc > utcNow ? ExpiresUtc - utcNow : TimeSpan.Zero;

    public string FormatHolderSummary(DateTime utcNow)
    {
        var remaining = GetRemaining(utcNow);
        var remainText = remaining <= TimeSpan.Zero
            ? "expiring now"
            : remaining.TotalMinutes >= 1
                ? $"{(int)remaining.TotalMinutes}m {remaining.Seconds}s left"
                : $"{Math.Max(1, remaining.Seconds)}s left";

        var holder = string.IsNullOrWhiteSpace(LockedBy) ? "another admin" : LockedBy;
        var machine = string.IsNullOrWhiteSpace(Machine) ? "unknown PC" : Machine;
        return $"{ResourceType} '{ResourceKey}' is locked by {holder} on {machine} ({remainText})";
    }
}

/// <summary>
/// Describes the resources a batch update needs to lock exclusively.
/// </summary>
public sealed class BatchLockScope
{
    public IReadOnlyList<string> Servers { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Accounts { get; init; } = Array.Empty<string>();
    public string InitiatedBy { get; init; } = $"{Environment.UserDomainName}\\{Environment.UserName}";

    /// <summary>
    /// Live credential resolver invoked on each WMI lock operation (acquire, heartbeat renew, release),
    /// ensuring lock renewal and release continue working even if 1-step AD rotation updated the password mid-batch.
    /// </summary>
    public Func<(string? User, ReadOnlyMemory<char> Password)>? CredentialProvider { get; init; }

    /// <summary>
    /// Optional host-aware credential resolver that honors per-server Connect As overrides before
    /// falling back to the profile default login.
    /// </summary>
    public Func<string, (string? User, ReadOnlyMemory<char> Password)>? HostCredentialProvider { get; init; }
}

public sealed class LockAcquireResult
{
    public bool Acquired { get; init; }
    public IAsyncDisposable? Handle { get; init; }
    public IReadOnlyList<LockLease> BlockingLeases { get; init; } = Array.Empty<LockLease>();
    public string Message { get; init; } = string.Empty;

    public static LockAcquireResult Success(IAsyncDisposable handle, string message) => new()
    {
        Acquired = true,
        Handle = handle,
        Message = message
    };

    public static LockAcquireResult Blocked(string message, IReadOnlyList<LockLease>? blockingLeases = null) => new()
    {
        Acquired = false,
        Message = message,
        BlockingLeases = blockingLeases ?? Array.Empty<LockLease>()
    };
}

public sealed class LockInspectionResult
{
    public List<LockLease> ActiveLeases { get; init; } = new();
    public List<string> Warnings { get; init; } = new();
}
