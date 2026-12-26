using System.Text.Json.Serialization;

namespace SvcPilot.Core.Models;

/// <summary>
/// Categorizes a service update failure so <see cref="Services.BatchOrchestrator"/>
/// knows whether to retry with backoff, trip a server/wave/global circuit breaker, or fail safely.
/// </summary>
public enum FailureCategory
{
    None = 0,
    Transient = 1,
    AuthenticationOrLockout = 2,
    ServerUnreachable = 3,
    SafetyBlocked = 4,
    InvalidConfiguration = 5
}

/// <summary>
/// Controls execution wave ordering, transient-only retry backoff, and 3-level circuit breakers
/// inside <see cref="Services.BatchOrchestrator"/>.
/// </summary>
public sealed class BatchResilienceOptions
{
    public bool EnableWaveOrdering { get; init; } = true;

    /// <summary>
    /// Number of retry attempts after the initial attempt for transient failures only.
    /// Authentication, lockout, unreachable, and safety-blocked errors are NEVER retried.
    /// </summary>
    public int MaxTransientRetries { get; init; } = 2;

    /// <summary>
    /// Base delay (milliseconds) before retry #1; subsequent retries scale linearly (base * attempt).
    /// </summary>
    public int BaseRetryDelayMs { get; init; } = 5000;

    /// <summary>
    /// Stabilization wait (milliseconds) between waves after restarts so databases finish recovery
    /// before dependent ERP / application tiers restart.
    /// </summary>
    public int InterWaveStabilizationDelayMs { get; init; } = 10000;

    /// <summary>
    /// Wait (milliseconds) immediately after Stage 3 changes the Active Directory password before
    /// Stage 4 restarts services across servers, giving multi-DC / multi-site AD urgent password
    /// replication time to converge so early services do not hit transient logon errors.
    /// </summary>
    public int PostAdChangeReplicationDelayMs { get; init; } = 5000;

    /// <summary>
    /// Trips the Global Authentication Circuit Breaker after this many logon/auth failures
    /// to prevent Active Directory account lockout storms across remaining servers.
    /// </summary>
    public int AuthCircuitBreakerThreshold { get; init; } = 2;

    /// <summary>
    /// Fails fast on the remaining services of a server once its first service hits RPC/WMI unreachable,
    /// avoiding repeated 25-second timeouts while allowing other healthy servers to continue.
    /// </summary>
    public bool EnableServerUnreachableBreaker { get; init; } = true;

    /// <summary>
    /// Halts subsequent waves (e.g., Wave 2 ERP/AX) if any service in an earlier wave
    /// (e.g., Wave 1 SQL Server) fails after retries.
    /// </summary>
    public bool EnableWaveDependencyBreaker { get; init; } = true;

    [JsonIgnore]
    public int EffectiveMaxRetries => Math.Clamp(MaxTransientRetries, 0, 5);
    [JsonIgnore]
    public int EffectiveBaseRetryDelayMs => Math.Clamp(BaseRetryDelayMs, 0, 60000);
    [JsonIgnore]
    public int EffectiveInterWaveDelayMs => Math.Clamp(InterWaveStabilizationDelayMs, 0, 120000);
    [JsonIgnore]
    public int EffectivePostAdChangeDelayMs => Math.Clamp(PostAdChangeReplicationDelayMs, 0, 60000);
    [JsonIgnore]
    public int EffectiveAuthThreshold => Math.Clamp(AuthCircuitBreakerThreshold, 1, 10);

    public static BatchResilienceOptions Disabled => new()
    {
        EnableWaveOrdering = false,
        MaxTransientRetries = 0,
        BaseRetryDelayMs = 0,
        InterWaveStabilizationDelayMs = 0,
        PostAdChangeReplicationDelayMs = 0,
        AuthCircuitBreakerThreshold = int.MaxValue,
        EnableServerUnreachableBreaker = false,
        EnableWaveDependencyBreaker = false
    };
}
