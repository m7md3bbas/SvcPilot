using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.Core.Services;

/// <summary>
/// Manages Active Directory account health lookups with a short in-memory TTL cache and
/// sequence-based race protection so rapid row clicks never overwrite newer results.
/// </summary>
public sealed class AdHealthCacheService : IDisposable
{
    private readonly TimeSpan _ttl;
    private readonly Dictionary<string, (AccountHealthInfo Info, DateTime CachedAt)> _cache =
        new(StringComparer.OrdinalIgnoreCase);

    private CancellationTokenSource? _inFlightCts;
    private long _latestRequestSeq;

    public AdHealthCacheService(TimeSpan? ttl = null)
    {
        _ttl = ttl ?? TimeSpan.FromMinutes(2);
    }

    public void Clear() => _cache.Clear();

    public async Task<AccountHealthInfo?> GetHealthAsync(
        IActiveDirectoryService adService,
        string accountName,
        string? directoryAuthAccount,
        ReadOnlyMemory<char> directoryAuthPassword,
        bool forceLive,
        CancellationToken externalCancellation = default)
    {
        var normalized = accountName?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return null;
        }

        if (!forceLive &&
            _cache.TryGetValue(normalized, out var cached) &&
            (DateTime.UtcNow - cached.CachedAt) < _ttl)
        {
            return cached.Info;
        }

        // Cancel any previous in-flight lookup so rapid row selection doesn't race out of order
        _inFlightCts?.Cancel();
        _inFlightCts?.Dispose();
        _inFlightCts = CancellationTokenSource.CreateLinkedTokenSource(externalCancellation);
        var mySeq = Interlocked.Increment(ref _latestRequestSeq);
        var ct = _inFlightCts.Token;

        try
        {
            var health = await adService.GetAccountHealthAsync(
                normalized,
                directoryAuthAccount,
                directoryAuthPassword,
                ct);

            if (ct.IsCancellationRequested || mySeq != Interlocked.Read(ref _latestRequestSeq))
            {
                return null;
            }

            _cache[normalized] = (health, DateTime.UtcNow);
            return health;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
    }

    public void Dispose()
    {
        _inFlightCts?.Cancel();
        _inFlightCts?.Dispose();
        _inFlightCts = null;
    }
}
