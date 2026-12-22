using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

public enum ServerImportMode
{
    MergeAndUpdate = 0,
    ReplaceAll = 1
}

public sealed record ServerMergeResult(
    List<TargetServer> ResultingServers,
    int AddedCount,
    int UpdatedCount,
    int DuplicateAliasesCollapsed);

/// <summary>
/// Deduplicates and merges server inventories by normalized hostname AND resolved IPv4 addresses,
/// ensuring the same physical server is not added twice under both its IP and hostname.
/// </summary>
public sealed class ServerInventoryMerger
{
    private readonly Func<string, IEnumerable<string>> _addressResolver;

    public ServerInventoryMerger(Func<string, IEnumerable<string>>? addressResolver = null)
    {
        _addressResolver = addressResolver ?? ResolveCanonicalKeysBestEffort;
    }

    public ServerMergeResult ApplyImport(
        IEnumerable<TargetServer> existingServers,
        IEnumerable<TargetServer> incomingServers,
        ServerImportMode mode)
    {
        var existingList = existingServers.ToList();
        var incomingList = incomingServers.ToList();

        // Pre-resolve unique hostnames in bounded parallel so 50+ offline/VPN hosts don't stall sequentially
        var allHosts = existingList
            .Concat(incomingList)
            .Where(s => !string.IsNullOrWhiteSpace(s.Hostname))
            .Select(s => s.Hostname.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var resolvedCache = new ConcurrentDictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        Parallel.ForEach(
            allHosts,
            new ParallelOptions { MaxDegreeOfParallelism = 10 },
            host =>
            {
                var list = _addressResolver(host)
                    .Where(k => !string.IsNullOrWhiteSpace(k))
                    .Select(k => k.Trim())
                    .ToList();
                resolvedCache[host] = list;
            });

        var result = new List<TargetServer>();
        var keyToIndex = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        if (mode == ServerImportMode.MergeAndUpdate)
        {
            foreach (var existing in existingList)
            {
                if (string.IsNullOrWhiteSpace(existing.Hostname))
                {
                    continue;
                }

                var normalized = CloneTrimmed(existing);
                var keys = GetAllIdentityKeys(normalized.Hostname, resolvedCache);
                if (TryFindExistingIndex(keyToIndex, keys, out _))
                {
                    continue;
                }

                var idx = result.Count;
                result.Add(normalized);
                RegisterKeys(keyToIndex, keys, idx);
            }
        }

        var added = 0;
        var updated = 0;
        var collapsed = 0;

        foreach (var rawIncoming in incomingList)
        {
            if (string.IsNullOrWhiteSpace(rawIncoming.Hostname))
            {
                continue;
            }

            var incoming = CloneTrimmed(rawIncoming);
            var keys = GetAllIdentityKeys(incoming.Hostname, resolvedCache);

            if (TryFindExistingIndex(keyToIndex, keys, out var existingIndex))
            {
                var target = result[existingIndex];
                var wasAliasDuplicate = !target.Hostname.Equals(incoming.Hostname, StringComparison.OrdinalIgnoreCase);
                if (wasAliasDuplicate)
                {
                    collapsed++;
                }

                // Replace existing server metadata with the newly imported/added values
                target.Hostname = incoming.Hostname;
                if (!string.IsNullOrWhiteSpace(incoming.DisplayName))
                {
                    target.DisplayName = incoming.DisplayName;
                }

                if (!string.IsNullOrWhiteSpace(incoming.EnvironmentTag))
                {
                    target.EnvironmentTag = incoming.EnvironmentTag;
                }

                target.ExecutionWave = TargetServer.NormalizeWave(incoming.ExecutionWave);
                target.Enabled = incoming.Enabled;
                RegisterKeys(keyToIndex, keys, existingIndex);
                updated++;
            }
            else
            {
                var idx = result.Count;
                result.Add(incoming);
                RegisterKeys(keyToIndex, keys, idx);
                added++;
            }
        }

        return new ServerMergeResult(result, added, updated, collapsed);
    }

    private List<string> GetAllIdentityKeys(
        string hostname,
        ConcurrentDictionary<string, List<string>> resolvedCache)
    {
        var keys = new List<string>(4) { hostname.Trim() };

        // Normalize local aliases to local machine identity
        if (WmiConnectionFactory.IsLocalHost(hostname))
        {
            keys.Add(Environment.MachineName);
            keys.Add("127.0.0.1");
        }

        // Add short hostname if FQDN (not an IP address)
        if (!IPAddress.TryParse(hostname, out _))
        {
            var dot = hostname.IndexOf('.');
            if (dot > 0)
            {
                keys.Add(hostname[..dot]);
            }
        }

        if (resolvedCache.TryGetValue(hostname.Trim(), out var resolved))
        {
            keys.AddRange(resolved);
        }

        return keys.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static bool TryFindExistingIndex(
        Dictionary<string, int> keyToIndex,
        IEnumerable<string> keys,
        out int index)
    {
        foreach (var k in keys)
        {
            if (keyToIndex.TryGetValue(k, out index))
            {
                return true;
            }
        }

        index = -1;
        return false;
    }

    private static void RegisterKeys(Dictionary<string, int> keyToIndex, IEnumerable<string> keys, int index)
    {
        foreach (var k in keys)
        {
            keyToIndex[k] = index;
        }
    }

    private static TargetServer CloneTrimmed(TargetServer s) => new()
    {
        Hostname = s.Hostname.Trim(),
        DisplayName = s.DisplayName?.Trim() ?? string.Empty,
        EnvironmentTag = string.IsNullOrWhiteSpace(s.EnvironmentTag) ? "Production" : s.EnvironmentTag.Trim(),
        ExecutionWave = TargetServer.NormalizeWave(s.ExecutionWave),
        Enabled = s.Enabled
    };

    private static IEnumerable<string> ResolveCanonicalKeysBestEffort(string host)
    {
        var keys = new List<string>();
        try
        {
            // Fast best-effort DNS lookup with 400ms cap so offline/non-DNS hosts never stall UI
            var task = Task.Run(() =>
            {
                if (IPAddress.TryParse(host, out var ip))
                {
                    var results = new List<string> { ip.ToString() };
                    try
                    {
                        var entry = Dns.GetHostEntry(ip);
                        if (!string.IsNullOrWhiteSpace(entry.HostName))
                        {
                            results.Add(entry.HostName);
                            var dot = entry.HostName.IndexOf('.');
                            if (dot > 0) results.Add(entry.HostName[..dot]);
                        }
                    }
                    catch (Exception ex)
                    {
                        AppDiagnostics.Info(nameof(ServerInventoryMerger), $"Reverse DNS lookup skipped for '{host}': {ex.Message}");
                    }

                    return results;
                }

                var addresses = Dns.GetHostAddresses(host);
                return addresses
                    .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
                    .Select(a => a.ToString())
                    .ToList();
            });

            if (task.Wait(TimeSpan.FromMilliseconds(400)))
            {
                keys.AddRange(task.Result);
            }
        }
        catch (Exception ex)
        {
            AppDiagnostics.Info(nameof(ServerInventoryMerger), $"DNS alias lookup skipped for '{host}': {ex.Message}");
        }

        return keys;
    }
}
