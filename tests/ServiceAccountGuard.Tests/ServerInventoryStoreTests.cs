using ServiceAccountGuard.Core.Models;
using ServiceAccountGuard.Core.Services;

namespace ServiceAccountGuard.Tests;

public sealed class ServerInventoryStoreTests
{
    [Fact]
    public void SaveAndLoad_RoundTripsServers()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"sag_inv_{Guid.NewGuid():N}.json");
        try
        {
            var store = new ServerInventoryStore(tempFile);
            var servers = new List<TargetServer>
            {
                new() { Hostname = "SQL-01.contoso.local", DisplayName = "SQL Primary", EnvironmentTag = "Production", Enabled = true },
                new() { Hostname = "APP-02.contoso.local", DisplayName = "BI Node", EnvironmentTag = "Staging", Enabled = false }
            };

            store.Save(servers);
            var loaded = store.Load();

            Assert.Equal(2, loaded.Count);
            Assert.Equal("SQL-01.contoso.local", loaded[0].Hostname);
            Assert.False(loaded[1].Enabled);
        }
        finally
        {
            if (File.Exists(tempFile))
            {
                File.Delete(tempFile);
            }
        }
    }

    [Fact]
    public void ImportFromFile_ParsesCsvWithHeaderAndComments()
    {
        var tempCsv = Path.Combine(Path.GetTempPath(), $"sag_import_{Guid.NewGuid():N}.csv");
        try
        {
            File.WriteAllText(tempCsv, """
                # Sample server list
                Hostname,DisplayName,EnvironmentTag
                SQL-SRV-01.contoso.local,Primary SQL,Production
                BI-APP-01.contoso.local,BI App,Staging
                """);

            var imported = ServerInventoryStore.ImportFromFile(tempCsv);

            Assert.Equal(2, imported.Count);
            Assert.Equal("SQL-SRV-01.contoso.local", imported[0].Hostname);
            Assert.Equal("Primary SQL", imported[0].DisplayName);
            Assert.Equal("Staging", imported[1].EnvironmentTag);
        }
        finally
        {
            if (File.Exists(tempCsv))
            {
                File.Delete(tempCsv);
            }
        }
    }

    [Fact]
    public void Merger_MergeAndUpdate_CollapsesIpAndHostnameAliasAndReplacesLabel()
    {
        // Simulated DNS resolver mapping APP-SRV-01 <-> 10.0.0.25
        var merger = new ServerInventoryMerger(host => host.ToUpperInvariant() switch
        {
            "APP-SRV-01" => ["10.0.0.25"],
            "10.0.0.25" => ["APP-SRV-01"],
            _ => Array.Empty<string>()
        });

        var existing = new List<TargetServer>
        {
            new() { Hostname = "10.0.0.25", DisplayName = "Old Label", EnvironmentTag = "Staging", Enabled = true },
            new() { Hostname = "10.0.0.10", DisplayName = "SQL Node", EnvironmentTag = "Production", Enabled = true }
        };

        var incoming = new List<TargetServer>
        {
            new() { Hostname = "APP-SRV-01", DisplayName = "Primary App", EnvironmentTag = "Production", Enabled = true },
            new() { Hostname = "10.0.0.10", DisplayName = "SQL Primary Updated", EnvironmentTag = "Production", Enabled = true },
            new() { Hostname = "10.0.0.50", DisplayName = "Tax Server", EnvironmentTag = "Production", Enabled = true }
        };

        var result = merger.ApplyImport(existing, incoming, ServerImportMode.MergeAndUpdate);

        Assert.Equal(3, result.ResultingServers.Count);
        Assert.Equal(1, result.AddedCount);
        Assert.Equal(2, result.UpdatedCount);
        Assert.Equal(1, result.DuplicateAliasesCollapsed);
        Assert.Equal("Primary App", result.ResultingServers[0].DisplayName);
        Assert.Equal("SQL Primary Updated", result.ResultingServers[1].DisplayName);
        Assert.Equal("Tax Server", result.ResultingServers[2].DisplayName);
    }

    [Fact]
    public void Merger_ReplaceAll_ReplacesEntireListAndDeduplicatesIncoming()
    {
        var merger = new ServerInventoryMerger(_ => Array.Empty<string>());
        var existing = new List<TargetServer>
        {
            new() { Hostname = "OLD-SRV-01", DisplayName = "Old Server", EnvironmentTag = "Production" }
        };

        var incoming = new List<TargetServer>
        {
            new() { Hostname = "10.0.0.1", DisplayName = "Node A", EnvironmentTag = "Production" },
            new() { Hostname = "10.0.0.1", DisplayName = "Node A Renamed", EnvironmentTag = "Staging" },
            new() { Hostname = "10.0.0.2", DisplayName = "Node B", EnvironmentTag = "Production" }
        };

        var result = merger.ApplyImport(existing, incoming, ServerImportMode.ReplaceAll);

        Assert.Equal(2, result.ResultingServers.Count);
        Assert.Equal("Node A Renamed", result.ResultingServers[0].DisplayName);
        Assert.Equal("Staging", result.ResultingServers[0].EnvironmentTag);
        Assert.DoesNotContain(result.ResultingServers, s => s.Hostname == "OLD-SRV-01");
    }
}
