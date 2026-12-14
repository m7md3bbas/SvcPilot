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
}
