using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class ProfileStoreTests
{
    [Fact]
    public void Load_SeedsDefaultProfileMappedToLegacyRootPaths()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_prof_def_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new ProfileStore(tempDir);
            var settings = new AppSettings
            {
                TargetAccount = @"CONTOSO\svc_bi_prod",
                ScanAllCustomDomainAccounts = false
            };

            var catalog = store.Load(settings);

            Assert.Single(catalog.Profiles);
            Assert.Equal(ConnectionProfile.DefaultProfileId, catalog.ActiveProfileId);
            Assert.Equal(ConnectionProfile.DefaultProfileId, catalog.Profiles[0].Id);
            Assert.Equal(@"CONTOSO\svc_bi_prod", catalog.Profiles[0].TargetAccount);
            Assert.False(catalog.Profiles[0].ScanAllCustomDomainAccounts);

            // Backward compatibility: default profile uses exact legacy root files
            Assert.Equal(Path.Combine(tempDir, "servers.json"), store.GetServerInventoryPath(ConnectionProfile.DefaultProfileId));
            Assert.Equal(Path.Combine(tempDir, "connectas.dpapi"), store.GetCredentialStorePath(ConnectionProfile.DefaultProfileId));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void CreateProfile_IsolatesServerListsAndDpapiCredentialsPerProfile()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_prof_iso_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new ProfileStore(tempDir);
            var catalog = store.Load();

            var vpnProfile = store.CreateProfile("VPN Site", "Remote servers over VPN");
            catalog.Profiles.Add(vpnProfile);
            catalog.ActiveProfileId = vpnProfile.Id;
            store.Save(catalog);

            // Save separate servers in Default vs VPN Site
            var defaultServers = new ServerInventoryStore(store.GetServerInventoryPath(ConnectionProfile.DefaultProfileId));
            var vpnServers = new ServerInventoryStore(store.GetServerInventoryPath(vpnProfile.Id));

            defaultServers.Save([new TargetServer { Hostname = "LAN-SQL-01", DisplayName = "Office SQL" }]);
            vpnServers.Save([new TargetServer { Hostname = "VPN-APP-01", DisplayName = "Remote VPN App" }]);

            // Save separate DPAPI credentials (DOMAIN\user vs email@domain) in Default vs VPN Site
            var defaultCreds = new ProtectedCredentialStore(store.GetCredentialStorePath(ConnectionProfile.DefaultProfileId));
            var vpnCreds = new ProtectedCredentialStore(store.GetCredentialStorePath(vpnProfile.Id));

            defaultCreds.Save(@"CONTOSO\office_admin", "OfficeP@ss1!".ToCharArray());
            vpnCreds.Save("admin@remote-vpn.example", "VpnEmailP@ss2!".ToCharArray());

            // Verify zero cross-contamination
            Assert.Single(defaultServers.Load());
            Assert.Equal("LAN-SQL-01", defaultServers.Load()[0].Hostname);
            Assert.Single(vpnServers.Load());
            Assert.Equal("VPN-APP-01", vpnServers.Load()[0].Hostname);

            Assert.True(defaultCreds.TryLoad(out var defUser, out var defPwd));
            Assert.Equal(@"CONTOSO\office_admin", defUser);
            Assert.Equal("OfficeP@ss1!", new string(defPwd));

            Assert.True(vpnCreds.TryLoad(out var vpnUser, out var vpnPwd));
            Assert.Equal("admin@remote-vpn.example", vpnUser);
            Assert.Equal("VpnEmailP@ss2!", new string(vpnPwd));

            // Round-trip catalog load
            var reloaded = store.Load();
            Assert.Equal(2, reloaded.Profiles.Count);
            Assert.Equal(vpnProfile.Id, reloaded.ActiveProfileId);

            // Deleting VPN profile removes its folder & credentials while preserving Default
            store.DeleteProfileData(vpnProfile.Id);
            Assert.False(vpnCreds.HasSavedCredentials());
            Assert.True(defaultCreds.HasSavedCredentials());
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void DeleteProfileData_ThrowsForDefaultProfile_AndSanitizeBlocksPathTraversal()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_prof_sec_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new ProfileStore(tempDir);

            Assert.Throws<InvalidOperationException>(() =>
                store.DeleteProfileData(ConnectionProfile.DefaultProfileId));

            var sanitized = ProfileStore.SanitizeProfileId(@"..\..\outside\evil");
            Assert.DoesNotContain("..", sanitized);
            Assert.DoesNotContain("\\", sanitized);
            Assert.DoesNotContain("/", sanitized);

            var resolvedPath = store.GetServerInventoryPath(@"..\..\outside\evil");
            Assert.StartsWith(Path.Combine(tempDir, "Profiles"), resolvedPath, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void Load_RecoversGracefullyFromCorruptCatalogJson()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_prof_corrupt_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new ProfileStore(tempDir);
            File.WriteAllText(store.CatalogFilePath, "{ broken json !!!");

            var catalog = store.Load();
            Assert.Single(catalog.Profiles);
            Assert.Equal(ConnectionProfile.DefaultProfileId, catalog.ActiveProfileId);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
