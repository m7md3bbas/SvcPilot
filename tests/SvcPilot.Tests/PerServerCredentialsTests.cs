using System.Collections.Concurrent;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class PerServerCredentialsTests
{
    [Fact]
    public void PerServerCredentialStore_EncryptsWithDpapi_IsolatesServersAndCleansUpFileWhenEmpty()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"svcpilot_per_srv_{Guid.NewGuid():N}.dpapi");
        const string secretA = "SecretAlpha_2026!@#";
        const string secretB = "SecretBeta_2026!@#";

        try
        {
            var store = new PerServerCredentialStore(tempFile);
            Assert.Empty(store.LoadAll());

            store.SaveServer("10.50.0.10", @"WEST\admin_west", secretA.AsSpan());
            store.SaveServer("10.60.0.20", @".\Administrator", secretB.AsSpan());

            // Must never store plaintext usernames or passwords on disk
            var rawOnDisk = File.ReadAllText(tempFile);
            Assert.DoesNotContain(secretA, rawOnDisk);
            Assert.DoesNotContain(secretB, rawOnDisk);
            Assert.DoesNotContain("admin_west", rawOnDisk);

            var loaded = store.LoadAll();
            Assert.Equal(2, loaded.Count);
            Assert.Equal(@"WEST\admin_west", loaded["10.50.0.10"].Username);
            Assert.Equal(secretA, new string(loaded["10.50.0.10"].PasswordChars));
            Assert.Equal(@".\Administrator", loaded["10.60.0.20"].Username);
            Assert.Equal(secretB, new string(loaded["10.60.0.20"].PasswordChars));

            store.RemoveServer("10.50.0.10");
            Assert.False(store.HasSavedServer("10.50.0.10"));
            Assert.True(store.HasSavedServer("10.60.0.20"));

            store.RemoveServer("10.60.0.20");
            Assert.False(File.Exists(tempFile));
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
    public void RemoteCredentialSession_ResolvesPerServerBeforeProfileDefault_AndZerosAllOnDispose()
    {
        var defaultBuf = "DefaultP@ss1234!".ToCharArray();
        var overrideBuf = "ServerOverride99!".ToCharArray();

        var session = new RemoteCredentialSession();
        session.Set(@"CONTOSO\default_admin", defaultBuf);
        session.SetServerOverride("SQL-WEST-01", @"WEST\sql_admin", overrideBuf);

        var westAuth = session.ResolveForServer("sql-west-01");
        var eastAuth = session.ResolveForServer("SQL-EAST-01");

        Assert.Equal(@"WEST\sql_admin", westAuth.Username);
        Assert.Equal("ServerOverride99!", new string(westAuth.Password.Span));
        Assert.Equal(@"CONTOSO\default_admin", eastAuth.Username);
        Assert.Equal("DefaultP@ss1234!", new string(eastAuth.Password.Span));

        // Clearing profile default keeps per-server overrides intact
        session.ClearProfileDefault();
        Assert.False(session.HasCredentials);
        Assert.True(session.HasServerOverride("SQL-WEST-01"));
        Assert.Null(session.ResolveForServer("SQL-EAST-01").Username);
        Assert.Equal(@"WEST\sql_admin", session.ResolveForServer("SQL-WEST-01").Username);

        // UpdateMatchingPasswords refreshes matching server override
        var updatedHosts = session.UpdateMatchingPasswords(@"WEST\sql_admin", "RotatedWestP@ss2026!".AsMemory());
        Assert.Single(updatedHosts);
        Assert.Equal("RotatedWestP@ss2026!", new string(session.ResolveForServer("SQL-WEST-01").Password.Span));

        session.Dispose();
        Assert.Equal(0, session.ServerOverrideCount);
        Assert.All(defaultBuf, ch => Assert.Equal('\0', ch));
        Assert.All(overrideBuf, ch => Assert.Equal('\0', ch));
    }

    [Fact]
    public async Task BatchOrchestrator_AndWmiLocks_UsePerServerCredentialsPerHost()
    {
        var demo = new DemoBackendProvider();
        var authByHost = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var lockAuthByHost = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        var trackingUpdater = new AuthRecordingUpdater((host, user) => authByHost[host] = user ?? "<windows>");
        var leaseStore = new AuthRecordingLeaseStore((host, user) => lockAuthByHost[host] = user ?? "<windows>");
        var lockManager = new WmiTargetServerLockManager(
            leaseStore,
            leaseTtl: TimeSpan.FromMinutes(10),
            localMutexName: $"Local\\SvcPilot.PerSrvAuth.{Guid.NewGuid():N}",
            fencingDelayMs: 5);

        using var session = new RemoteCredentialSession();
        session.Set(@"CONTOSO\profile_admin", "ProfilePass123!".ToCharArray());
        session.SetServerOverride("WEST-SQL-01", @"WEST\custom_admin", "WestPass123!".ToCharArray());

        var services = new List<ServiceItem>
        {
            new()
            {
                ServerName = "WEST-SQL-01",
                ServerLabel = "West SQL",
                ServiceName = "SvcWest",
                DisplayName = "West Service",
                AccountName = @"CONTOSO\svc_app",
                State = "Running",
                StartMode = "Automatic"
            },
            new()
            {
                ServerName = "EAST-APP-01",
                ServerLabel = "East App",
                ServiceName = "SvcEast",
                DisplayName = "East Service",
                AccountName = @"CONTOSO\svc_app",
                State = "Running",
                StartMode = "Automatic"
            }
        };

        var orchestrator = new BatchOrchestrator(demo, trackingUpdater, maxParallelServers: 2, lockManager: lockManager);
        using var req = new BatchUpdateRequest
        {
            SelectedServices = services,
            PasswordChars = "K9m#vQ4x-R2n?pT8wZ5+".ToCharArray(),
            RemoteSession = session,
            ValidateWithAdFirst = false,
            DryRun = false
        };

        var report = await orchestrator.ExecuteBatchAsync(req);

        Assert.Equal(2, report.SucceededCount);
        Assert.Equal(@"WEST\custom_admin", authByHost["WEST-SQL-01"]);
        Assert.Equal(@"CONTOSO\profile_admin", authByHost["EAST-APP-01"]);
        Assert.Equal(@"WEST\custom_admin", lockAuthByHost["WEST-SQL-01"]);
        Assert.Equal(@"CONTOSO\profile_admin", lockAuthByHost["EAST-APP-01"]);
    }

    [Fact]
    public void ProfileStore_IsolatesPerServerCredentialPathsByProfile()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"svcpilot_prof_srvcred_{Guid.NewGuid():N}");
        var store = new ProfileStore(tempRoot);
        var defaultPath = store.GetPerServerCredentialStorePath(ConnectionProfile.DefaultProfileId);
        var vpnPath = store.GetPerServerCredentialStorePath("vpn_branch");

        Assert.Equal(Path.Combine(tempRoot, "server-creds.dpapi"), defaultPath);
        Assert.Equal(Path.Combine(tempRoot, "Profiles", "vpn_branch", "server-creds.dpapi"), vpnPath);
    }

    private sealed class AuthRecordingUpdater : IServiceCredentialUpdater
    {
        private readonly Action<string, string?> _record;

        public AuthRecordingUpdater(Action<string, string?> record) => _record = record;

        public Task<(bool Reachable, string Message)> CheckServerReachableAsync(
            string serverName, string? remoteAuthAccount = null, ReadOnlyMemory<char> remoteAuthPassword = default, CancellationToken cancellationToken = default)
        {
            _record(serverName, remoteAuthAccount);
            return Task.FromResult((true, "OK"));
        }

        public Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
            ServiceItem service, string accountName, ReadOnlyMemory<char> password, bool restartService,
            string? remoteAuthAccount = null, ReadOnlyMemory<char> remoteAuthPassword = default, CancellationToken cancellationToken = default)
        {
            _record(service.ServerName, remoteAuthAccount);
            return Task.FromResult((true, "Running", "Updated"));
        }

        public Task<(bool Success, string AfterState, string Message)> StartServiceAsync(
            ServiceItem service, string? remoteAuthAccount = null, ReadOnlyMemory<char> remoteAuthPassword = default, CancellationToken cancellationToken = default) =>
            Task.FromResult((true, "Running", "Started"));
    }

    private sealed class AuthRecordingLeaseStore : IRemoteRegistryLeaseStore
    {
        private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, string>> _data = new(StringComparer.OrdinalIgnoreCase);
        private readonly Action<string, string?> _record;

        public AuthRecordingLeaseStore(Action<string, string?> record) => _record = record;

        public Task<string?> ReadLeaseJsonAsync(string host, string valueName, string? remoteAuthAccount, ReadOnlyMemory<char> remoteAuthPassword, CancellationToken cancellationToken = default)
        {
            _record(host, remoteAuthAccount);
            return Task.FromResult(_data.TryGetValue(host, out var dict) && dict.TryGetValue(valueName, out var v) ? v : null);
        }

        public Task WriteLeaseJsonAsync(string host, string valueName, string json, string? remoteAuthAccount, ReadOnlyMemory<char> remoteAuthPassword, CancellationToken cancellationToken = default)
        {
            _record(host, remoteAuthAccount);
            _data.GetOrAdd(host, _ => new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase))[valueName] = json;
            return Task.CompletedTask;
        }

        public Task DeleteLeaseValueAsync(string host, string valueName, string? remoteAuthAccount, ReadOnlyMemory<char> remoteAuthPassword, CancellationToken cancellationToken = default)
        {
            _record(host, remoteAuthAccount);
            if (_data.TryGetValue(host, out var dict)) dict.TryRemove(valueName, out _);
            return Task.CompletedTask;
        }

        public Task<IReadOnlyDictionary<string, string>> ListAllLeaseValuesAsync(string host, string? remoteAuthAccount, ReadOnlyMemory<char> remoteAuthPassword, CancellationToken cancellationToken = default)
        {
            _record(host, remoteAuthAccount);
            IReadOnlyDictionary<string, string> copy = _data.TryGetValue(host, out var dict)
                ? new Dictionary<string, string>(dict, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            return Task.FromResult(copy);
        }
    }
}
