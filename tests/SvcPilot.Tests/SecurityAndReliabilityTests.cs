using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class SecurityAndReliabilityTests
{
    [Fact]
    public void ProtectedCredentialStore_EncryptsWithDpapi_NeverStoresPlaintext_AndClearsCleanly()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"sag_dpapi_{Guid.NewGuid():N}.dpapi");
        const string secretPassword = "UltraSecret_Dpapi_Test_99!";

        try
        {
            var store = new ProtectedCredentialStore(tempFile);
            Assert.False(store.HasSavedCredentials());

            store.Save(@"CONTOSO\admin_user", secretPassword.AsSpan());

            Assert.True(store.HasSavedCredentials());
            var rawOnDisk = File.ReadAllText(tempFile);
            Assert.DoesNotContain(secretPassword, rawOnDisk);
            Assert.DoesNotContain("admin_user", rawOnDisk);

            var loaded = store.TryLoad(out var user, out var pwdChars);
            Assert.True(loaded);
            Assert.Equal(@"CONTOSO\admin_user", user);
            Assert.Equal(secretPassword, new string(pwdChars));
            Array.Clear(pwdChars, 0, pwdChars.Length);

            store.Clear();
            Assert.False(store.HasSavedCredentials());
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

    [Theory]
    [InlineData("MSSQLSERVER", true, "SQL Server Engine")]
    [InlineData("MSSQL$PROD01", true, "SQL Server Engine")]
    [InlineData("SQLSERVERAGENT", true, "SQL Server Agent")]
    [InlineData("SQLAgent$PROD01", true, "SQL Server Agent")]
    [InlineData("MsDtsServer160", true, "SQL Server Integration Services (SSIS)")]
    [InlineData("PowerBIReportServer", true, "SQL Server Reporting Services (SSRS)")]
    [InlineData("AOS60$01", false, "")]
    [InlineData("Spooler", false, "")]
    public void SqlServiceNameClassifier_IdentifiesSqlServicesAsSafetyNet(
        string serviceName,
        bool expectedIsSql,
        string expectedType)
    {
        Assert.Equal(expectedIsSql, SqlServiceNameClassifier.LooksLikeSqlService(serviceName));
        if (expectedIsSql)
        {
            Assert.Equal(expectedType, SqlServiceNameClassifier.InferSqlTypeName(serviceName));
        }
    }

    [Fact]
    public async Task WmiServiceUpdater_BlocksSqlServiceUpdate_WhenSqlWmiNamespaceUnavailable()
    {
        var sqlWithoutWmi = new ServiceItem
        {
            ServerName = "SQL-SRV-01.contoso.local",
            ServiceName = "MSSQLSERVER",
            DisplayName = "SQL Server (MSSQLSERVER)",
            AccountName = @"CONTOSO\svc_sql",
            State = "Running",
            StartMode = "Automatic",
            Kind = ServiceKind.SqlServerService,
            SqlWmiNamespace = null,
            SqlWmiUnavailable = true
        };

        var updater = new WmiServiceUpdater();
        var (success, _, message) = await updater.UpdateServiceCredentialsAsync(
            sqlWithoutWmi,
            @"CONTOSO\svc_sql",
            "NewP@ss2026!".AsMemory(),
            restartService: false);

        Assert.False(success);
        Assert.Contains("Blocked for safety", message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task BatchOrchestrator_DryRun_FlagsBlockedSqlServiceWhenWmiUnavailable()
    {
        var demo = new DemoBackendProvider();
        var orchestrator = new BatchOrchestrator(demo, demo);
        var blockedSql = new ServiceItem
        {
            ServerName = "SQL-SRV-01.contoso.local",
            ServiceName = "MSSQLSERVER",
            DisplayName = "SQL Server (MSSQLSERVER)",
            AccountName = @"CONTOSO\svc_sql",
            State = "Running",
            StartMode = "Automatic",
            Kind = ServiceKind.SqlServerService,
            SqlWmiNamespace = null,
            SqlWmiUnavailable = true
        };

        using var req = new BatchUpdateRequest
        {
            SelectedServices = [blockedSql],
            DryRun = true
        };

        var report = await orchestrator.ExecuteBatchAsync(req);

        Assert.Equal(0, report.SucceededCount);
        Assert.Equal(1, report.FailedCount);
        Assert.Contains("BLOCKED for safety", report.Outcomes[0].Message);
    }

    [Fact]
    public void ServerInventoryStore_Load_RecoversGracefullyFromCorruptJson()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"sag_corrupt_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var filePath = Path.Combine(tempDir, "servers.json");

        try
        {
            File.WriteAllText(filePath, "{ this is broken truncated json [");
            var store = new ServerInventoryStore(filePath);

            var loaded = store.Load();

            Assert.Empty(loaded);
            Assert.NotEmpty(Directory.GetFiles(tempDir, "*.corrupt"));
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
    public void WmiConnectionFactory_IsLocalHost_RecognizesLocalAliases()
    {
        Assert.True(WmiConnectionFactory.IsLocalHost("localhost"));
        Assert.True(WmiConnectionFactory.IsLocalHost("127.0.0.1"));
        Assert.True(WmiConnectionFactory.IsLocalHost("."));
        Assert.True(WmiConnectionFactory.IsLocalHost(Environment.MachineName));
        Assert.False(WmiConnectionFactory.IsLocalHost("198.51.100.42"));
    }

    [Fact]
    public async Task AdHealthCacheService_CachesWithinTtlAndForcesRefreshWhenRequested()
    {
        var calls = 0;
        var fakeAd = new CountingAdService(() => Interlocked.Increment(ref calls));
        using var cache = new AdHealthCacheService(TimeSpan.FromMinutes(5));

        var first = await cache.GetHealthAsync(fakeAd, @"CONTOSO\svc_app", null, default, forceLive: false);
        var second = await cache.GetHealthAsync(fakeAd, @"CONTOSO\svc_app", null, default, forceLive: false);
        var forced = await cache.GetHealthAsync(fakeAd, @"CONTOSO\svc_app", null, default, forceLive: true);

        Assert.NotNull(first);
        Assert.NotNull(second);
        Assert.NotNull(forced);
        Assert.Equal(2, calls);
    }

    [Fact]
    public void LegacyDataMigrator_CopiesMissingFilesWithoutOverwritingExisting()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"svcpilot_mig_{Guid.NewGuid():N}");
        var legacyDir = Path.Combine(tempRoot, "ServiceAccountGuard");
        var newDir = Path.Combine(tempRoot, "SvcPilot");

        try
        {
            Directory.CreateDirectory(legacyDir);
            Directory.CreateDirectory(newDir);

            File.WriteAllText(Path.Combine(legacyDir, "servers.json"), "[{\"Hostname\":\"10.0.0.1\"}]");
            File.WriteAllText(Path.Combine(legacyDir, "settings.json"), "{\"IsDemoMode\":true}");
            File.WriteAllText(Path.Combine(newDir, "settings.json"), "{\"IsDemoMode\":false}");

            LegacyDataMigrator.MigrateIfNeeded(tempRoot);

            Assert.True(File.Exists(Path.Combine(newDir, "servers.json")));
            Assert.Contains("10.0.0.1", File.ReadAllText(Path.Combine(newDir, "servers.json")));
            Assert.Contains("false", File.ReadAllText(Path.Combine(newDir, "settings.json")));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void AppSettings_DefaultsToManualScanOnLaunch_AndPersistsOptIn()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"svcpilot_settings_{Guid.NewGuid():N}.json");
        try
        {
            var store = new SettingsStore(tempFile);
            var fresh = store.Load();
            Assert.False(fresh.AutoScanOnStartup);

            fresh.AutoScanOnStartup = true;
            store.Save(fresh);

            var reloaded = store.Load();
            Assert.True(reloaded.AutoScanOnStartup);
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
    public void ActiveDirectoryService_ParseAdExpiryFileTime_HandlesDirectLongNegativeLowPartAndSentinels()
    {
        var expected = new DateTime(2027, 1, 24, 10, 9, 15, DateTimeKind.Local);
        var fileTime = expected.ToFileTime();

        // Direct long (returned by DirectorySearcher SearchScope.Base)
        var parsedDirect = ActiveDirectoryService.ParseAdExpiryFileTime(fileTime);
        Assert.Equal(expected, parsedDirect);

        // Split HighPart / LowPart with signed Int32 (including negative LowPart bit pattern)
        var high = (int)(fileTime >> 32);
        var low = unchecked((int)(fileTime & 0xFFFFFFFFL));
        var fakeComObj = new FakeLargeInteger(high, low);
        var parsedSplit = ActiveDirectoryService.ParseAdExpiryFileTime(fakeComObj);
        Assert.Equal(expected, parsedSplit);

        // Explicit negative LowPart test case
        var negLowFileTime = ((long)31297856 << 32) | unchecked((uint)(-1234567890));
        var negLowParsed = ActiveDirectoryService.ConvertLargeIntegerToInt64(new FakeLargeInteger(31297856, -1234567890));
        Assert.Equal(negLowFileTime, negLowParsed);

        // AD sentinels for never-expires / unset must return null cleanly without throwing
        Assert.Null(ActiveDirectoryService.ParseAdExpiryFileTime(null));
        Assert.Null(ActiveDirectoryService.ParseAdExpiryFileTime(0L));
        Assert.Null(ActiveDirectoryService.ParseAdExpiryFileTime(long.MaxValue));
    }

    private sealed record FakeLargeInteger(int HighPart, int LowPart);

    private sealed class CountingAdService : IActiveDirectoryService
    {
        private readonly Func<int> _onCall;

        public CountingAdService(Func<int> onCall) => _onCall = onCall;

        public Task<AccountHealthInfo> GetAccountHealthAsync(
            string accountName,
            string? directoryAuthAccount = null,
            ReadOnlyMemory<char> directoryAuthPassword = default,
            CancellationToken cancellationToken = default)
        {
            _onCall();
            return Task.FromResult(new AccountHealthInfo
            {
                AccountInput = accountName,
                IsFound = true,
                IsEnabled = true,
                PasswordExpiresOn = DateTime.Now.AddDays(30)
            });
        }

        public Task<(bool IsValid, string Message)> ValidateCredentialsAsync(
            string accountName,
            ReadOnlyMemory<char> password,
            string? directoryAuthAccount = null,
            ReadOnlyMemory<char> directoryAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            Task.FromResult((true, "OK"));

        public Task<(bool Success, string Message)> ChangePasswordAsync(
            string accountName,
            ReadOnlyMemory<char> currentPassword,
            ReadOnlyMemory<char> newPassword,
            string? directoryAuthAccount = null,
            ReadOnlyMemory<char> directoryAuthPassword = default,
            CancellationToken cancellationToken = default) =>
            Task.FromResult((true, "OK"));
    }
}
