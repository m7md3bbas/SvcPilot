using System.Collections.Concurrent;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class DistributedLockingTests
{
    [Fact]
    public async Task SingleInstanceGuard_BlocksSecondInstance_AndSignalsFirstToActivate()
    {
        var baseName = $"SvcPilot.TestSingle.{Guid.NewGuid():N}";
        var activated = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var first = SingleInstanceGuard.TryAcquire(baseName);
        Assert.True(first.IsPrimaryInstance);
        Assert.NotNull(first.Guard);

        using (first.Guard)
        {
            first.Guard!.ActivationRequested += () => activated.TrySetResult(true);

            var second = SingleInstanceGuard.TryAcquire(baseName);
            Assert.False(second.IsPrimaryInstance);
            Assert.Null(second.Guard);
            Assert.True(second.SignaledExistingInstance);

            var completed = await Task.WhenAny(activated.Task, Task.Delay(2000));
            Assert.Same(activated.Task, completed);
            Assert.True(await activated.Task);
        }
    }

    [Fact]
    public async Task SingleInstanceGuard_AllowsHandover_WhenFirstReleasesDuringWait()
    {
        var baseName = $"SvcPilot.TestHandover.{Guid.NewGuid():N}";
        var first = SingleInstanceGuard.TryAcquire(baseName);
        Assert.True(first.IsPrimaryInstance);
        Assert.NotNull(first.Guard);

        // Simulate Restart as Admin releasing the old instance 150ms after the new process starts
        _ = Task.Run(async () =>
        {
            await Task.Delay(150);
            first.Guard!.Dispose();
        });

        var restarted = await Task.Run(() =>
            SingleInstanceGuard.TryAcquire(baseName, waitForHandover: TimeSpan.FromSeconds(3)));

        Assert.True(restarted.IsPrimaryInstance);
        Assert.NotNull(restarted.Guard);
        restarted.Guard!.Dispose();
    }

    [Fact]
    public async Task LocalMutexLockManager_BlocksSecondCallerAndReleasesAcrossThreads()
    {
        var mutexName = $"Local\\SvcPilot.Test.{Guid.NewGuid():N}";
        var manager = new LocalMutexLockManager(mutexName);
        var scope = new BatchLockScope { Servers = ["SRV-01"], InitiatedBy = @"CONTOSO\admin1" };

        var first = await manager.AcquireAsync(scope);
        Assert.True(first.Acquired);
        Assert.NotNull(first.Handle);

        var second = await manager.AcquireAsync(scope);
        Assert.False(second.Acquired);
        Assert.Contains("already running", second.Message, StringComparison.OrdinalIgnoreCase);

        // Dispose from a completely different ThreadPool thread to verify zero Mutex thread-affinity errors
        await Task.Run(async () => await first.Handle!.DisposeAsync());

        var third = await manager.AcquireAsync(scope);
        Assert.True(third.Acquired);
        await third.Handle!.DisposeAsync();
    }

    [Fact]
    public async Task WmiLockManager_BlocksSameServer_AllowsDisjointServers()
    {
        var store = new InMemoryRegistryLeaseStore();
        var adminA = new WmiTargetServerLockManager(
            store,
            coordinatorServer: null,
            leaseTtl: TimeSpan.FromMinutes(10),
            localMutexName: $"Local\\SvcPilot.Test.{Guid.NewGuid():N}",
            fencingDelayMs: 0);
        var adminB = new WmiTargetServerLockManager(
            store,
            coordinatorServer: null,
            leaseTtl: TimeSpan.FromMinutes(10),
            localMutexName: $"Local\\SvcPilot.Test.{Guid.NewGuid():N}",
            fencingDelayMs: 0);

        var lockA = await adminA.AcquireAsync(new BatchLockScope
        {
            Servers = ["SRV-01"],
            Accounts = [@"CONTOSO\svc_bi_prod"],
            InitiatedBy = @"CONTOSO\admin_a"
        });
        Assert.True(lockA.Acquired);

        // Admin B targeting the SAME server is blocked with clear holder info
        var blockedSame = await adminB.AcquireAsync(new BatchLockScope
        {
            Servers = ["SRV-01"],
            Accounts = [@"CONTOSO\svc_bi_prod"],
            InitiatedBy = @"CONTOSO\admin_b"
        });
        Assert.False(blockedSame.Acquired);
        Assert.Contains("admin_a", blockedSame.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Single(blockedSame.BlockingLeases);

        // Admin B targeting a DIFFERENT server succeeds when no coordinator server is configured
        var allowedOther = await adminB.AcquireAsync(new BatchLockScope
        {
            Servers = ["SRV-02"],
            Accounts = [@"CONTOSO\svc_bi_prod"],
            InitiatedBy = @"CONTOSO\admin_b"
        });
        Assert.True(allowedOther.Acquired);

        await allowedOther.Handle!.DisposeAsync();
        await lockA.Handle!.DisposeAsync();
    }

    [Fact]
    public async Task WmiLockManager_WithCoordinatorServer_BlocksSameAdAccountAcrossDifferentServers()
    {
        var store = new InMemoryRegistryLeaseStore();
        var adminA = new WmiTargetServerLockManager(
            store,
            coordinatorServer: "MGMT-01",
            leaseTtl: TimeSpan.FromMinutes(10),
            localMutexName: $"Local\\SvcPilot.Test.{Guid.NewGuid():N}",
            fencingDelayMs: 0);
        var adminB = new WmiTargetServerLockManager(
            store,
            coordinatorServer: "MGMT-01",
            leaseTtl: TimeSpan.FromMinutes(10),
            localMutexName: $"Local\\SvcPilot.Test.{Guid.NewGuid():N}",
            fencingDelayMs: 0);

        var lockA = await adminA.AcquireAsync(new BatchLockScope
        {
            Servers = ["SRV-01"],
            Accounts = [@"CONTOSO\svc_bi_prod"],
            InitiatedBy = @"CONTOSO\admin_a"
        });
        Assert.True(lockA.Acquired);

        // Admin B targets a completely different server (SRV-02), but the SAME AD account -> blocked on MGMT-01!
        var lockB = await adminB.AcquireAsync(new BatchLockScope
        {
            Servers = ["SRV-02"],
            Accounts = [@"CONTOSO\svc_bi_prod"],
            InitiatedBy = @"CONTOSO\admin_b"
        });
        Assert.False(lockB.Acquired);
        Assert.Contains("Account", lockB.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("admin_a", lockB.Message, StringComparison.OrdinalIgnoreCase);

        // Verify SRV-02 was never locked since account lock failed first
        var srv2Lock = await store.ReadLeaseJsonAsync("SRV-02", LockKeyHelper.WmiServerLockValueName, null, default);
        Assert.Null(srv2Lock);

        await lockA.Handle!.DisposeAsync();
    }

    [Fact]
    public async Task WmiLockManager_RollsBackPartialLocks_WhenMiddleServerIsContended()
    {
        var store = new InMemoryRegistryLeaseStore();
        var adminA = new WmiTargetServerLockManager(
            store,
            coordinatorServer: null,
            localMutexName: $"Local\\SvcPilot.Test.{Guid.NewGuid():N}",
            fencingDelayMs: 0);
        var adminB = new WmiTargetServerLockManager(
            store,
            coordinatorServer: null,
            localMutexName: $"Local\\SvcPilot.Test.{Guid.NewGuid():N}",
            fencingDelayMs: 0);

        // Admin B holds SRV-02
        var lockB = await adminB.AcquireAsync(new BatchLockScope
        {
            Servers = ["SRV-02"],
            InitiatedBy = @"CONTOSO\admin_b"
        });
        Assert.True(lockB.Acquired);

        // Admin A requests [SRV-03, SRV-01, SRV-02] -> sorted order acquires SRV-01, hits contention on SRV-02 -> must roll back SRV-01!
        var lockA = await adminA.AcquireAsync(new BatchLockScope
        {
            Servers = ["SRV-03", "SRV-01", "SRV-02"],
            InitiatedBy = @"CONTOSO\admin_a"
        });
        Assert.False(lockA.Acquired);

        // SRV-01 must NOT be left orphaned
        var srv1AfterRollback = await store.ReadLeaseJsonAsync("SRV-01", LockKeyHelper.WmiServerLockValueName, null, default);
        Assert.Null(srv1AfterRollback);

        // SRV-02 must still be held by Admin B
        var srv2StillHeld = await store.ReadLeaseJsonAsync("SRV-02", LockKeyHelper.WmiServerLockValueName, null, default);
        Assert.NotNull(srv2StillHeld);

        await lockB.Handle!.DisposeAsync();
    }

    [Fact]
    public async Task WmiLockManager_ExpiredLockTakeover_AndOwnerIdCheckedRelease_ProtectsNewOwner()
    {
        var store = new InMemoryRegistryLeaseStore();
        var fakeClock = new DateTime(2026, 12, 15, 10, 0, 0, DateTimeKind.Utc);

        var adminA = new WmiTargetServerLockManager(
            store,
            leaseTtl: TimeSpan.FromMinutes(5),
            localMutexName: $"Local\\SvcPilot.Test.{Guid.NewGuid():N}",
            fencingDelayMs: 0,
            utcNowProvider: () => fakeClock);
        var adminB = new WmiTargetServerLockManager(
            store,
            leaseTtl: TimeSpan.FromMinutes(5),
            localMutexName: $"Local\\SvcPilot.Test.{Guid.NewGuid():N}",
            fencingDelayMs: 0,
            utcNowProvider: () => fakeClock);

        var lockA = await adminA.AcquireAsync(new BatchLockScope
        {
            Servers = ["SRV-01"],
            InitiatedBy = @"CONTOSO\admin_a"
        });
        Assert.True(lockA.Acquired);

        // Advance clock past TTL (simulating Admin A's PC hanging / losing connectivity)
        fakeClock = fakeClock.AddMinutes(6);

        var lockB = await adminB.AcquireAsync(new BatchLockScope
        {
            Servers = ["SRV-01"],
            InitiatedBy = @"CONTOSO\admin_b"
        });
        Assert.True(lockB.Acquired);

        // Admin A wakes up and disposes its old handle -> MUST NOT delete Admin B's active lock!
        await lockA.Handle!.DisposeAsync();

        var currentJson = await store.ReadLeaseJsonAsync("SRV-01", LockKeyHelper.WmiServerLockValueName, null, default);
        var currentLease = LockKeyHelper.TryDeserializeLease(currentJson);
        Assert.NotNull(currentLease);
        Assert.Equal(@"CONTOSO\admin_b", currentLease.LockedBy);

        await lockB.Handle!.DisposeAsync();
        var afterBDispose = await store.ReadLeaseJsonAsync("SRV-01", LockKeyHelper.WmiServerLockValueName, null, default);
        Assert.Null(afterBDispose);
    }

    [Fact]
    public async Task WmiLockManager_FencingReadBack_DetectsConcurrentOverwrite()
    {
        var store = new InMemoryRegistryLeaseStore();
        store.OnAfterWrite = (host, valueName, writtenJson) =>
        {
            // Simulate a second workstation overwriting the value during the fencing window
            var interloper = new LockLease
            {
                LockId = "winner-from-other-pc",
                ResourceType = "Server",
                ResourceKey = host,
                HostLocation = host,
                StorageKey = valueName,
                LockedBy = @"CONTOSO\other_admin",
                Machine = "PC-OTHER",
                AcquiredUtc = DateTime.UtcNow,
                ExpiresUtc = DateTime.UtcNow.AddMinutes(10)
            };
            store.ForceSetRaw(host, valueName, LockKeyHelper.SerializeLease(interloper));
        };

        var adminA = new WmiTargetServerLockManager(
            store,
            localMutexName: $"Local\\SvcPilot.Test.{Guid.NewGuid():N}",
            fencingDelayMs: 10);

        var res = await adminA.AcquireAsync(new BatchLockScope
        {
            Servers = ["SRV-01"],
            InitiatedBy = @"CONTOSO\admin_a"
        });

        Assert.False(res.Acquired);
        Assert.Contains("other_admin", res.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task WmiLockManager_InspectAndForceUnlock_ListsActiveLeasesAndRemovesTarget()
    {
        var store = new InMemoryRegistryLeaseStore();
        var now = DateTime.UtcNow;
        var manager = new WmiTargetServerLockManager(
            store,
            coordinatorServer: "MGMT-01",
            localMutexName: $"Local\\SvcPilot.Test.{Guid.NewGuid():N}",
            fencingDelayMs: 0,
            utcNowProvider: () => now);

        var acquired = await manager.AcquireAsync(new BatchLockScope
        {
            Servers = ["SRV-01"],
            Accounts = [@"CONTOSO\svc_bi_prod"],
            InitiatedBy = @"CONTOSO\admin_a"
        });
        Assert.True(acquired.Acquired);

        var inspected = await manager.InspectLocksAsync(["SRV-01"], [@"CONTOSO\svc_bi_prod"]);
        Assert.Equal(2, inspected.ActiveLeases.Count);
        Assert.Contains(inspected.ActiveLeases, l => l.ResourceType == "Account");
        Assert.Contains(inspected.ActiveLeases, l => l.ResourceType == "Server" && l.ResourceKey == "SRV-01");

        var serverLease = inspected.ActiveLeases.First(l => l.ResourceType == "Server");
        var (ok, _) = await manager.ForceUnlockAsync(serverLease);
        Assert.True(ok);

        var afterForce = await manager.InspectLocksAsync(["SRV-01"], [@"CONTOSO\svc_bi_prod"]);
        Assert.Single(afterForce.ActiveLeases);
        Assert.Equal("Account", afterForce.ActiveLeases[0].ResourceType);

        await acquired.Handle!.DisposeAsync();
    }

    [Fact]
    public async Task FileShareLockManager_ParallelContention_AllowsExactlyOneWinner()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_locktest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var tasks = Enumerable.Range(1, 8).Select(async idx =>
            {
                var mgr = new FileShareLeaseLockManager(
                    tempDir,
                    leaseTtl: TimeSpan.FromMinutes(10),
                    localMutexName: $"Local\\SvcPilot.Race.{idx}.{Guid.NewGuid():N}");

                return await mgr.AcquireAsync(new BatchLockScope
                {
                    Servers = ["SQL-SRV-01"],
                    Accounts = [@"CONTOSO\svc_bi_prod"],
                    InitiatedBy = $@"CONTOSO\admin_{idx}"
                });
            }).ToList();

            var results = await Task.WhenAll(tasks);

            var winners = results.Where(r => r.Acquired).ToList();
            var blocked = results.Where(r => !r.Acquired).ToList();

            Assert.Single(winners);
            Assert.Equal(7, blocked.Count);

            // Release winner and verify another caller can now acquire cleanly
            await winners[0].Handle!.DisposeAsync();

            var followUpMgr = new FileShareLeaseLockManager(
                tempDir,
                localMutexName: $"Local\\SvcPilot.FollowUp.{Guid.NewGuid():N}");
            var followUp = await followUpMgr.AcquireAsync(new BatchLockScope
            {
                Servers = ["SQL-SRV-01"],
                Accounts = [@"CONTOSO\svc_bi_prod"],
                InitiatedBy = @"CONTOSO\admin_next"
            });
            Assert.True(followUp.Acquired);
            await followUp.Handle!.DisposeAsync();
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
    public async Task FileShareLockManager_StaleTakeover_AndOwnerSafeRelease_AndPathTraversalGuard()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"svcpilot_staletest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var fakeClock = new DateTime(2026, 12, 15, 12, 0, 0, DateTimeKind.Utc);
            var adminA = new FileShareLeaseLockManager(
                tempDir,
                leaseTtl: TimeSpan.FromMinutes(5),
                localMutexName: $"Local\\SvcPilot.FileA.{Guid.NewGuid():N}",
                utcNowProvider: () => fakeClock);
            var adminB = new FileShareLeaseLockManager(
                tempDir,
                leaseTtl: TimeSpan.FromMinutes(5),
                localMutexName: $"Local\\SvcPilot.FileB.{Guid.NewGuid():N}",
                utcNowProvider: () => fakeClock);

            var lockA = await adminA.AcquireAsync(new BatchLockScope
            {
                Servers = ["APP-01"],
                InitiatedBy = @"CONTOSO\admin_a"
            });
            Assert.True(lockA.Acquired);

            // Expire Admin A's lock
            fakeClock = fakeClock.AddMinutes(6);

            var lockB = await adminB.AcquireAsync(new BatchLockScope
            {
                Servers = ["APP-01"],
                InitiatedBy = @"CONTOSO\admin_b"
            });
            Assert.True(lockB.Acquired);

            // Admin A disposing late MUST NOT delete Admin B's file
            await lockA.Handle!.DisposeAsync();

            var inspected = await adminB.InspectLocksAsync(["APP-01"], Array.Empty<string>());
            Assert.Single(inspected.ActiveLeases);
            Assert.Equal(@"CONTOSO\admin_b", inspected.ActiveLeases[0].LockedBy);

            // Path traversal rejection in ForceUnlockAsync
            var (traversalOk, _) = await adminB.ForceUnlockAsync(new LockLease
            {
                HostLocation = tempDir,
                StorageKey = @"..\outside.lock",
                ResourceKey = "evil"
            });
            Assert.False(traversalOk);

            await lockB.Handle!.DisposeAsync();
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
    public async Task BatchOrchestrator_AbortsBeforeAdChange_WhenLockedByTeammate_AndWarnsOnDryRun()
    {
        var store = new InMemoryRegistryLeaseStore();
        var demo = new DemoBackendProvider();
        var server = DemoBackendProvider.CreateDemoServers()[0];
        var scan = await demo.ScanServerAsync(server, @"CONTOSO\svc_bi_prod", false);

        var adminA = new WmiTargetServerLockManager(
            store,
            localMutexName: $"Local\\SvcPilot.OrchA.{Guid.NewGuid():N}",
            fencingDelayMs: 0);
        var adminB = new WmiTargetServerLockManager(
            store,
            localMutexName: $"Local\\SvcPilot.OrchB.{Guid.NewGuid():N}",
            fencingDelayMs: 0);

        // Admin A holds lock on server
        var held = await adminA.AcquireAsync(new BatchLockScope
        {
            Servers = [server.Hostname],
            Accounts = [@"CONTOSO\svc_bi_prod"],
            InitiatedBy = @"CONTOSO\admin_a"
        });
        Assert.True(held.Acquired);

        var orchestratorB = new BatchOrchestrator(demo, demo, lockManager: adminB);

        // Dry-Run does NOT block, but warns clearly about Admin A's active lock
        using (var dryReq = new BatchUpdateRequest
        {
            SelectedServices = scan.Services,
            DryRun = true
        })
        {
            var dryReport = await orchestratorB.ExecuteBatchAsync(dryReq);
            Assert.False(dryReport.LockBlocked);
            Assert.Equal(scan.Services.Count, dryReport.SucceededCount);
            Assert.Contains("admin_a", dryReport.LockStatusMessage, StringComparison.OrdinalIgnoreCase);
        }

        // Live 1-step AD rotation is BLOCKED before touching AD or any service
        using (var liveReq = new BatchUpdateRequest
        {
            SelectedServices = scan.Services,
            CurrentPasswordChars = "CurrentValidP@ss!".ToCharArray(),
            PasswordChars = "BrandNewP@ss2026!".ToCharArray(),
            ChangeAdPasswordFirst = true,
            DryRun = false
        })
        {
            var liveReport = await orchestratorB.ExecuteBatchAsync(liveReq);
            Assert.True(liveReport.LockBlocked);
            Assert.False(liveReport.AdPasswordChangePerformed);
            Assert.Equal(0, liveReport.SucceededCount);
            Assert.Equal(scan.Services.Count, liveReport.FailedCount);
            Assert.Contains("admin_a", liveReport.LockStatusMessage, StringComparison.OrdinalIgnoreCase);
        }

        await held.Handle!.DisposeAsync();
    }

    [Fact]
    public async Task BatchOrchestrator_UsesRefreshedRotatedPassword_WhenReleasingWmiLocksAfterAdRotation()
    {
        var store = new InMemoryRegistryLeaseStore();
        var demo = new DemoBackendProvider();
        var server = DemoBackendProvider.CreateDemoServers()[0];
        var scan = await demo.ScanServerAsync(server, @"CONTOSO\svc_bi_prod", false);

        using var session = new RemoteCredentialSession();
        session.Set(@"CONTOSO\svc_bi_prod", "OldValidP@ss!".ToCharArray());

        var lockManager = new WmiTargetServerLockManager(
            store,
            localMutexName: $"Local\\SvcPilot.PostRot.{Guid.NewGuid():N}",
            fencingDelayMs: 0);

        var orchestrator = new BatchOrchestrator(demo, demo, lockManager: lockManager);
        using var request = new BatchUpdateRequest
        {
            SelectedServices = scan.Services,
            CurrentPasswordChars = "OldValidP@ss!".ToCharArray(),
            PasswordChars = "RotatedNewP@ss2026!".ToCharArray(),
            RemoteSession = session,
            ChangeAdPasswordFirst = true,
            Resilience = new BatchResilienceOptions { PostAdChangeReplicationDelayMs = 0 },
            DryRun = false
        };

        var report = await orchestrator.ExecuteBatchAsync(request);

        Assert.False(report.LockBlocked);
        Assert.True(report.AdPasswordChangeSucceeded);
        Assert.Equal(scan.Services.Count, report.SucceededCount);

        // Verify lock was released using the NEW rotated password, not the stale old password
        Assert.Equal("RotatedNewP@ss2026!", store.LastDeletePassword);
        var remaining = await store.ReadLeaseJsonAsync(server.Hostname, LockKeyHelper.WmiServerLockValueName, null, default);
        Assert.Null(remaining);
    }

    private sealed class InMemoryRegistryLeaseStore : IRemoteRegistryLeaseStore
    {
        private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, string>> _hosts =
            new(StringComparer.OrdinalIgnoreCase);

        public Action<string, string, string>? OnAfterWrite { get; set; }
        public string? LastDeletePassword { get; private set; }

        public void ForceSetRaw(string host, string valueName, string json)
        {
            var dict = _hosts.GetOrAdd(host, _ => new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase));
            dict[valueName] = json;
        }

        public Task<string?> ReadLeaseJsonAsync(
            string host,
            string valueName,
            string? remoteAuthAccount,
            ReadOnlyMemory<char> remoteAuthPassword,
            CancellationToken cancellationToken = default)
        {
            if (_hosts.TryGetValue(host, out var dict) && dict.TryGetValue(valueName, out var json))
            {
                return Task.FromResult<string?>(json);
            }

            return Task.FromResult<string?>(null);
        }

        public Task WriteLeaseJsonAsync(
            string host,
            string valueName,
            string json,
            string? remoteAuthAccount,
            ReadOnlyMemory<char> remoteAuthPassword,
            CancellationToken cancellationToken = default)
        {
            var dict = _hosts.GetOrAdd(host, _ => new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase));
            dict[valueName] = json;
            OnAfterWrite?.Invoke(host, valueName, json);
            return Task.CompletedTask;
        }

        public Task DeleteLeaseValueAsync(
            string host,
            string valueName,
            string? remoteAuthAccount,
            ReadOnlyMemory<char> remoteAuthPassword,
            CancellationToken cancellationToken = default)
        {
            LastDeletePassword = remoteAuthPassword.IsEmpty ? null : new string(remoteAuthPassword.Span);
            if (_hosts.TryGetValue(host, out var dict))
            {
                dict.TryRemove(valueName, out _);
            }

            return Task.CompletedTask;
        }

        public Task<IReadOnlyDictionary<string, string>> ListAllLeaseValuesAsync(
            string host,
            string? remoteAuthAccount,
            ReadOnlyMemory<char> remoteAuthPassword,
            CancellationToken cancellationToken = default)
        {
            if (_hosts.TryGetValue(host, out var dict))
            {
                IReadOnlyDictionary<string, string> copy = new Dictionary<string, string>(dict, StringComparer.OrdinalIgnoreCase);
                return Task.FromResult(copy);
            }

            IReadOnlyDictionary<string, string> empty = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            return Task.FromResult(empty);
        }
    }
}
