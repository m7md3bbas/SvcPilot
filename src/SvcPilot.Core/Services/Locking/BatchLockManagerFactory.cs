using System.Runtime.Versioning;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Resolves the active IBatchLockManager from AppSettings while ensuring Demo Mode
/// never touches remote servers or real network shares.
/// </summary>
[SupportedOSPlatform("windows")]
public static class BatchLockManagerFactory
{
    public static IBatchLockManager Create(AppSettings settings, bool isDemoMode)
    {
        if (isDemoMode)
        {
            return new LocalMutexLockManager("SvcPilot.DemoBatchExecutionLock");
        }

        var ttl = TimeSpan.FromMinutes(Math.Clamp(settings.TeamLockTtlMinutes, 2, 60));

        return settings.TeamLockMode switch
        {
            TeamLockMode.TargetServerWmi => new WmiTargetServerLockManager(
                new WmiRegistryLeaseStore(),
                coordinatorServer: settings.TeamLockCoordinatorServer,
                leaseTtl: ttl),

            TeamLockMode.SharedFolder => new FileShareLeaseLockManager(
                settings.TeamLockSharedFolder,
                leaseTtl: ttl),

            _ => new LocalMutexLockManager()
        };
    }
}
