namespace SvcPilot.Core.Services;

/// <summary>
/// Seamless one-time migration helper for users upgrading from the earlier
/// ServiceAccountGuard folder (%LocalAppData%\ServiceAccountGuard) to %LocalAppData%\SvcPilot.
/// Never overwrites existing SvcPilot files.
/// </summary>
public static class LegacyDataMigrator
{
    private static readonly string[] DataFiles =
    [
        "servers.json",
        "settings.json",
        "connectas.dpapi"
    ];

    public static void MigrateIfNeeded(string? localAppDataRoot = null)
    {
        try
        {
            var root = localAppDataRoot ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var legacyDir = Path.Combine(root, "ServiceAccountGuard");
            var newDir = Path.Combine(root, "SvcPilot");

            if (!Directory.Exists(legacyDir))
            {
                return;
            }

            Directory.CreateDirectory(newDir);

            foreach (var fileName in DataFiles)
            {
                var src = Path.Combine(legacyDir, fileName);
                var dst = Path.Combine(newDir, fileName);
                if (File.Exists(src) && !File.Exists(dst))
                {
                    File.Copy(src, dst, overwrite: false);
                    AppDiagnostics.Info(nameof(LegacyDataMigrator), $"Migrated '{fileName}' from legacy profile to SvcPilot.");
                }
            }
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(LegacyDataMigrator), "Best-effort legacy profile migration skipped", ex);
        }
    }
}
