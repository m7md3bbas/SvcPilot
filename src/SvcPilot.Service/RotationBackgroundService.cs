using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Service;

/// <summary>
/// Always-on Windows Service worker that runs automatically on OS boot (even with no user logged in),
/// evaluates the Friday rotation & emergency expiry schedule on a periodic tick, and executes
/// unattended rotations via <see cref="AutomationCycleRunner"/>.
/// </summary>
public sealed class RotationBackgroundService : BackgroundService
{
    private readonly AutomationConfigStore _configStore;
    private readonly ILogger<RotationBackgroundService> _logger;

    public RotationBackgroundService(
        AutomationConfigStore configStore,
        ILogger<RotationBackgroundService> logger)
    {
        _configStore = configStore;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("SvcPilot Automation Service started. Config path: {ConfigPath}", _configStore.FilePath);

        // Short boot stabilization pause so network interfaces and AD domain controllers are ready after VM reboot
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            var intervalMinutes = 30;
            try
            {
                var config = _configStore.LoadOrCreateDefault();
                intervalMinutes = Math.Clamp(config.CheckIntervalMinutes, 5, 1440);

                var report = await RunSingleCycleAsync(config, forceRotate: false, stoppingToken);
                _logger.LogInformation(
                    "Cycle completed: Status={Status} | Summary={Summary}",
                    report.Status,
                    report.Summary);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                AppDiagnostics.Error(nameof(RotationBackgroundService), "Unhandled error during automation tick", ex);
                _logger.LogError(ex, "Unhandled error during automation tick; will retry on next scheduled check.");
            }

            try
            {
                await Task.Delay(TimeSpan.FromMinutes(intervalMinutes), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        _logger.LogInformation("SvcPilot Automation Service stopped cleanly.");
    }

    public static Task<AutomationRunReport> RunSingleCycleAsync(
        AutomationConfig config,
        bool forceRotate,
        CancellationToken cancellationToken,
        IProgress<string>? progress = null)
    {
        var vault = new MachineVaultStore(config.VaultFilePath);
        var notifier = new SmtpEmailNotifier(vault);

        IServiceScanner scanner;
        IServiceCredentialUpdater updater;
        IActiveDirectoryService ad;

        if (config.IsDemoMode)
        {
            var demo = new DemoBackendProvider();
            scanner = demo;
            updater = demo;
            ad = demo;
        }
        else
        {
            scanner = new WmiServiceScanner();
            updater = new WmiServiceUpdater();
            ad = new ActiveDirectoryService();
        }

        var runner = new AutomationCycleRunner(scanner, updater, ad, vault, notifier);
        return runner.ExecuteCycleAsync(config, forceRotateNow: forceRotate, progress: progress, cancellationToken: cancellationToken);
    }
}
