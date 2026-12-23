using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Service;

/// <summary>
/// Always-on Windows Service worker that runs automatically on OS boot (even with no user logged in),
/// evaluates the Friday rotation &amp; emergency expiry schedule on a periodic tick, reconciles any
/// incomplete rotation jobs after partial failures or VM crashes, writes a live <c>health.json</c>
/// heartbeat, prunes expired audit CSVs, and logs structured events to Windows Event Viewer.
/// </summary>
public sealed class RotationBackgroundService : BackgroundService
{
    private static readonly JsonSerializerOptions HealthJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    private readonly AutomationConfigStore _configStore;
    private readonly ILogger<RotationBackgroundService> _logger;
    private readonly DateTime _startedUtc = DateTime.UtcNow;
    private int _consecutiveErrors;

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
        WindowsEventAudit.WriteInfo(
            WindowsEventAudit.EventServiceLifecycle,
            $"SvcPilot Automation Service started (Config: {_configStore.FilePath}).");

        // Publish initial startup health heartbeat immediately
        try
        {
            var bootConfig = _configStore.LoadOrCreateDefault();
            WriteHealthSnapshot(bootConfig, "Starting", "Waiting 10s for VM network & AD stabilization...", nextCheckUtc: DateTime.UtcNow.AddSeconds(10));
        }
        catch
        {
            // Non-fatal on boot
        }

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
            AutomationConfig? config = null;

            try
            {
                config = _configStore.LoadOrCreateDefault();
                intervalMinutes = Math.Clamp(config.CheckIntervalMinutes, 5, 1440);

                // Periodic audit CSV retention cleanup
                var pruned = AuditLogger.PruneOldAuditFiles(config.AuditLogDirectory, config.AuditRetentionDays);
                if (pruned > 0)
                {
                    _logger.LogInformation("Pruned {Count} expired audit CSV file(s) older than {Days} day(s).", pruned, config.AuditRetentionDays);
                }

                var report = await RunSingleCycleAsync(config, forceRotate: false, stoppingToken);
                _consecutiveErrors = report.Status == AutomationRunStatus.Error ? _consecutiveErrors + 1 : 0;

                _logger.LogInformation(
                    "Cycle completed: Status={Status} | Summary={Summary}",
                    report.Status,
                    report.Summary);

                WindowsEventAudit.WriteCycleReport(report);
                WriteHealthSnapshot(config, report.Status.ToString(), report.Summary, DateTime.UtcNow.AddMinutes(intervalMinutes));

                // Passive, read-only release update check (never blocks or affects password rotations)
                await RunPassiveUpdateCheckIfDueAsync(config, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _consecutiveErrors++;
                AppDiagnostics.Error(nameof(RotationBackgroundService), "Unhandled error during automation tick", ex);
                _logger.LogError(ex, "Unhandled error during automation tick; will retry on next scheduled check.");
                WindowsEventAudit.WriteError("Unhandled error during scheduled automation tick", ex);

                if (config is not null)
                {
                    WriteHealthSnapshot(config, "Error", ex.Message, DateTime.UtcNow.AddMinutes(intervalMinutes));
                }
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
        WindowsEventAudit.WriteInfo(WindowsEventAudit.EventServiceLifecycle, "SvcPilot Automation Service stopped cleanly.");
    }

    private async Task RunPassiveUpdateCheckIfDueAsync(AutomationConfig config, CancellationToken stoppingToken)
    {
        if (config.UpdateCheck is null || !config.UpdateCheck.Enabled || config.IsDemoMode)
        {
            return;
        }

        try
        {
            var vault = new MachineVaultStore(config.VaultFilePath, applyStrictAdminAcls: false);
            var notifier = new SmtpEmailNotifier(vault);
            var checker = new ReleaseUpdateChecker();

            var (checkedNow, info, staged, emailSent, message) = await checker.CheckAndStageAsync(
                config,
                notifier,
                forceCheckNow: false,
                stageOverride: null,
                allowEmailNotification: config.UpdateCheck.NotifyByEmail,
                cancellationToken: stoppingToken);

            if (checkedNow)
            {
                _logger.LogInformation("Background update check: {Message} (Staged={Staged}, EmailSent={EmailSent})", message, staged, emailSent);
                if (info is not null && !info.Succeeded)
                {
                    AppDiagnostics.Warn(nameof(RotationBackgroundService), $"Background update check failed: {info.ErrorMessage}");
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal shutdown
        }
        catch (Exception ex)
        {
            // Never let update check errors degrade worker health or block rotations
            AppDiagnostics.Warn(nameof(RotationBackgroundService), "Background release update check encountered an error", ex);
        }
    }

    private void WriteHealthSnapshot(
        AutomationConfig config,
        string status,
        string summary,
        DateTime nextCheckUtc)
    {
        try
        {
            var healthPath = AutomationCycleRunner.ResolveCompanionPath(config.HealthFilePath, "health.json", config.StateFilePath);
            var activeJobPath = AutomationCycleRunner.ResolveCompanionPath(config.ActiveJobFilePath, "active-job.json", config.StateFilePath);
            var activeJob = RotationJobStore.LoadActiveJob(activeJobPath);
            var vault = new MachineVaultStore(config.VaultFilePath);

            var snapshot = new WorkerHealthSnapshot
            {
                UpdatedUtc = DateTime.UtcNow,
                StartedUtc = _startedUtc,
                ServiceVersion = typeof(RotationBackgroundService).Assembly.GetName().Version?.ToString(3) ?? "1.8.2",
                MachineName = Environment.MachineName,
                AutomationEnabled = config.Enabled,
                TargetAccount = config.TargetAccount,
                LastStatus = status,
                LastSummary = summary,
                LastCycleCompletedUtc = DateTime.UtcNow,
                NextCheckUtc = nextCheckUtc,
                HasIncompleteJob = activeJob is not null && activeJob.Phase != RotationJobPhase.Completed,
                ActiveJobId = activeJob?.JobId,
                ActiveJobRemainingServices = activeJob?.PendingOrFailedCount ?? 0,
                VaultReadable = vault.HasSecret(MachineVaultStore.SlotAdAccount),
                ConsecutiveErrors = _consecutiveErrors
            };

            AtomicFileWriter.WriteAllText(healthPath, JsonSerializer.Serialize(snapshot, HealthJsonOptions));
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(RotationBackgroundService), "Could not write worker health heartbeat", ex);
        }
    }

    public static Task<AutomationRunReport> RunSingleCycleAsync(
        AutomationConfig config,
        bool forceRotate,
        CancellationToken cancellationToken,
        IProgress<string>? progress = null)
    {
        var vault = new MachineVaultStore(config.VaultFilePath, applyStrictAdminAcls: !config.IsDemoMode);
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
            ad = new ActiveDirectoryService(config.PreferredDomainController);
        }

        var runner = new AutomationCycleRunner(scanner, updater, ad, vault, notifier);
        return runner.ExecuteCycleAsync(config, forceRotateNow: forceRotate, progress: progress, cancellationToken: cancellationToken);
    }

    public static Task<PreflightCheckReport> RunPreflightAsync(
        AutomationConfig config,
        CancellationToken cancellationToken,
        IProgress<string>? progress = null)
    {
        var vault = new MachineVaultStore(config.VaultFilePath, applyStrictAdminAcls: !config.IsDemoMode);
        IServiceScanner scanner;
        IActiveDirectoryService ad;
        INonServiceConsumerScanner? consumerScanner;

        if (config.IsDemoMode)
        {
            var demo = new DemoBackendProvider();
            scanner = demo;
            ad = demo;
            consumerScanner = null;
        }
        else
        {
            scanner = new WmiServiceScanner();
            ad = new ActiveDirectoryService(config.PreferredDomainController);
            consumerScanner = new WmiNonServiceConsumerScanner();
        }

        var preflight = new PreflightCheckRunner(scanner, ad, vault, consumerScanner);
        return preflight.RunAsync(config, progress, cancellationToken);
    }
}
