using System.Diagnostics;
using System.Runtime.Versioning;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

public sealed record VmServiceInstanceOption(
    string ServiceName,
    string DisplayLabel,
    string ConfigPath,
    string? ExePath)
{
    public override string ToString() => DisplayLabel;
}

public sealed class VmServiceStatusSnapshot
{
    public string ServiceName { get; init; } = "SvcPilotService";
    public string ConfigPath { get; init; } = string.Empty;
    public string? ServiceExePath { get; init; }
    public bool IsInstalled { get; init; }
    public bool IsRunning { get; init; }
    public string ServiceStateLabel { get; init; } = "Not Installed";
    public string ServiceVersion { get; init; } = string.Empty;
    public string HeartbeatSummary { get; init; } = "No heartbeat recorded yet.";
    public string LastCycleSummary { get; init; } = string.Empty;
    public bool HasIncompleteJob { get; init; }
    public string IncompleteJobSummary { get; init; } = string.Empty;
    public IReadOnlyList<ServiceJobEntry> ActiveJobFailedServices { get; init; } = Array.Empty<ServiceJobEntry>();
    public bool HasAdSecret { get; init; }
    public string AdSecretUsername { get; init; } = string.Empty;
    public bool HasSmtpSecret { get; init; }
    public string SmtpSecretUsername { get; init; } = string.Empty;
    public bool HasConnectAsSecret { get; init; }
    public string ConnectAsSecretUsername { get; init; } = string.Empty;
    public int SyncedEnabledServerCount { get; init; }
    public int SyncedTotalServerCount { get; init; }
    public string? ConfigParseWarning { get; init; }
}

/// <summary>
/// Manages local <c>SvcPilotService</c> Windows Service instances, reads health/vault status,
/// and invokes the local <c>SvcPilot.Service.exe</c> CLI as a child process so the Desktop
/// <c>SvcPilot.exe</c> stays 100% offline with zero outbound network or SMTP code.
/// </summary>
[SupportedOSPlatform("windows")]
public static class VmServiceController
{
    public const string DefaultServiceName = "SvcPilotService";

    private static readonly Regex ExeFromImagePathRegex =
        new(@"^\s*(?:""([^""]+)""|(\S+))", RegexOptions.Compiled);

    private static readonly Regex ConfigArgRegex =
        new(@"--config\s+(?:""([^""]+)""|(\S+))", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static List<VmServiceInstanceOption> DiscoverInstances()
    {
        var list = new List<VmServiceInstanceOption>();
        var seenServices = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            foreach (var svc in ServiceController.GetServices())
            {
                using (svc)
                {
                    if (!svc.ServiceName.Equals(DefaultServiceName, StringComparison.OrdinalIgnoreCase) &&
                        !svc.ServiceName.StartsWith(DefaultServiceName + "-", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var imagePath = ReadServiceImagePath(svc.ServiceName);
                    var (exe, cfg) = ParseImagePath(imagePath);
                    var resolvedCfg = string.IsNullOrWhiteSpace(cfg)
                        ? ResolveDefaultConfigPathForService(svc.ServiceName)
                        : cfg;

                    var label = svc.ServiceName.Equals(DefaultServiceName, StringComparison.OrdinalIgnoreCase)
                        ? $"Default ({svc.ServiceName})"
                        : $"{svc.ServiceName} ({Path.GetDirectoryName(resolvedCfg)})";

                    list.Add(new VmServiceInstanceOption(svc.ServiceName, label, resolvedCfg, exe));
                    seenServices.Add(svc.ServiceName);
                }
            }
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(VmServiceController), "Could not enumerate local Windows Services", ex);
        }

        if (!seenServices.Contains(DefaultServiceName))
        {
            list.Insert(0, new VmServiceInstanceOption(
                DefaultServiceName,
                $"Default ({DefaultServiceName})",
                Path.Combine(AutomationConfig.DefaultBaseDirectory, "automation.json"),
                DiscoverServiceExecutablePath(null)));
        }

        return list;
    }

    public static string? DiscoverServiceExecutablePath(string? preferredPath)
    {
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(preferredPath))
        {
            candidates.Add(preferredPath.Trim());
        }

        var regExe = ParseImagePath(ReadServiceImagePath(DefaultServiceName)).ExePath;
        if (!string.IsNullOrWhiteSpace(regExe))
        {
            candidates.Add(regExe);
        }

        var appDir = AppContext.BaseDirectory;
        if (!string.IsNullOrWhiteSpace(appDir))
        {
            candidates.Add(Path.Combine(appDir, "SvcPilot.Service.exe"));
            var parent = Directory.GetParent(appDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            if (parent is not null)
            {
                candidates.Add(Path.Combine(parent.FullName, "VM-Service", "SvcPilot.Service.exe"));
                candidates.Add(Path.Combine(parent.FullName, "SvcPilot.Service.exe"));
            }
        }

        candidates.Add(@"C:\Tools\SvcPilotService\SvcPilot.Service.exe");
        candidates.Add(@"C:\Program Files\SvcPilot\SvcPilot.Service.exe");

        foreach (var path in candidates)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(path) && File.Exists(path))
                {
                    return Path.GetFullPath(path);
                }
            }
            catch
            {
                // Ignore malformed path
            }
        }

        return null;
    }

    public static VmServiceStatusSnapshot QueryStatus(
        string serviceName,
        string configPath,
        string? customExePath = null)
    {
        var resolvedSvc = string.IsNullOrWhiteSpace(serviceName) ? DefaultServiceName : serviceName.Trim();
        var store = new AutomationConfigStore(configPath);
        store.TryLoad(out var config, out var parseError);

        var isInstalled = false;
        var isRunning = false;
        var stateLabel = "Not Installed";
        string? exePath = DiscoverServiceExecutablePath(customExePath ?? ParseImagePath(ReadServiceImagePath(resolvedSvc)).ExePath);

        try
        {
            using var sc = new ServiceController(resolvedSvc);
            var status = sc.Status; // throws InvalidOperationException if service not installed
            isInstalled = true;
            isRunning = status == ServiceControllerStatus.Running;
            stateLabel = status.ToString();
        }
        catch (InvalidOperationException)
        {
            isInstalled = false;
            stateLabel = "Not Installed";
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(VmServiceController), $"Could not query status of '{resolvedSvc}'", ex);
            stateLabel = "Unknown";
        }

        var version = string.Empty;
        if (!string.IsNullOrWhiteSpace(exePath) && File.Exists(exePath))
        {
            try
            {
                version = FileVersionInfo.GetVersionInfo(exePath).FileVersion ?? string.Empty;
            }
            catch
            {
                // Ignore
            }
        }

        // Read health heartbeat
        var heartbeatSummary = "No heartbeat recorded yet (start service to generate health.json).";
        var lastCycleSummary = string.Empty;
        var healthPath = AutomationCycleRunner.ResolveCompanionPath(config.HealthFilePath, "health.json", config.StateFilePath);
        if (File.Exists(healthPath))
        {
            try
            {
                var snap = JsonSerializer.Deserialize<WorkerHealthSnapshot>(
                    File.ReadAllText(healthPath),
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                if (snap is not null)
                {
                    var age = DateTime.UtcNow - snap.UpdatedUtc;
                    var ageText = age.TotalMinutes < 1
                        ? "just now"
                        : age.TotalHours < 1
                            ? $"{(int)age.TotalMinutes} min ago"
                            : $"{age.TotalHours:0.0} hr ago";
                    heartbeatSummary = $"Last check {snap.UpdatedUtc.ToLocalTime():yyyy-MM-dd HH:mm} ({ageText})" +
                                       (snap.NextCheckUtc.HasValue ? $" • Next check {snap.NextCheckUtc.Value.ToLocalTime():HH:mm}" : string.Empty);
                    lastCycleSummary = $"{snap.LastStatus}: {snap.LastSummary}";
                }
            }
            catch
            {
                heartbeatSummary = "Health file unreadable.";
            }
        }

        // Read active incomplete job checkpoint
        var activeJobPath = AutomationCycleRunner.ResolveCompanionPath(config.ActiveJobFilePath, "active-job.json", config.StateFilePath);
        var activeJob = RotationJobStore.LoadActiveJob(activeJobPath);
        var hasIncomplete = activeJob is not null && activeJob.Phase != RotationJobPhase.Completed;
        var failedEntries = hasIncomplete
            ? activeJob!.Services
                .Where(s => s.Status is ServiceJobEntryStatus.Pending or ServiceJobEntryStatus.Failed)
                .ToList()
            : new List<ServiceJobEntry>();
        var incompleteSummary = hasIncomplete
            ? $"Incomplete job {activeJob!.JobId} ({activeJob.Phase}): {failedEntries.Count}/{activeJob.Services.Count} service(s) pending (reconcile attempts: {activeJob.ReconciliationAttempts})."
            : string.Empty;

        // Read vault slot metadata (NEVER keeps decrypted password in memory)
        var vault = new MachineVaultStore(config.VaultFilePath);
        var hasAd = TryReadVaultUsernameOnly(vault, MachineVaultStore.SlotAdAccount, out var adUser);
        var hasSmtp = TryReadVaultUsernameOnly(vault, MachineVaultStore.SlotSmtpAuth, out var smtpUser);
        var hasCa = TryReadVaultUsernameOnly(vault, MachineVaultStore.SlotConnectAs, out var caUser);

        // Count servers currently in VM servers.json
        var vmServers = new ServerInventoryStore(config.ServerInventoryPath).Load();

        return new VmServiceStatusSnapshot
        {
            ServiceName = resolvedSvc,
            ConfigPath = store.FilePath,
            ServiceExePath = exePath,
            IsInstalled = isInstalled,
            IsRunning = isRunning,
            ServiceStateLabel = stateLabel,
            ServiceVersion = version,
            HeartbeatSummary = heartbeatSummary,
            LastCycleSummary = lastCycleSummary,
            HasIncompleteJob = hasIncomplete,
            IncompleteJobSummary = incompleteSummary,
            ActiveJobFailedServices = failedEntries,
            HasAdSecret = hasAd,
            AdSecretUsername = adUser,
            HasSmtpSecret = hasSmtp,
            SmtpSecretUsername = smtpUser,
            HasConnectAsSecret = hasCa,
            ConnectAsSecretUsername = caUser,
            SyncedTotalServerCount = vmServers.Count,
            SyncedEnabledServerCount = vmServers.Count(s => s.Enabled),
            ConfigParseWarning = parseError
        };
    }

    public static Task<(bool Success, string Message)> ControlServiceAsync(
        string serviceName,
        string action,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            try
            {
                using var sc = new ServiceController(serviceName);
                sc.Refresh();

                if (action.Equals("Start", StringComparison.OrdinalIgnoreCase))
                {
                    if (sc.Status == ServiceControllerStatus.Running)
                    {
                        return (true, $"Service '{serviceName}' is already Running.");
                    }

                    sc.Start();
                    sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
                    return (true, $"Service '{serviceName}' started successfully.");
                }

                if (action.Equals("Stop", StringComparison.OrdinalIgnoreCase))
                {
                    if (sc.Status == ServiceControllerStatus.Stopped)
                    {
                        return (true, $"Service '{serviceName}' is already Stopped.");
                    }

                    sc.Stop();
                    sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(25));
                    return (true, $"Service '{serviceName}' stopped.");
                }

                if (action.Equals("Restart", StringComparison.OrdinalIgnoreCase))
                {
                    if (sc.Status != ServiceControllerStatus.Stopped)
                    {
                        sc.Stop();
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(25));
                    }

                    sc.Start();
                    sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(25));
                    return (true, $"Service '{serviceName}' restarted cleanly.");
                }

                return (false, $"Unknown service action '{action}'.");
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(VmServiceController), $"Service '{action}' failed for '{serviceName}'", ex);
                return (false, $"Could not {action.ToLowerInvariant()} '{serviceName}' (run SvcPilot as Administrator): {ex.Message}");
            }
        }, cancellationToken);
    }

    public static async Task<(int ExitCode, string CombinedOutput)> RunServiceCliAsync(
        string serviceExePath,
        string arguments,
        Action<string>? onLine = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(serviceExePath) || !File.Exists(serviceExePath))
        {
            return (-1, $"SvcPilot.Service.exe not found at '{serviceExePath}'. Set the path to SvcPilot.Service.exe first.");
        }

        var psi = new ProcessStartInfo
        {
            FileName = serviceExePath,
            Arguments = arguments,
            WorkingDirectory = Path.GetDirectoryName(serviceExePath) ?? AppContext.BaseDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        var sb = new StringBuilder();
        using var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        var sync = new object();

        void Capture(string? line)
        {
            if (line is null) return;
            lock (sync)
            {
                sb.AppendLine(line);
            }

            onLine?.Invoke(line);
        }

        proc.OutputDataReceived += (_, e) => Capture(e.Data);
        proc.ErrorDataReceived += (_, e) => Capture(e.Data);

        if (!proc.Start())
        {
            return (-1, "Failed to launch SvcPilot.Service.exe.");
        }

        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();

        try
        {
            await proc.WaitForExitAsync(cancellationToken);
            // Allow final async stdout/stderr events to flush
            proc.WaitForExit();
            return (proc.ExitCode, sb.ToString());
        }
        catch (OperationCanceledException)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Best effort
            }

            throw;
        }
    }

    public static async Task<(bool Success, string Output)> InstallOrUpgradeServiceAsync(
        string serviceExePath,
        string serviceName,
        string configPath,
        Action<string>? onLine = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(serviceExePath) || !File.Exists(serviceExePath))
        {
            return (false, $"SvcPilot.Service.exe was not found at '{serviceExePath}'.");
        }

        var resolvedExe = Path.GetFullPath(serviceExePath);
        var resolvedConfig = Path.GetFullPath(configPath);
        var dataDir = Path.GetDirectoryName(resolvedConfig) ?? AutomationConfig.DefaultBaseDirectory;
        var cleanServiceName = string.IsNullOrWhiteSpace(serviceName) ? DefaultServiceName : serviceName.Trim();
        var displayName = cleanServiceName.Equals(DefaultServiceName, StringComparison.OrdinalIgnoreCase)
            ? "SvcPilot Automation Service"
            : $"SvcPilot Automation Service ({cleanServiceName})";

        var log = new StringBuilder();
        void Emit(string msg)
        {
            log.AppendLine(msg);
            onLine?.Invoke(msg);
        }

        try
        {
            Directory.CreateDirectory(dataDir);

            // 1. Lock NTFS ACLs on dataDir (SYSTEM + Administrators)
            Emit($"Hardening NTFS permissions on {dataDir}...");
            await RunHelperProcessAsync("icacls.exe", $"\"{dataDir}\" /inheritance:r /grant:r \"NT AUTHORITY\\SYSTEM:(OI)(CI)F\" \"BUILTIN\\Administrators:(OI)(CI)F\"", cancellationToken);

            // 2. Stop & delete existing registration if upgrading
            var existing = QueryStatus(cleanServiceName, resolvedConfig, resolvedExe);
            if (existing.IsInstalled)
            {
                Emit($"Stopping existing service '{cleanServiceName}'...");
                await ControlServiceAsync(cleanServiceName, "Stop", cancellationToken);
                await RunHelperProcessAsync("sc.exe", $"delete \"{cleanServiceName}\"", cancellationToken);
                await Task.Delay(1500, cancellationToken);
            }

            // 3. Ensure starter config exists in dataDir
            if (!File.Exists(resolvedConfig))
            {
                new AutomationConfigStore(resolvedConfig).LoadOrCreateDefault();
            }

            // 4. Register service (Delayed Auto-Start + LocalSystem + explicit --config & --service-name)
            Emit($"Registering Windows Service '{cleanServiceName}' (Automatic Delayed Start)...");
            var binPath = $"\\\"{resolvedExe}\\\" --config \\\"{resolvedConfig}\\\" --service-name \\\"{cleanServiceName}\\\"";
            var (createCode, createOut) = await RunHelperProcessAsync(
                "sc.exe",
                $"create \"{cleanServiceName}\" binPath= \"{binPath}\" DisplayName= \"{displayName}\" start= delayed-auto obj= LocalSystem",
                cancellationToken);
            if (createCode != 0)
            {
                Emit(createOut);
                return (false, $"sc.exe create failed (exit {createCode}): {createOut}");
            }

            await RunHelperProcessAsync(
                "sc.exe",
                $"description \"{cleanServiceName}\" \"Unattended Windows & SQL Server service-account rotation, crash-safe reconciliation, wave orchestration, and IT alerting.\"",
                cancellationToken);

            // 5. Configure 5s -> 15s -> 60s SCM auto-recovery
            Emit("Configuring 5-second SCM auto-recovery if killed or crashed...");
            await RunHelperProcessAsync("sc.exe", $"failure \"{cleanServiceName}\" reset= 86400 actions= restart/5000/restart/15000/restart/60000", cancellationToken);
            await RunHelperProcessAsync("sc.exe", $"failureflag \"{cleanServiceName}\" 1", cancellationToken);

            // 6. Start service
            Emit($"Starting '{cleanServiceName}'...");
            var (started, startMsg) = await ControlServiceAsync(cleanServiceName, "Start", cancellationToken);
            Emit(startMsg);
            return (started, log.ToString());
        }
        catch (Exception ex)
        {
            Emit($"Install failed: {ex.Message}");
            return (false, log.ToString());
        }
    }

    public static (string? ExePath, string? ConfigPath) ParseImagePath(string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return (null, null);
        }

        string? exe = null;
        var exeMatch = ExeFromImagePathRegex.Match(imagePath);
        if (exeMatch.Success)
        {
            exe = !string.IsNullOrEmpty(exeMatch.Groups[1].Value)
                ? exeMatch.Groups[1].Value
                : exeMatch.Groups[2].Value;
        }

        string? cfg = null;
        var cfgMatch = ConfigArgRegex.Match(imagePath);
        if (cfgMatch.Success)
        {
            cfg = !string.IsNullOrEmpty(cfgMatch.Groups[1].Value)
                ? cfgMatch.Groups[1].Value
                : cfgMatch.Groups[2].Value;
        }

        return (exe, cfg);
    }

    public static List<string> ParseRecipientLines(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return new List<string>();
        }

        return text
            .Split(['\r', '\n', ',', ';'], StringSplitOptions.RemoveEmptyEntries)
            .Select(s => s.Trim())
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static bool TryReadVaultUsernameOnly(MachineVaultStore vault, string slot, out string username)
    {
        username = string.Empty;
        if (!vault.TryGetSecret(slot, out var user, out var pwd))
        {
            return false;
        }

        Array.Clear(pwd, 0, pwd.Length);
        username = user;
        return true;
    }

    private static string ResolveDefaultConfigPathForService(string serviceName)
    {
        if (serviceName.StartsWith(DefaultServiceName + "-", StringComparison.OrdinalIgnoreCase))
        {
            var suffix = serviceName[(DefaultServiceName.Length + 1)..];
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                $"SvcPilot-{suffix}",
                "automation.json");
        }

        return Path.Combine(AutomationConfig.DefaultBaseDirectory, "automation.json");
    }

    private static string? ReadServiceImagePath(string serviceName)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}");
            return key?.GetValue("ImagePath") as string;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<(int ExitCode, string Output)> RunHelperProcessAsync(
        string fileName,
        string arguments,
        CancellationToken cancellationToken)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using var proc = Process.Start(psi);
        if (proc is null)
        {
            return (-1, $"Failed starting {fileName}");
        }

        var stdout = await proc.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderr = await proc.StandardError.ReadToEndAsync(cancellationToken);
        await proc.WaitForExitAsync(cancellationToken);
        return (proc.ExitCode, string.IsNullOrWhiteSpace(stderr) ? stdout : $"{stdout}\n{stderr}");
    }
}
