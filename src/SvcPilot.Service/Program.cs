using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Service;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        var configPath = GetArgValue(args, "--config");
        var configStore = new AutomationConfigStore(configPath);
        var baseLogDir = Path.Combine(
            Path.GetDirectoryName(configStore.FilePath) ?? AutomationConfig.DefaultBaseDirectory,
            "Logs");
        AppDiagnostics.ConfigureLogDirectory(baseLogDir);

        if (HasFlag(args, "--help") || HasFlag(args, "-h"))
        {
            PrintUsage();
            return 0;
        }

        if (HasFlag(args, "--init-config"))
        {
            return RunInitConfig(configStore);
        }

        if (HasFlag(args, "--set-ad-password"))
        {
            return RunSetVaultSecret(configStore, MachineVaultStore.SlotAdAccount, "AD service account (e.g., DOMAIN\\svc_account)");
        }

        if (HasFlag(args, "--set-connectas-password"))
        {
            return RunSetVaultSecret(configStore, MachineVaultStore.SlotConnectAs, "Remote WMI admin account (optional override)");
        }

        if (HasFlag(args, "--set-smtp-password"))
        {
            return RunSetVaultSecret(configStore, MachineVaultStore.SlotSmtpAuth, "SMTP / Exchange / Microsoft 365 username");
        }

        if (HasFlag(args, "--reveal-ad-password"))
        {
            return RunRevealAdPassword(configStore);
        }

        if (HasFlag(args, "--test-email"))
        {
            return await RunTestEmailAsync(configStore);
        }

        if (HasFlag(args, "--run-once") || HasFlag(args, "--force-rotate"))
        {
            var forceRotate = HasFlag(args, "--force-rotate");
            var demoFlag = HasFlag(args, "--demo");
            return await RunOnceInteractiveAsync(configStore, forceRotate, demoFlag);
        }

        // Default mode: run as Windows Service (or Ctrl+C interactive daemon)
        var builder = Host.CreateApplicationBuilder(args);
        builder.Services.AddWindowsService(options =>
        {
            options.ServiceName = "SvcPilotService";
        });
        builder.Services.AddSingleton(configStore);
        builder.Services.AddHostedService<RotationBackgroundService>();

        var host = builder.Build();
        await host.RunAsync();
        return 0;
    }

    private static int RunInitConfig(AutomationConfigStore configStore)
    {
        var config = configStore.LoadOrCreateDefault();
        var invStore = new ServerInventoryStore(config.ServerInventoryPath);
        if (!File.Exists(invStore.FilePath))
        {
            invStore.Save(
            [
                new TargetServer
                {
                    Hostname = "SQL-SRV-01.contoso.local",
                    DisplayName = "Primary SQL Server",
                    EnvironmentTag = "Production",
                    ExecutionWave = 1,
                    Enabled = true
                },
                new TargetServer
                {
                    Hostname = "APP-SRV-01.contoso.local",
                    DisplayName = "Application / ERP Server",
                    EnvironmentTag = "Production",
                    ExecutionWave = 2,
                    Enabled = true
                }
            ]);
        }

        Console.WriteLine($"Automation config ready: {configStore.FilePath}");
        Console.WriteLine($"Server inventory ready : {invStore.FilePath}");
        Console.WriteLine("Next steps:");
        Console.WriteLine("  1. Edit automation.json (set Enabled=true, TargetAccount, PreferredRotationDay, and Email SMTP settings).");
        Console.WriteLine("  2. Copy your servers.json into the ServerInventoryPath (set ExecutionWave 1=DB, 2=App/ERP, 3=Edge).");
        Console.WriteLine("  3. Run as Administrator: SvcPilot.Service.exe --set-ad-password");
        Console.WriteLine("  4. Optional SMTP auth  : SvcPilot.Service.exe --set-smtp-password");
        Console.WriteLine("  5. Test email          : SvcPilot.Service.exe --test-email");
        Console.WriteLine("  6. Install service     : scripts\\Install-SvcPilotService.ps1");
        return 0;
    }

    private static int RunSetVaultSecret(AutomationConfigStore configStore, string slotName, string promptLabel)
    {
        if (!IsAdministrator())
        {
            Console.Error.WriteLine("ERROR: Run this command in an elevated Administrator terminal so NTFS ACLs can lock vault.dpapi.");
            return 1;
        }

        var config = configStore.LoadOrCreateDefault();
        var defaultUser = slotName == MachineVaultStore.SlotAdAccount
            ? config.TargetAccount
            : slotName == MachineVaultStore.SlotSmtpAuth
                ? config.Email.SmtpUsername
                : string.Empty;

        Console.Write($"{promptLabel}{(string.IsNullOrWhiteSpace(defaultUser) ? "" : $" [{defaultUser}]")}: ");
        var userInput = Console.ReadLine()?.Trim();
        var username = string.IsNullOrWhiteSpace(userInput) ? defaultUser : userInput;

        if (string.IsNullOrWhiteSpace(username))
        {
            Console.Error.WriteLine("ERROR: Username is required.");
            return 1;
        }

        Console.Write("Password: ");
        var pwd = ReadPasswordMasked();
        Console.WriteLine();

        if (pwd.Length == 0)
        {
            Console.Error.WriteLine("ERROR: Password cannot be empty.");
            return 1;
        }

        try
        {
            var vault = new MachineVaultStore(config.VaultFilePath);
            vault.SetSecret(slotName, username, pwd);
            Console.WriteLine($"Saved encrypted secret slot '{slotName}' for '{username}' in {config.VaultFilePath} (DPAPI LocalMachine + SYSTEM/Administrators ACL).");
            return 0;
        }
        finally
        {
            Array.Clear(pwd, 0, pwd.Length);
        }
    }

    private static int RunRevealAdPassword(AutomationConfigStore configStore)
    {
        if (!IsAdministrator())
        {
            Console.Error.WriteLine("ERROR: Administrator privileges are required to reveal vaulted credentials.");
            return 1;
        }

        var config = configStore.LoadOrCreateDefault();
        var vault = new MachineVaultStore(config.VaultFilePath);
        if (!vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out var user, out var pwd))
        {
            Console.Error.WriteLine($"No AD service account password found in {config.VaultFilePath}.");
            return 1;
        }

        try
        {
            AppDiagnostics.Info(nameof(Program), $"[AUDIT] Vaulted AD password revealed by {Environment.UserDomainName}\\{Environment.UserName} on {Environment.MachineName}.");
            Console.WriteLine($"Account : {user}");
            Console.WriteLine($"Password: {new string(pwd)}");
            return 0;
        }
        finally
        {
            Array.Clear(pwd, 0, pwd.Length);
        }
    }

    private static async Task<int> RunTestEmailAsync(AutomationConfigStore configStore)
    {
        var config = configStore.LoadOrCreateDefault();
        var vault = new MachineVaultStore(config.VaultFilePath);
        var notifier = new SmtpEmailNotifier(vault);

        var testReport = new AutomationRunReport
        {
            StartedAt = DateTime.Now,
            CompletedAt = DateTime.Now,
            Status = AutomationRunStatus.Succeeded,
            TargetAccount = string.IsNullOrWhiteSpace(config.TargetAccount) ? @"CONTOSO\svc_test" : config.TargetAccount,
            AdPasswordRotated = false,
            Summary = "Test email from SvcPilot Automation Service — SMTP configuration is working."
        };

        try
        {
            var (sent, msg) = await notifier.SendReportAsync(config, testReport, ReadOnlyMemory<char>.Empty);
            Console.WriteLine(msg);
            return sent ? 0 : 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Test email failed: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunOnceInteractiveAsync(AutomationConfigStore configStore, bool forceRotate, bool demoFlag)
    {
        var config = configStore.LoadOrCreateDefault();
        if (demoFlag)
        {
            config.IsDemoMode = true;
            config.Enabled = true;
            config.PostRotationVerificationDelaySeconds = 1;
            config.Resilience = new BatchResilienceOptions
            {
                EnableWaveOrdering = true,
                MaxTransientRetries = 2,
                BaseRetryDelayMs = 50,
                InterWaveStabilizationDelayMs = 200,
                PostAdChangeReplicationDelayMs = 150
            };

            if (string.IsNullOrWhiteSpace(config.TargetAccount))
            {
                config.TargetAccount = @"CONTOSO\svc_bi_prod";
            }

            var inv = new ServerInventoryStore(config.ServerInventoryPath);
            if (!File.Exists(inv.FilePath))
            {
                inv.Save(DemoBackendProvider.CreateDemoServers());
            }

            var vault = new MachineVaultStore(config.VaultFilePath, applyStrictAdminAcls: false);
            if (!vault.HasSecret(MachineVaultStore.SlotAdAccount))
            {
                vault.SetSecret(MachineVaultStore.SlotAdAccount, config.TargetAccount, "CurrentDemoP@ss1!".AsSpan());
            }
        }

        var progress = new Progress<string>(msg => Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {msg}"));
        var report = await RotationBackgroundService.RunSingleCycleAsync(config, forceRotate, CancellationToken.None, progress);

        Console.WriteLine();
        Console.WriteLine($"Result  : {report.Status}");
        Console.WriteLine($"Summary : {report.Summary}");
        if (!string.IsNullOrWhiteSpace(report.AuditCsvPath))
        {
            Console.WriteLine($"AuditCSV: {report.AuditCsvPath}");
        }

        if (report.Failures.Count > 0)
        {
            Console.WriteLine("Failures:");
            foreach (var f in report.Failures)
            {
                Console.WriteLine($"  - [Wave {f.Wave}] {f.ServerName} / {f.ServiceName} ({f.CurrentState}): {f.ErrorMessage}");
            }
        }

        return report.Status is AutomationRunStatus.Succeeded or AutomationRunStatus.Skipped ? 0 : 2;
    }

    private static char[] ReadPasswordMasked()
    {
        var chars = new List<char>(32);
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                break;
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (chars.Count > 0)
                {
                    chars.RemoveAt(chars.Count - 1);
                    Console.Write("\b \b");
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                chars.Add(key.KeyChar);
                Console.Write('*');
            }
        }

        return chars.ToArray();
    }

    private static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static bool HasFlag(string[] args, string flag) =>
        args.Any(a => a.Equals(flag, StringComparison.OrdinalIgnoreCase));

    private static string? GetArgValue(string[] args, string key)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (args[i].Equals(key, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }

        return null;
    }

    private static void PrintUsage()
    {
        var sb = new StringBuilder();
        sb.AppendLine("SvcPilot Automation Service — Headless Windows Service & CLI");
        sb.AppendLine();
        sb.AppendLine("Usage:");
        sb.AppendLine("  SvcPilot.Service.exe                       Run as Windows Service (or interactive daemon)");
        sb.AppendLine("  SvcPilot.Service.exe --init-config         Create starter C:\\ProgramData\\SvcPilot\\automation.json & servers.json");
        sb.AppendLine("  SvcPilot.Service.exe --set-ad-password     Store rotating AD account password in encrypted vault (Admin)");
        sb.AppendLine("  SvcPilot.Service.exe --set-connectas-password Store optional separate WMI admin credentials (Admin)");
        sb.AppendLine("  SvcPilot.Service.exe --set-smtp-password   Store SMTP / Exchange / Microsoft 365 password (Admin)");
        sb.AppendLine("  SvcPilot.Service.exe --reveal-ad-password  Audited reveal of current vaulted AD password (Admin)");
        sb.AppendLine("  SvcPilot.Service.exe --test-email          Send a test email using configured SMTP settings");
        sb.AppendLine("  SvcPilot.Service.exe --run-once [--demo]   Evaluate schedule once and exit");
        sb.AppendLine("  SvcPilot.Service.exe --force-rotate [--demo] Execute full rotation + verification immediately");
        sb.AppendLine("  --config <path>                            Optional custom automation.json path");
        Console.WriteLine(sb.ToString());
    }
}
