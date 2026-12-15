using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;
using System.Windows;
using SvcPilot.Core.Services;

namespace SvcPilot.App;

public partial class App : Application
{
    public static bool LaunchedAtWindowsStartup { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        LegacyDataMigrator.MigrateIfNeeded();

        LaunchedAtWindowsStartup = e.Args.Any(a =>
            a.Equals("--startup", StringComparison.OrdinalIgnoreCase));
        var skipAutoElevate = e.Args.Any(a =>
            a.Equals("--no-elevate", StringComparison.OrdinalIgnoreCase));

        // Optional auto-elevation for manual launches (skipped during --startup so Windows Startup never fails)
        if (!LaunchedAtWindowsStartup && !skipAutoElevate && !IsAdministrator())
        {
            var settings = new SettingsStore().Load();
            if (settings.AlwaysRunAsAdministrator && TryRelaunchElevated())
            {
                Shutdown();
                return;
            }
        }

        DispatcherUnhandledException += (_, args) =>
        {
            AppDiagnostics.Error(nameof(App), "Unhandled UI exception", args.Exception);
            MessageBox.Show(
                $"An unexpected error occurred:\n\n{args.Exception.Message}",
                "SvcPilot",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            args.Handled = true;
        };

        var mainWindow = new MainWindow(LaunchedAtWindowsStartup);
        MainWindow = mainWindow;
        mainWindow.Show();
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

    private static bool TryRelaunchElevated()
    {
        var exe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exe))
        {
            return false;
        }

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = exe,
                Arguments = "--no-elevate",
                UseShellExecute = true,
                Verb = "runas"
            });
            return true;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            // User declined UAC prompt; continue cleanly as Standard User
            return false;
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(App), "Auto-elevation failed; continuing as Standard User", ex);
            return false;
        }
    }
}
