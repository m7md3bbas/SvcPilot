using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;
using System.Windows;
using SvcPilot.App.Services;
using SvcPilot.Core.Services;

namespace SvcPilot.App;

public partial class App : Application
{
    private SingleInstanceGuard? _singleInstanceGuard;

    public static bool LaunchedAtWindowsStartup { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        LegacyDataMigrator.MigrateIfNeeded();

        LaunchedAtWindowsStartup = e.Args.Any(a =>
            a.Equals("--startup", StringComparison.OrdinalIgnoreCase));
        var launchSetupWizard = e.Args.Any(a =>
            a.Equals("--setup-wizard", StringComparison.OrdinalIgnoreCase));
        var skipAutoElevate = e.Args.Any(a =>
            a.Equals("--no-elevate", StringComparison.OrdinalIgnoreCase));
        var isRestarting = e.Args.Any(a =>
            a.Equals("--restarting", StringComparison.OrdinalIgnoreCase));

        // Enforce single instance per Windows user session before triggering UAC or creating windows
        var handoverWait = isRestarting ? TimeSpan.FromSeconds(5) : TimeSpan.Zero;
        var singleInstance = SingleInstanceGuard.TryAcquire(waitForHandover: handoverWait);
        if (!singleInstance.IsPrimaryInstance)
        {
            if (!singleInstance.SignaledExistingInstance &&
                singleInstance.ExistingInstanceIsElevated &&
                !LaunchedAtWindowsStartup)
            {
                MessageBox.Show(
                    "SvcPilot is already running as Administrator in this Windows session.",
                    "SvcPilot",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }

            Shutdown();
            return;
        }

        _singleInstanceGuard = singleInstance.Guard;

        // Optional auto-elevation for manual launches (skipped during --startup so Windows Startup never fails)
        if (!LaunchedAtWindowsStartup && !skipAutoElevate && !IsAdministrator())
        {
            var settings = new SettingsStore().Load();
            if (settings.AlwaysRunAsAdministrator || launchSetupWizard)
            {
                ReleaseSingleInstanceForRestart();
                if (TryRelaunchElevated(launchSetupWizard))
                {
                    Shutdown();
                    return;
                }

                // User declined UAC — reclaim single-instance lock and continue as Standard User
                ReacquireSingleInstanceAfterCancelledRestart();
            }
        }

        AttachActivationHandler();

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

        var mainWindow = new MainWindow(LaunchedAtWindowsStartup, launchSetupWizard);
        MainWindow = mainWindow;
        mainWindow.Show();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        SecureClipboardService.ClearIfUnchanged();
        ReleaseSingleInstanceForRestart();
        base.OnExit(e);
    }

    public void ReleaseSingleInstanceForRestart()
    {
        if (_singleInstanceGuard is null)
        {
            return;
        }

        _singleInstanceGuard.ActivationRequested -= OnActivationRequested;
        _singleInstanceGuard.Dispose();
        _singleInstanceGuard = null;
    }

    public void ReacquireSingleInstanceAfterCancelledRestart()
    {
        if (_singleInstanceGuard is not null)
        {
            return;
        }

        var result = SingleInstanceGuard.TryAcquire();
        if (result.IsPrimaryInstance)
        {
            _singleInstanceGuard = result.Guard;
            AttachActivationHandler();
        }
    }

    private void AttachActivationHandler()
    {
        if (_singleInstanceGuard is not null)
        {
            _singleInstanceGuard.ActivationRequested -= OnActivationRequested;
            _singleInstanceGuard.ActivationRequested += OnActivationRequested;
        }
    }

    private void OnActivationRequested()
    {
        Dispatcher.Invoke(() =>
        {
            if (MainWindow is not Window window)
            {
                return;
            }

            if (!window.IsVisible)
            {
                window.Show();
            }

            if (window.WindowState == WindowState.Minimized)
            {
                window.WindowState = WindowState.Normal;
            }

            window.Activate();
            window.Topmost = true;
            window.Topmost = false;
            window.Focus();
        });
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

    private static bool TryRelaunchElevated(bool includeSetupWizard = false)
    {
        var exe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exe))
        {
            return false;
        }

        var args = includeSetupWizard
            ? "--no-elevate --restarting --setup-wizard"
            : "--no-elevate --restarting";

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = exe,
                Arguments = args,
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
