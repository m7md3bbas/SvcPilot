using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using Microsoft.Win32;
using SvcPilot.App.ViewModels;
using SvcPilot.App.Views;
using SvcPilot.Core.Services;

namespace SvcPilot.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private readonly bool _launchedAtStartup;

    public MainWindow() : this(false)
    {
    }

    public MainWindow(bool launchedAtStartup)
    {
        InitializeComponent();
        _launchedAtStartup = launchedAtStartup;
        _viewModel = new MainViewModel();
        DataContext = _viewModel;

        _viewModel.StartupAlertRaised += (_, alertText) =>
        {
            Dispatcher.Invoke(() =>
            {
                Activate();
                MessageBox.Show(
                    this,
                    alertText,
                    "SvcPilot — Startup Alert",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            });
        };

        Loaded += OnWindowLoaded;
        Closing += OnWindowClosing;
        Closed += (_, _) => _viewModel.Dispose();
    }

    private async void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        await _viewModel.InitializeAsync(_launchedAtStartup);
    }

    private void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        if (!_viewModel.IsBatchRunning)
        {
            return;
        }

        var result = MessageBox.Show(
            this,
            "A live credential update batch is currently running.\n\n" +
            "Closing SvcPilot now could leave some servers updated and others with the old password.\n\n" +
            "Are you sure you want to close?",
            "Batch Update In Progress",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);

        if (result != MessageBoxResult.Yes)
        {
            e.Cancel = true;
        }
    }

    private void OnNewProfileClick(object sender, RoutedEventArgs e)
    {
        if (!_viewModel.CanManageProfiles) return;

        var dialog = new NewProfileDialog { Owner = this };
        if (dialog.ShowDialog() == true && !string.IsNullOrWhiteSpace(dialog.ProfileName))
        {
            _viewModel.CreateProfile(dialog.ProfileName, dialog.ProfileDescription);
        }
    }

    private void OnDeleteProfileClick(object sender, RoutedEventArgs e)
    {
        if (!_viewModel.CanDeleteActiveProfile) return;

        var profileName = _viewModel.SelectedProfile.Name;
        var confirm = MessageBox.Show(
            this,
            $"Delete network profile '{profileName}'?\n\n" +
            "This removes its saved server list and any remembered Connect As credentials stored for this profile, then switches back to Default.",
            "Delete Network Profile",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);

        if (confirm == MessageBoxResult.Yes)
        {
            _viewModel.DeleteActiveProfile();
        }
    }

    private async void OnScanServerRowClick(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsBusy ||
            sender is not FrameworkElement { Tag: ServerRowViewModel serverRow })
        {
            return;
        }

        await _viewModel.ScanSingleServerAsync(serverRow);
    }

    private void OnServerAuthClick(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsBusy ||
            sender is not FrameworkElement { Tag: ServerRowViewModel serverRow })
        {
            return;
        }

        var suggested = serverRow.HasCustomAuth
            ? serverRow.CustomAuthUsername
            : _viewModel.HasRemoteCredentials
                ? _viewModel.RemoteSession.Username
                : _viewModel.TargetAccount;

        var dialog = new ConnectAsDialog(
            suggested,
            hasActiveCredentials: serverRow.HasCustomAuth,
            isCurrentlyRemembered: serverRow.IsCustomAuthRemembered,
            targetServerLabel: serverRow.EffectiveLabel)
        {
            Owner = this
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        if (dialog.ClearedToWindowsLogin)
        {
            _viewModel.ClearServerCredentials(serverRow);
        }
        else if (!string.IsNullOrWhiteSpace(dialog.ResultUsername) && dialog.ResultPasswordChars.Length > 0)
        {
            _viewModel.SetServerCredentials(
                serverRow,
                dialog.ResultUsername,
                dialog.ResultPasswordChars,
                dialog.RememberMe);
        }
    }

    private void OnRestartAsAdminClick(object sender, RoutedEventArgs e)
    {
        var exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            MessageBox.Show(
                this,
                "Could not determine the application executable path.",
                "Restart as Administrator",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        var app = Application.Current as App;
        try
        {
            app?.ReleaseSingleInstanceForRestart();
            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = "--no-elevate --restarting",
                UseShellExecute = true,
                Verb = "runas"
            });
            Application.Current.Shutdown();
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            // User canceled the UAC elevation prompt; reclaim single-instance lock
            app?.ReacquireSingleInstanceAfterCancelledRestart();
        }
        catch (Exception ex)
        {
            app?.ReacquireSingleInstanceAfterCancelledRestart();
            MessageBox.Show(
                this,
                $"Unable to restart as Administrator:\n\n{ex.Message}",
                "Restart as Administrator",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }

    private void OnConnectAsClick(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsBusy) return;

        var suggested = _viewModel.HasRemoteCredentials
            ? _viewModel.RemoteSession.Username
            : _viewModel.TargetAccount;

        var dialog = new ConnectAsDialog(
            suggested,
            _viewModel.HasRemoteCredentials,
            _viewModel.IsRemoteCredentialRemembered)
        {
            Owner = this
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        if (dialog.ClearedToWindowsLogin)
        {
            _viewModel.ClearRemoteCredentials();
        }
        else if (!string.IsNullOrWhiteSpace(dialog.ResultUsername) && dialog.ResultPasswordChars.Length > 0)
        {
            _viewModel.SetRemoteCredentials(dialog.ResultUsername, dialog.ResultPasswordChars, dialog.RememberMe);
        }
    }

    private async void OnStartStoppedClick(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsBusy || _viewModel.StoppedAutoAlertCount == 0)
        {
            return;
        }

        if (!_viewModel.IsDemoMode)
        {
            var confirm = MessageBox.Show(
                this,
                $"Start {_viewModel.StoppedAutoAlertCount} stopped Automatic service(s) across your scanned servers?\n\n" +
                "Manual and Disabled services will NOT be touched. If the account is locked out in AD, starting will be blocked.",
                "Confirm Start Stopped Services",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);

            if (confirm != MessageBoxResult.Yes)
            {
                return;
            }
        }

        await _viewModel.StartStoppedAutoServicesAsync();
    }

    private async void OnAddServerClick(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsBusy) return;
        var dialog = new AddServerDialog { Owner = this };
        if (dialog.ShowDialog() == true && dialog.CreatedServer is not null)
        {
            await _viewModel.AddServerAsync(dialog.CreatedServer);
        }
    }

    private async void OnImportServersClick(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsBusy) return;
        var ofd = new OpenFileDialog
        {
            Title = "Import Server Inventory",
            Filter = "Server Lists (*.json;*.csv;*.txt)|*.json;*.csv;*.txt|All Files (*.*)|*.*"
        };

        if (ofd.ShowDialog(this) != true)
        {
            return;
        }

        var mode = ServerImportMode.ReplaceAll;
        if (_viewModel.ServersCount > 0)
        {
            var choice = MessageBox.Show(
                this,
                "How would you like to import this server list?\n\n" +
                "• Yes — Replace entire existing server list (clean list, zero leftovers)\n" +
                "• No — Merge & update existing entries (replaces duplicates including IP/hostname matches)\n" +
                "• Cancel — Abort import",
                "Import Server Inventory",
                MessageBoxButton.YesNoCancel,
                MessageBoxImage.Question);

            if (choice == MessageBoxResult.Cancel)
            {
                return;
            }

            mode = choice == MessageBoxResult.Yes
                ? ServerImportMode.ReplaceAll
                : ServerImportMode.MergeAndUpdate;
        }

        try
        {
            var result = await _viewModel.ImportServersFromFileAsync(ofd.FileName, mode);
            var summary = mode == ServerImportMode.ReplaceAll
                ? $"Replaced server list with {result.ResultingServers.Count} unique server(s)."
                : $"Merge complete:\n• Added: {result.AddedCount}\n• Updated/Replaced: {result.UpdatedCount}" +
                  (result.DuplicateAliasesCollapsed > 0
                      ? $"\n• IP/Hostname duplicates collapsed: {result.DuplicateAliasesCollapsed}"
                      : string.Empty);

            MessageBox.Show(
                this,
                summary,
                "Server Import",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                this,
                $"Failed to import servers:\n\n{ex.Message}",
                "Import Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }

    private void OnBrowseSharedLockFolderClick(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsBusy) return;

        var dialog = new OpenFolderDialog
        {
            Title = "Select Shared Team Lock Folder (Windows SMB / UNC)"
        };

        if (!string.IsNullOrWhiteSpace(_viewModel.TeamLockSharedFolder))
        {
            dialog.InitialDirectory = _viewModel.TeamLockSharedFolder;
        }

        if (dialog.ShowDialog(this) == true && !string.IsNullOrWhiteSpace(dialog.FolderName))
        {
            _viewModel.TeamLockSharedFolder = dialog.FolderName;
        }
    }

    private async void OnForceUnlockClick(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsBusy ||
            sender is not FrameworkElement { Tag: ActiveLockRowViewModel row })
        {
            return;
        }

        var confirm = MessageBox.Show(
            this,
            $"Force-remove active lock for {row.ResourceBadge} '{row.ResourceKey}'?\n\n" +
            $"Held by: {row.HolderText}\n" +
            $"Stored on: {row.LocationText}\n" +
            $"Remaining: {row.RemainingText}\n\n" +
            "Only force-unlock if you have confirmed that admin's PC crashed or disconnected and is no longer updating services.",
            "Confirm Force Unlock",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        var (ok, msg) = await _viewModel.ForceUnlockLeaseAsync(row);
        if (!ok)
        {
            MessageBox.Show(
                this,
                msg,
                "Force Unlock Failed",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }

    private async void OnBatchUpdateClick(object sender, RoutedEventArgs e)
    {
        await OpenBatchDialogAsync(defaultDryRun: false);
    }

    private async void OnDryRunSelectedClick(object sender, RoutedEventArgs e)
    {
        await OpenBatchDialogAsync(defaultDryRun: true);
    }

    private async Task OpenBatchDialogAsync(bool defaultDryRun)
    {
        if (_viewModel.IsBusy) return;

        var selected = _viewModel.GetSelectedServiceItems();
        if (selected.Count == 0)
        {
            MessageBox.Show(
                this,
                "Please check at least one service in the table first.",
                "No Services Selected",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        var dialog = new BatchUpdateDialog(selected, _viewModel.IsDemoMode, defaultDryRun, _viewModel.RemoteSession)
        {
            Owner = this
        };

        if (dialog.ShowDialog() != true || dialog.BuiltRequest is null)
        {
            return;
        }

        var report = await _viewModel.RunBatchUpdateAsync(dialog.BuiltRequest);

        if (report.LockBlocked)
        {
            MessageBox.Show(
                this,
                $"{report.LockStatusMessage}\n\n" +
                "No Active Directory or service changes were made.\n\n" +
                "Tip: Wait for your teammate's batch to finish, or open Settings -> Team Coordination -> Check Active Locks to inspect or force-unlock a crashed session.",
                "Batch Blocked — Active Team Lock",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        var summary =
            $"{(report.WasDryRun ? "Dry-Run Preview" : "Batch Update")} Complete\n\n" +
            $"Targeted: {report.TotalTargeted}\n" +
            $"Succeeded: {report.SucceededCount}\n" +
            (report.SkippedCount > 0 ? $"Skipped (gMSA): {report.SkippedCount}\n" : string.Empty) +
            $"Failed: {report.FailedCount}\n" +
            (report.CircuitBreakerHaltedCount > 0 ? $"Halted by Circuit Breaker: {report.CircuitBreakerHaltedCount}\n" : string.Empty) +
            (report.TotalRetryCount > 0 ? $"Transient Retries Performed: {report.TotalRetryCount}\n" : string.Empty) +
            (report.WavesExecuted > 1 ? $"Execution Waves Completed: {report.WavesExecuted}\n" : string.Empty) +
            $"State Regressions (Running -> Not Running): {report.RegressionCount}" +
            (report.CircuitBreakerTripped && !string.IsNullOrWhiteSpace(report.CircuitBreakerReason)
                ? $"\n\nCIRCUIT BREAKER:\n{report.CircuitBreakerReason}"
                : string.Empty) +
            (!string.IsNullOrWhiteSpace(report.LockStatusMessage)
                ? $"\nTeam Locking: {report.LockStatusMessage}"
                : string.Empty) +
            (report.PreFlightReachabilityChecked
                ? $"\nPre-Flight Reachability: {(report.PreFlightReachabilityPassed ? "All servers online" : "Failed (AD untouched)")}"
                : string.Empty) +
            (!string.IsNullOrWhiteSpace(report.AdPasswordChangeMessage)
                ? $"\nAD Password Change: {report.AdPasswordChangeMessage}"
                : string.Empty) +
            (report.AdValidationPerformed && string.IsNullOrWhiteSpace(report.AdPasswordChangeMessage)
                ? $"\nAD Pre-Check: {report.AdValidationMessage}"
                : string.Empty) +
            (!string.IsNullOrWhiteSpace(_viewModel.LastAuditFilePath)
                ? $"\n\nAudit CSV saved to:\n{_viewModel.LastAuditFilePath}"
                : string.Empty);

        MessageBox.Show(
            this,
            summary,
            report.WasDryRun ? "Dry-Run Summary" : "Batch Update Summary",
            MessageBoxButton.OK,
            report.FailedCount > 0 ? MessageBoxImage.Warning : MessageBoxImage.Information);
    }
}
