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
    private readonly bool _launchSetupWizard;
    private bool _applyingStagedUpdateOnExit;

    public MainWindow() : this(false, false)
    {
    }

    public MainWindow(bool launchedAtStartup, bool launchSetupWizard = false)
    {
        InitializeComponent();
        _launchedAtStartup = launchedAtStartup;
        _launchSetupWizard = launchSetupWizard;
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

        if (_launchSetupWizard && !_launchedAtStartup)
        {
            _viewModel.ActiveNavSection = Core.Models.NavSection.Automation;
            var wizard = new VmSetupWizardDialog(_viewModel.Automation) { Owner = this };
            wizard.ShowDialog();
        }
    }

    private void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        if (_viewModel.IsBatchRunning)
        {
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
                return;
            }
        }

        // Seamless apply-on-exit when already elevated (zero surprise UAC on close!)
        if (!_applyingStagedUpdateOnExit &&
            _viewModel.IsElevated &&
            _viewModel.StagedUpdate is { } staged &&
            !_viewModel.IsBatchRunning)
        {
            var (launched, _) = StagedUpdateManager.LaunchStagedUpdate(
                staged,
                waitForPid: Environment.ProcessId,
                relaunchUi: false,
                relaunchExePath: Environment.ProcessPath);
            if (launched)
            {
                _applyingStagedUpdateOnExit = true;
            }
        }
    }

    private void OnRestartToUpdateClick(object sender, RoutedEventArgs e)
    {
        var staged = _viewModel.StagedUpdate;
        if (staged is null)
        {
            _viewModel.RefreshStagedUpdateStatus();
            return;
        }

        if (_viewModel.IsBatchRunning)
        {
            MessageBox.Show(
                this,
                "Wait for the active credential update batch to finish before restarting SvcPilot to apply the update.",
                "Update Deferred",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        var (launched, msg) = StagedUpdateManager.LaunchStagedUpdate(
            staged,
            waitForPid: Environment.ProcessId,
            relaunchUi: true,
            relaunchExePath: Environment.ProcessPath);

        if (!launched)
        {
            MessageBox.Show(this, msg, "Restart to Update", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _applyingStagedUpdateOnExit = true;
        Application.Current.Shutdown();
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

        var dialog = new BatchUpdateDialog(
            selected,
            _viewModel.IsDemoMode,
            defaultDryRun,
            _viewModel.RemoteSession,
            canSendEmailReport: _viewModel.Automation.CanRelayBatchEmailReport,
            emailReportSummary: _viewModel.Automation.BatchEmailSummary)
        {
            Owner = this
        };

        if (dialog.ShowDialog() != true || dialog.BuiltRequest is null)
        {
            return;
        }

        var report = await _viewModel.RunBatchUpdateAsync(dialog.BuiltRequest, sendServiceEmailReport: dialog.SendEmailReport);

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
            (!string.IsNullOrWhiteSpace(_viewModel.LastManualVaultSyncNote)
                ? $"\nMachine Vault: {_viewModel.LastManualVaultSyncNote}"
                : string.Empty) +
            (!string.IsNullOrWhiteSpace(_viewModel.LastManualEmailReportNote)
                ? $"\nEmail Report: {_viewModel.LastManualEmailReportNote}"
                : string.Empty) +
            (!string.IsNullOrWhiteSpace(_viewModel.LastAuditFilePath)
                ? $"\n\nAudit CSV saved to:\n{_viewModel.LastAuditFilePath}"
                : string.Empty);

        MessageBox.Show(
            this,
            summary,
            report.WasDryRun ? "Dry-Run Summary" : "Batch Update Summary",
            MessageBoxButton.OK,
            report.FailedCount > 0 || _viewModel.LastManualVaultSyncRequiredWarning
                ? MessageBoxImage.Warning
                : MessageBoxImage.Information);
    }

    private async void OnRotateNowClick(object sender, RoutedEventArgs e)
    {
        var auto = _viewModel.Automation;
        if (!auto.CanRunLiveRotation)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(auto.TargetAccount))
        {
            MessageBox.Show(
                this,
                "Configure a Target AD Service Account before running a live rotation.",
                "Rotate Now",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        if (auto.SyncedEnabledServersCount == 0)
        {
            MessageBox.Show(
                this,
                "No enabled servers are synced to the automation service yet. Click 'Sync Desktop Servers' first.",
                "Rotate Now",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        var emailNote = auto.CanRelayBatchEmailReport
            ? $"Yes ({auto.BatchEmailSummary})"
            : "Disabled";

        var confirm = MessageBox.Show(
            this,
            $"Run a full LIVE password rotation now?\n\n" +
            $"Account: {auto.TargetAccount}\n" +
            $"Managed Servers: {auto.SyncedEnabledServersCount} enabled server(s)\n" +
            $"Restart Services: {(auto.RestartAffectedServices ? "Yes (wave order + 60s verification)" : "No")}\n" +
            $"IT Email Report: {emailNote}\n\n" +
            "SvcPilot will verify all servers are reachable before touching Active Directory, generate a new 20-char strong password, update the machine vault, propagate credentials in wave order, and send the audit report.",
            "Confirm Live Rotation Now",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        var (succeeded, summary) = await auto.RunLiveRotationAsync();
        MessageBox.Show(
            this,
            summary,
            succeeded ? "Rotation Complete" : "Rotation Attention Required",
            MessageBoxButton.OK,
            succeeded ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void OnBrowseServiceExeClick(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Locate SvcPilot.Service.exe",
            Filter = "SvcPilot Service (SvcPilot.Service.exe)|SvcPilot.Service.exe|Executables (*.exe)|*.exe",
            CheckFileExists = true
        };

        if (dialog.ShowDialog(this) == true)
        {
            _viewModel.Automation.ServiceExePath = dialog.FileName;
        }
    }

    private void OnNewAutomationInstanceClick(object sender, RoutedEventArgs e)
    {
        var dialog = new NewProfileDialog
        {
            Owner = this,
            Title = "New Isolated AD Service Instance"
        };

        if (dialog.ShowDialog() == true && !string.IsNullOrWhiteSpace(dialog.ProfileName))
        {
            var sanitized = new string(dialog.ProfileName
                .Trim()
                .Select(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_' ? ch : '_')
                .ToArray())
                .Trim('_');

            if (string.IsNullOrWhiteSpace(sanitized))
            {
                MessageBox.Show(this, "Enter a short alphanumeric name such as AD2 or BranchVPN.", "Invalid Instance Name", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            _viewModel.Automation.AddOrSwitchCustomInstance(sanitized);
        }
    }

    private void OnSetVaultAdPasswordClick(object sender, RoutedEventArgs e)
    {
        PromptAndSaveVaultSecret(
            MachineVaultStore.SlotAdAccount,
            "Set AD Service Account Password",
            "Active Directory service account credential",
            "AD service account (DOMAIN\\user) *",
            string.IsNullOrWhiteSpace(_viewModel.Automation.TargetAccount)
                ? _viewModel.Automation.AdSecretUser
                : _viewModel.Automation.TargetAccount,
            _viewModel.Automation.HasAdSecret);
    }

    private void OnSetVaultSmtpPasswordClick(object sender, RoutedEventArgs e)
    {
        PromptAndSaveVaultSecret(
            MachineVaultStore.SlotSmtpAuth,
            "Set SMTP / Outlook Password",
            "SMTP / Exchange / Microsoft 365 credential",
            "SMTP username (email address) *",
            string.IsNullOrWhiteSpace(_viewModel.Automation.SmtpUsername)
                ? _viewModel.Automation.FromAddress
                : _viewModel.Automation.SmtpUsername,
            _viewModel.Automation.HasSmtpSecret);
    }

    private void OnSetVaultConnectAsPasswordClick(object sender, RoutedEventArgs e)
    {
        PromptAndSaveVaultSecret(
            MachineVaultStore.SlotConnectAs,
            "Set Optional WMI Connect As Credential",
            "Dedicated non-rotating WMI admin account (optional)",
            "Remote WMI admin username (DOMAIN\\admin) *",
            _viewModel.Automation.ConnectAsSecretUser,
            _viewModel.Automation.HasConnectAsSecret);
    }

    private void PromptAndSaveVaultSecret(
        string slotName,
        string title,
        string heading,
        string usernameLabel,
        string? suggestedUsername,
        bool hasExisting)
    {
        var dialog = new VaultSecretDialog(title, heading, usernameLabel, suggestedUsername, hasExisting)
        {
            Owner = this
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        if (dialog.RemovedSecret)
        {
            var (ok, msg) = _viewModel.Automation.RemoveVaultSecret(slotName);
            if (!ok)
            {
                MessageBox.Show(this, msg, title, MessageBoxButton.OK, MessageBoxImage.Error);
            }

            return;
        }

        if (dialog.ResultPasswordChars.Length > 0)
        {
            var (ok, msg) = _viewModel.Automation.SaveVaultSecret(slotName, dialog.ResultUsername, dialog.ResultPasswordChars);
            if (!ok)
            {
                MessageBox.Show(this, msg, title, MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }

    private async void OnRevealVaultAdPasswordClick(object sender, RoutedEventArgs e)
    {
        var confirm = MessageBox.Show(
            this,
            "Reveal the current vaulted Active Directory password?\n\nThis action is audited to the Windows Application Event Log (Event ID 4001).",
            "Audited Password Reveal",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        var (ok, output) = await _viewModel.Automation.RevealVaultedAdPasswordAsync();
        MessageBox.Show(
            this,
            string.IsNullOrWhiteSpace(output) ? "Could not reveal password (ensure SvcPilot is running as Administrator)." : output,
            ok ? "Vaulted AD Password (Audited)" : "Reveal Failed",
            MessageBoxButton.OK,
            ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void OnOpenAutomationSetupWizardClick(object sender, RoutedEventArgs e)
    {
        var wizard = new VmSetupWizardDialog(_viewModel.Automation) { Owner = this };
        wizard.ShowDialog();
    }

    private void OnNewRecipientKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == System.Windows.Input.Key.Enter)
        {
            _viewModel.Automation.AddRecipientsFromInput();
            e.Handled = true;
        }
    }

    private void OnImportRecipientsCsvClick(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Import Recipient Emails from CSV or Text File",
            Filter = "CSV or Text Files (*.csv;*.txt)|*.csv;*.txt|All Files (*.*)|*.*"
        };

        if (dialog.ShowDialog(this) == true)
        {
            _viewModel.Automation.ImportRecipientsFromCsvFile(dialog.FileName);
        }
    }

    private void OnExportSampleRecipientsCsvClick(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Title = "Save Sample Recipients CSV Template",
            FileName = "recipients-sample.csv",
            Filter = "CSV Files (*.csv)|*.csv"
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            System.IO.File.WriteAllText(dialog.FileName, RecipientListParser.BuildSampleCsv());
            MessageBox.Show(
                this,
                $"Sample CSV template saved to:\n{dialog.FileName}\n\n" +
                "Format options:\n" +
                "• One email per line (simple list), OR\n" +
                "• Columns with an 'Email' header (e.g., Name,Role,Email).\n\n" +
                "Edit the file with your IT team's emails, then click 'Import CSV...'.",
                "Sample Recipients CSV Saved",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Could not save sample CSV: {ex.Message}", "Export Failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
}
