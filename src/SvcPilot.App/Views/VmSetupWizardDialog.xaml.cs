using System.Text;
using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;
using SvcPilot.App.ViewModels;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.App.Views;

public partial class VmSetupWizardDialog : Window
{
    private static readonly SolidColorBrush ActiveBg = new(Color.FromRgb(0xEB, 0xF3, 0xFC));
    private static readonly SolidColorBrush ActiveBorder = new(Color.FromRgb(0x00, 0x67, 0xC0));
    private static readonly SolidColorBrush ActiveFg = new(Color.FromRgb(0x00, 0x5A, 0x9E));

    private static readonly SolidColorBrush DoneBg = new(Color.FromRgb(0xEC, 0xFD, 0xF5));
    private static readonly SolidColorBrush DoneBorder = new(Color.FromRgb(0xBB, 0xF7, 0xD0));
    private static readonly SolidColorBrush DoneFg = new(Color.FromRgb(0x15, 0x80, 0x3D));

    private static readonly SolidColorBrush IdleBg = new(Color.FromRgb(0xFF, 0xFF, 0xFF));
    private static readonly SolidColorBrush IdleBorder = new(Color.FromRgb(0xE5, 0xE7, 0xEB));
    private static readonly SolidColorBrush IdleFg = new(Color.FromRgb(0x6B, 0x72, 0x80));

    private readonly AutomationViewModel _automation;
    private int _currentStep = 1;
    private bool _isBusy;

    public VmSetupWizardDialog(AutomationViewModel automation)
    {
        InitializeComponent();
        _automation = automation;
        _automation.RefreshAll();

        PopulateControlsFromViewModel();
        UpdateStepVisuals();
    }

    private void PopulateControlsFromViewModel()
    {
        PreferredDayCombo.ItemsSource = _automation.DaysOfWeekOptions;
        StartHourCombo.ItemsSource = _automation.HourOptions;
        EndHourCombo.ItemsSource = _automation.HourOptions;
        ParallelServersCombo.ItemsSource = _automation.ParallelServerOptions;
        TimeZoneCombo.ItemsSource = _automation.TimeZoneOptions;

        // Step 1
        AdAccountBox.Text = _automation.TargetAccount;
        AdVaultStatusPill.Text = _automation.HasAdSecret ? $"✓ Saved ({_automation.AdSecretUser})" : string.Empty;
        AdPasswordHint.Text = _automation.HasAdSecret
            ? "Leave blank to keep the existing encrypted password in vault.dpapi, or type a new one to update it."
            : "Saved securely into C:\\ProgramData\\SvcPilot\\vault.dpapi (never written to automation.json).";
        ConnectAsUserBox.Text = _automation.ConnectAsSecretUser;

        // Step 2
        PreferredDayCombo.SelectedItem = _automation.PreferredRotationDay;
        StartHourCombo.SelectedItem = _automation.RotationWindowStartHour;
        EndHourCombo.SelectedItem = _automation.RotationWindowEndHour;
        ParallelServersCombo.SelectedItem = _automation.MaxParallelServers;
        TimeZoneCombo.SelectedItem = _automation.SelectedTimeZone;
        RotateDaysBox.Text = _automation.RotateDaysAtMost.ToString();
        EmergencyDaysBox.Text = _automation.EmergencyAlertDays.ToString();
        RestartServicesCheck.IsChecked = _automation.RestartAffectedServices;
        RetryPostCheckBox.IsChecked = _automation.RetryStoppedAutoServices;
        MissedWindowCheck.IsChecked = _automation.NotifyOnMissedWindow;

        // Step 3
        EmailEnabledToggle.IsChecked = _automation.EmailEnabled;
        SmtpHostBox.Text = _automation.SmtpHost;
        SmtpPortBox.Text = _automation.SmtpPort.ToString();
        UseStartTlsCheck.IsChecked = _automation.UseStartTls;
        FromAddressBox.Text = _automation.FromAddress;
        SmtpUsernameBox.Text = _automation.SmtpUsername;
        SmtpVaultStatusPill.Text = _automation.HasSmtpSecret ? $"✓ Saved ({_automation.SmtpSecretUser})" : string.Empty;
        RecipientsBox.Text = _automation.RecipientsText;
        IncludePwdEmailCheck.IsChecked = _automation.IncludeNewPasswordInEmail;
        AttachCsvCheck.IsChecked = _automation.AttachAuditCsv;

        // Step 4
        WizardServersCountText.Text = _automation.SyncedServersSummary;
        EnableAutomationFinalToggle.IsChecked = _automation.AutomationEnabled;
    }

    private bool ApplyCurrentInputsToViewModelAndSave(bool saveVaultSecrets)
    {
        // Step 1
        _automation.TargetAccount = AdAccountBox.Text.Trim();

        // Step 2
        if (PreferredDayCombo.SelectedItem is DayOfWeek day) _automation.PreferredRotationDay = day;
        if (StartHourCombo.SelectedItem is int sh) _automation.RotationWindowStartHour = sh;
        if (EndHourCombo.SelectedItem is int eh) _automation.RotationWindowEndHour = eh;
        if (ParallelServersCombo.SelectedItem is int ps) _automation.MaxParallelServers = ps;
        if (TimeZoneCombo.SelectedItem is TimeZoneOption tz) _automation.SelectedTimeZone = tz;
        if (int.TryParse(RotateDaysBox.Text.Trim(), out var rDays)) _automation.RotateDaysAtMost = rDays;
        if (int.TryParse(EmergencyDaysBox.Text.Trim(), out var eDays)) _automation.EmergencyAlertDays = eDays;
        _automation.RestartAffectedServices = RestartServicesCheck.IsChecked == true;
        _automation.RetryStoppedAutoServices = RetryPostCheckBox.IsChecked == true;
        _automation.NotifyOnMissedWindow = MissedWindowCheck.IsChecked == true;

        // Step 3
        _automation.EmailEnabled = EmailEnabledToggle.IsChecked == true;
        _automation.SmtpHost = SmtpHostBox.Text.Trim();
        if (int.TryParse(SmtpPortBox.Text.Trim(), out var port)) _automation.SmtpPort = port;
        _automation.UseStartTls = UseStartTlsCheck.IsChecked == true;
        _automation.FromAddress = FromAddressBox.Text.Trim();
        _automation.SmtpUsername = SmtpUsernameBox.Text.Trim();
        _automation.RecipientsText = RecipientsBox.Text;
        _automation.IncludeNewPasswordInEmail = IncludePwdEmailCheck.IsChecked == true;
        _automation.AttachAuditCsv = AttachCsvCheck.IsChecked == true;

        // Step 4
        _automation.AutomationEnabled = EnableAutomationFinalToggle.IsChecked == true;

        if (!_automation.SaveConfiguration(showBanner: false))
        {
            MessageBox.Show(
                this,
                "Could not save automation.json.\n\nMake sure SvcPilot is running as Administrator so it can write to C:\\ProgramData\\SvcPilot.",
                "Save Configuration Failed",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            return false;
        }

        if (saveVaultSecrets)
        {
            var adPwd = AdPasswordBox.Password;
            if (!string.IsNullOrEmpty(adPwd) && !string.IsNullOrWhiteSpace(_automation.TargetAccount))
            {
                var (ok, msg) = _automation.SaveVaultSecret(MachineVaultStore.SlotAdAccount, _automation.TargetAccount, adPwd.ToCharArray());
                AdPasswordBox.Clear();
                if (!ok)
                {
                    MessageBox.Show(this, msg, "Vault Error", MessageBoxButton.OK, MessageBoxImage.Error);
                    return false;
                }

                AdVaultStatusPill.Text = $"✓ Saved ({_automation.TargetAccount})";
            }

            var caUser = ConnectAsUserBox.Text.Trim();
            var caPwd = ConnectAsPasswordBox.Password;
            if (!string.IsNullOrWhiteSpace(caUser) && !string.IsNullOrEmpty(caPwd))
            {
                var (ok, msg) = _automation.SaveVaultSecret(MachineVaultStore.SlotConnectAs, caUser, caPwd.ToCharArray());
                ConnectAsPasswordBox.Clear();
                if (!ok)
                {
                    MessageBox.Show(this, msg, "Vault Error", MessageBoxButton.OK, MessageBoxImage.Error);
                    return false;
                }
            }

            var smtpPwd = SmtpPasswordBox.Password;
            var smtpUser = string.IsNullOrWhiteSpace(_automation.SmtpUsername)
                ? _automation.FromAddress
                : _automation.SmtpUsername;
            if (!string.IsNullOrEmpty(smtpPwd) && !string.IsNullOrWhiteSpace(smtpUser))
            {
                var (ok, msg) = _automation.SaveVaultSecret(MachineVaultStore.SlotSmtpAuth, smtpUser, smtpPwd.ToCharArray());
                SmtpPasswordBox.Clear();
                if (!ok)
                {
                    MessageBox.Show(this, msg, "Vault Error", MessageBoxButton.OK, MessageBoxImage.Error);
                    return false;
                }

                SmtpVaultStatusPill.Text = $"✓ Saved ({smtpUser})";
            }
        }

        return true;
    }

    private void OnBackClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy || _currentStep <= 1) return;
        _currentStep--;
        UpdateStepVisuals();
    }

    private void OnNextOrFinishClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy) return;

        if (_currentStep == 1)
        {
            if (string.IsNullOrWhiteSpace(AdAccountBox.Text))
            {
                MessageBox.Show(this, "Enter the Target AD Service Account (e.g., DOMAIN\\svc_account).", "Step 1", MessageBoxButton.OK, MessageBoxImage.Warning);
                AdAccountBox.Focus();
                return;
            }

            if (!_automation.HasAdSecret && string.IsNullOrEmpty(AdPasswordBox.Password))
            {
                MessageBox.Show(this, "Enter the current AD account password so it can be encrypted in vault.dpapi.", "Step 1", MessageBoxButton.OK, MessageBoxImage.Warning);
                AdPasswordBox.Focus();
                return;
            }

            if (!ApplyCurrentInputsToViewModelAndSave(saveVaultSecrets: true))
            {
                return;
            }
        }
        else if (_currentStep == 3)
        {
            if (!ApplyCurrentInputsToViewModelAndSave(saveVaultSecrets: true))
            {
                return;
            }
        }
        else if (_currentStep == 4)
        {
            if (!ApplyCurrentInputsToViewModelAndSave(saveVaultSecrets: true))
            {
                return;
            }

            _automation.RefreshAll();
            DialogResult = true;
            return;
        }

        _currentStep++;
        WizardServersCountText.Text = _automation.SyncedServersSummary;
        UpdateStepVisuals();
    }

    private async void OnWizardTestEmailClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy) return;
        if (!ApplyCurrentInputsToViewModelAndSave(saveVaultSecrets: true)) return;

        if (!_automation.HasServiceExe)
        {
            WizardEmailStatusText.Text = "SvcPilot.Service.exe was not found next to SvcPilot.exe.";
            return;
        }

        SetBusy(true);
        WizardEmailStatusText.Text = "Sending test email via local SvcPilot.Service.exe...";
        try
        {
            var args = $"--test-email --config \"{_automation.ConfigFilePath}\" --service-name \"{_automation.ServiceName}\"";
            var (code, output) = await VmServiceController.RunServiceCliAsync(_automation.ServiceExePath, args);
            WizardEmailStatusText.Text = code == 0
                ? $"✓ {output.Trim()}"
                : $"✗ {output.Trim()}";
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void OnWizardImportServersClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy) return;
        var dlg = new OpenFileDialog
        {
            Title = "Import Server List (CSV or JSON)",
            Filter = "Server Lists (*.json;*.csv)|*.json;*.csv|JSON (*.json)|*.json|CSV (*.csv)|*.csv"
        };

        if (dlg.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            var imported = ServerInventoryStore.ImportFromFile(dlg.FileName);
            if (imported.Count == 0)
            {
                MessageBox.Show(this, "No valid servers were found in that file.", "Import Servers", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            var store = new AutomationConfigStore(_automation.ConfigFilePath);
            store.TryLoad(out var cfg, out _);
            new ServerInventoryStore(cfg.ServerInventoryPath).Save(imported);
            _automation.LoadConfigAndStatus();
            WizardServersCountText.Text = _automation.SyncedServersSummary;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Could not import servers:\n\n{ex.Message}", "Import Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnWizardSyncServersClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy) return;
        _automation.SyncServersFromDesktopProfile();
        WizardServersCountText.Text = _automation.SyncedServersSummary;
    }

    private async void OnWizardPreflightClick(object sender, RoutedEventArgs e)
    {
        if (_isBusy) return;
        if (!ApplyCurrentInputsToViewModelAndSave(saveVaultSecrets: true)) return;

        if (!_automation.HasServiceExe)
        {
            WizardPreflightStatusText.Text = "SvcPilot.Service.exe not found.";
            return;
        }

        SetBusy(true);
        WizardOutputBorder.Visibility = Visibility.Visible;
        WizardPreflightStatusText.Text = "Running read-only AD, WMI, SQL WMI & lockout audit...";
        var sb = new StringBuilder();
        WizardPreflightOutputBox.Text = "Starting read-only preflight check...\n";

        try
        {
            var args = $"--preflight-check --config \"{_automation.ConfigFilePath}\" --service-name \"{_automation.ServiceName}\"";
            var (code, _) = await VmServiceController.RunServiceCliAsync(
                _automation.ServiceExePath,
                args,
                line =>
                {
                    lock (sb) { sb.AppendLine(line); }
                    var text = sb.ToString();
                    Dispatcher.BeginInvoke(() =>
                    {
                        WizardPreflightOutputBox.Text = text;
                        WizardPreflightOutputBox.ScrollToEnd();
                    });
                });

            WizardPreflightStatusText.Text = code == 0
                ? "✓ Preflight PASSED (0 failures)!"
                : $"⚠ Preflight reported issues (exit {code}) — review output below.";
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void SetBusy(bool busy)
    {
        _isBusy = busy;
        BackButton.IsEnabled = !busy && _currentStep > 1;
        NextButton.IsEnabled = !busy;
        WizardTestEmailButton.IsEnabled = !busy;
        WizardPreflightButton.IsEnabled = !busy;
    }

    private void UpdateStepVisuals()
    {
        StepPanel1.Visibility = _currentStep == 1 ? Visibility.Visible : Visibility.Collapsed;
        StepPanel2.Visibility = _currentStep == 2 ? Visibility.Visible : Visibility.Collapsed;
        StepPanel3.Visibility = _currentStep == 3 ? Visibility.Visible : Visibility.Collapsed;
        StepPanel4.Visibility = _currentStep == 4 ? Visibility.Visible : Visibility.Collapsed;

        ApplyBadgeStyle(StepBadge1, StepLabel1, 1);
        ApplyBadgeStyle(StepBadge2, StepLabel2, 2);
        ApplyBadgeStyle(StepBadge3, StepLabel3, 3);
        ApplyBadgeStyle(StepBadge4, StepLabel4, 4);

        BackButton.IsEnabled = !_isBusy && _currentStep > 1;
        NextButton.Content = _currentStep == 4 ? "Finish & Save" : "Next →";
    }

    private void ApplyBadgeStyle(System.Windows.Controls.Border badge, System.Windows.Controls.TextBlock label, int stepNum)
    {
        if (stepNum == _currentStep)
        {
            badge.Background = ActiveBg;
            badge.BorderBrush = ActiveBorder;
            label.Foreground = ActiveFg;
        }
        else if (stepNum < _currentStep)
        {
            badge.Background = DoneBg;
            badge.BorderBrush = DoneBorder;
            label.Foreground = DoneFg;
        }
        else
        {
            badge.Background = IdleBg;
            badge.BorderBrush = IdleBorder;
            label.Foreground = IdleFg;
        }
    }
}
