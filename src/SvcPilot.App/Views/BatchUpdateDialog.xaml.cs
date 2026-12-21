using System.Windows;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.App.Views;

public partial class BatchUpdateDialog : Window
{
    private readonly IReadOnlyList<ServiceItem> _selectedServices;
    private readonly bool _isDemoMode;
    private readonly RemoteCredentialSession? _remoteSession;
    private readonly int _serverCount;

    public BatchUpdateRequest? BuiltRequest { get; private set; }

    public BatchUpdateDialog(
        IReadOnlyList<ServiceItem> selectedServices,
        bool isDemoMode,
        bool defaultDryRun = false,
        RemoteCredentialSession? remoteSession = null)
    {
        InitializeComponent();
        _selectedServices = selectedServices;
        _isDemoMode = isDemoMode;
        _remoteSession = remoteSession;

        _serverCount = selectedServices
            .Select(s => s.ServerName)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Count();
        var sqlCount = selectedServices.Count(s => s.Kind == ServiceKind.SqlServerService);
        var winCount = selectedServices.Count - sqlCount;
        var gmsaCount = selectedServices.Count(s => s.IsGmsaAccount);

        ScopeSummaryText.Text =
            $"Selected: {selectedServices.Count} service(s) across {_serverCount} server(s)";
        ScopeDetailText.Text =
            $"• {sqlCount} SQL Server service(s) -> updated via SQL Server WMI (SetServiceAccount)\n" +
            $"• {winCount} Windows service(s) -> updated via Windows WMI (Win32_Service.Change)";

        if (gmsaCount > 0)
        {
            GmsaWarningText.Text =
                $"Note: {gmsaCount} selected service(s) already use a gMSA ($) and will be skipped automatically.";
            GmsaWarningText.Visibility = Visibility.Visible;
        }

        ModeHintText.Text = isDemoMode
            ? "DEMO MODE active: No real Active Directory or servers will be modified. (Tip: use any 6+ char new password; try 'wrongold' as current password to test abort.)"
            : remoteSession?.HasCredentials == true
                ? $"LIVE MODE active: Authenticating remote servers as '{remoteSession.Username}' (Local Machine uses your Windows login)."
                : "LIVE MODE active: Changes will be applied using your current Windows credentials.";

        DryRunCheck.IsChecked = defaultDryRun;
        UpdateUiState();

        Loaded += (_, _) =>
        {
            if (defaultDryRun)
            {
                ExecuteButton.Focus();
            }
            else
            {
                NewPasswordBox.Focus();
            }
        };

        Closed += (_, _) => ClearAllPasswordBoxes();
    }

    private void OnOptionChanged(object sender, RoutedEventArgs e) => UpdateUiState();

    private void OnChangeAdPasswordChanged(object sender, RoutedEventArgs e)
    {
        UpdateUiState();
        if (ChangeAdPasswordCheck.IsChecked == true && DryRunCheck.IsChecked != true)
        {
            CurrentPasswordBox.Focus();
        }
    }

    private void UpdateUiState()
    {
        var isDryRun = DryRunCheck.IsChecked == true;
        var changeAd = ChangeAdPasswordCheck.IsChecked == true;

        CurrentPasswordPanel.Visibility = changeAd ? Visibility.Visible : Visibility.Collapsed;
        CurrentPasswordBox.IsEnabled = !isDryRun;
        NewPasswordBox.IsEnabled = !isDryRun;
        ConfirmPasswordBox.IsEnabled = !isDryRun;

        if (changeAd)
        {
            ValidateAdCheck.IsChecked = true;
            ValidateAdCheck.IsEnabled = false;
            CanaryCheck.IsChecked = false;
            CanaryCheck.IsEnabled = false;
            CanaryCheck.ToolTip = "Disabled when changing the AD password so all selected servers receive the new password together.";
        }
        else
        {
            ValidateAdCheck.IsEnabled = true;
            CanaryCheck.IsEnabled = true;
            CanaryCheck.ToolTip = null;
        }

        ExecuteButton.Content = isDryRun
            ? "Run Dry-Run Preview"
            : changeAd
                ? "Change AD & Update Services"
                : "Apply Batch Update";
    }

    private void OnExecuteClick(object sender, RoutedEventArgs e)
    {
        var isDryRun = DryRunCheck.IsChecked == true;
        var changeAd = ChangeAdPasswordCheck.IsChecked == true;
        var accountOverride = string.IsNullOrWhiteSpace(AccountOverrideBox.Text)
            ? null
            : AccountOverrideBox.Text.Trim();

        // Guard: 1-step AD rotation requires all non-gMSA selected services to belong to one AD account
        if (changeAd)
        {
            if (!string.IsNullOrWhiteSpace(accountOverride) && AccountMatcher.IsGmsaAccount(accountOverride))
            {
                MessageBox.Show(
                    this,
                    $"'{accountOverride}' is a gMSA account managed automatically by Active Directory and cannot be rotated manually.",
                    "gMSA Account Cannot Be Rotated",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            var distinctAccounts = new List<string>();
            foreach (var svc in _selectedServices)
            {
                var acct = string.IsNullOrWhiteSpace(accountOverride) ? svc.AccountName : accountOverride;
                if (!string.IsNullOrWhiteSpace(acct) &&
                    !AccountMatcher.IsGmsaAccount(acct) &&
                    !distinctAccounts.Any(a => AccountMatcher.Matches(a, acct)))
                {
                    distinctAccounts.Add(acct);
                }
            }

            if (distinctAccounts.Count != 1)
            {
                var msg = distinctAccounts.Count == 0
                    ? "All selected services use AD-managed gMSA accounts — there is no regular AD service account to rotate."
                    : $"When changing the Active Directory password, all selected services must belong to a single account.\n\nDetected accounts: {string.Join(", ", distinctAccounts)}";

                MessageBox.Show(
                    this,
                    msg,
                    "Single Account Required",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }
        }

        char[] currentPasswordChars = Array.Empty<char>();
        char[] passwordChars = Array.Empty<char>();

        if (!isDryRun)
        {
            var currentPwd = CurrentPasswordBox.Password;
            var newPwd = NewPasswordBox.Password;
            var confirm = ConfirmPasswordBox.Password;

            if (changeAd && string.IsNullOrEmpty(currentPwd))
            {
                MessageBox.Show(
                    this,
                    "Please enter the current (old) password to change the Active Directory password.",
                    "Current Password Required",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                CurrentPasswordBox.Focus();
                return;
            }

            if (string.IsNullOrEmpty(newPwd))
            {
                MessageBox.Show(
                    this,
                    "Please enter the new password (or enable Dry-Run preview).",
                    "Password Required",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                NewPasswordBox.Focus();
                return;
            }

            if (changeAd && string.Equals(currentPwd, newPwd, StringComparison.Ordinal))
            {
                MessageBox.Show(
                    this,
                    "The new password must be different from the current (old) password.",
                    "Password Unchanged",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                NewPasswordBox.Focus();
                return;
            }

            if (!string.Equals(newPwd, confirm, StringComparison.Ordinal))
            {
                MessageBox.Show(
                    this,
                    "New password and confirmation do not match.",
                    "Password Mismatch",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                ConfirmPasswordBox.Focus();
                return;
            }

            if (!_isDemoMode)
            {
                var targetAcct = string.IsNullOrWhiteSpace(accountOverride)
                    ? _selectedServices[0].AccountName
                    : accountOverride;

                var confirmMessage = changeAd
                    ? $"You are about to run a 1-STEP LIVE ROTATION:\n\n" +
                      $"1. Verify current password + confirm all {_serverCount} server(s) are online\n" +
                      $"2. Change Active Directory password for '{targetAcct}'\n" +
                      $"3. Update {_selectedServices.Count} service(s) across {_serverCount} server(s)\n" +
                      $"Restart Services: {(RestartCheck.IsChecked == true ? "Yes (dependency-aware)" : "No")}\n\n" +
                      "Proceed?"
                    : $"You are about to update credentials for {_selectedServices.Count} service(s) across {_serverCount} server(s) in LIVE MODE.\n\n" +
                      $"AD Pre-Validation: {(ValidateAdCheck.IsChecked == true ? "Enabled" : "Disabled")}\n" +
                      $"Restart Services: {(RestartCheck.IsChecked == true ? "Yes (dependency-aware)" : "No")}\n" +
                      $"Canary Mode: {(CanaryCheck.IsChecked == true ? "First server only" : "All selected servers")}\n\n" +
                      "Proceed?";

                var confirmLive = MessageBox.Show(
                    this,
                    confirmMessage,
                    changeAd ? "Confirm Live AD Rotation + Batch Update" : "Confirm Live Batch Update",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question);

                if (confirmLive != MessageBoxResult.Yes)
                {
                    return;
                }
            }

            currentPasswordChars = changeAd ? currentPwd.ToCharArray() : Array.Empty<char>();
            passwordChars = newPwd.ToCharArray();
        }

        BuiltRequest = new BatchUpdateRequest
        {
            SelectedServices = _selectedServices,
            TargetAccountOverride = accountOverride,
            CurrentPasswordChars = currentPasswordChars,
            PasswordChars = passwordChars,
            RemoteSession = _remoteSession,
            ChangeAdPasswordFirst = changeAd,
            ValidateWithAdFirst = ValidateAdCheck.IsChecked == true,
            DryRun = isDryRun,
            RestartAffectedServices = RestartCheck.IsChecked == true,
            CanaryFirstServerOnly = CanaryCheck.IsChecked == true
        };

        ClearAllPasswordBoxes();
        DialogResult = true;
    }

    private void ClearAllPasswordBoxes()
    {
        CurrentPasswordBox.Clear();
        NewPasswordBox.Clear();
        ConfirmPasswordBox.Clear();
    }
}
