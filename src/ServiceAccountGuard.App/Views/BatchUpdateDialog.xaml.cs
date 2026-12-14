using System.Windows;
using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.App.Views;

public partial class BatchUpdateDialog : Window
{
    private readonly IReadOnlyList<ServiceItem> _selectedServices;
    private readonly bool _isDemoMode;

    public BatchUpdateRequest? BuiltRequest { get; private set; }

    public BatchUpdateDialog(
        IReadOnlyList<ServiceItem> selectedServices,
        bool isDemoMode,
        bool defaultDryRun = false)
    {
        InitializeComponent();
        _selectedServices = selectedServices;
        _isDemoMode = isDemoMode;

        var serverCount = selectedServices
            .Select(s => s.ServerName)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Count();
        var sqlCount = selectedServices.Count(s => s.Kind == ServiceKind.SqlServerService);
        var winCount = selectedServices.Count - sqlCount;
        var gmsaCount = selectedServices.Count(s => s.IsGmsaAccount);

        ScopeSummaryText.Text =
            $"Selected: {selectedServices.Count} service(s) across {serverCount} server(s)";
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
            ? "DEMO MODE active: No real Windows or SQL servers will be modified. (Tip: use any 4+ char password; type 'wrongpass' to test AD rejection.)"
            : "LIVE MODE active: Changes will be applied to the selected servers using your current Windows credentials.";

        DryRunCheck.IsChecked = defaultDryRun;
        UpdateButtonLabel();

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

        Closed += (_, _) =>
        {
            NewPasswordBox.Clear();
            ConfirmPasswordBox.Clear();
        };
    }

    private void OnDryRunChanged(object sender, RoutedEventArgs e) => UpdateButtonLabel();

    private void UpdateButtonLabel()
    {
        var isDryRun = DryRunCheck.IsChecked == true;
        ExecuteButton.Content = isDryRun ? "Run Dry-Run Preview" : "Apply Batch Update";
        NewPasswordBox.IsEnabled = !isDryRun;
        ConfirmPasswordBox.IsEnabled = !isDryRun;
    }

    private void OnExecuteClick(object sender, RoutedEventArgs e)
    {
        var isDryRun = DryRunCheck.IsChecked == true;
        char[] passwordChars = Array.Empty<char>();

        if (!isDryRun)
        {
            var pwd = NewPasswordBox.Password;
            var confirm = ConfirmPasswordBox.Password;

            if (string.IsNullOrEmpty(pwd))
            {
                MessageBox.Show(
                    "Please enter the new password (or enable Dry-Run preview).",
                    "Password Required",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                NewPasswordBox.Focus();
                return;
            }

            if (!string.Equals(pwd, confirm, StringComparison.Ordinal))
            {
                MessageBox.Show(
                    "Password and confirmation do not match.",
                    "Password Mismatch",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                ConfirmPasswordBox.Focus();
                return;
            }

            if (!_isDemoMode)
            {
                var confirmLive = MessageBox.Show(
                    $"You are about to update credentials for {_selectedServices.Count} service(s) in LIVE MODE.\n\n" +
                    $"AD Pre-Validation: {(ValidateAdCheck.IsChecked == true ? "Enabled" : "Disabled")}\n" +
                    $"Restart Services: {(RestartCheck.IsChecked == true ? "Yes (dependency-aware)" : "No")}\n" +
                    $"Canary Mode: {(CanaryCheck.IsChecked == true ? "First server only" : "All selected servers")}\n\n" +
                    "Proceed?",
                    "Confirm Live Batch Update",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question);

                if (confirmLive != MessageBoxResult.Yes)
                {
                    return;
                }
            }

            passwordChars = pwd.ToCharArray();
        }

        BuiltRequest = new BatchUpdateRequest
        {
            SelectedServices = _selectedServices,
            TargetAccountOverride = string.IsNullOrWhiteSpace(AccountOverrideBox.Text)
                ? null
                : AccountOverrideBox.Text.Trim(),
            PasswordChars = passwordChars,
            ValidateWithAdFirst = ValidateAdCheck.IsChecked == true,
            DryRun = isDryRun,
            RestartAffectedServices = RestartCheck.IsChecked == true,
            CanaryFirstServerOnly = CanaryCheck.IsChecked == true
        };

        NewPasswordBox.Clear();
        ConfirmPasswordBox.Clear();
        DialogResult = true;
    }
}
