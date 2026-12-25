using System.Windows;
using System.Windows.Media;
using SvcPilot.App.Services;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.App.Views;

public partial class BatchUpdateDialog : Window
{
    private readonly IReadOnlyList<ServiceItem> _selectedServices;
    private readonly bool _isDemoMode;
    private readonly RemoteCredentialSession? _remoteSession;
    private readonly int _serverCount;
    private readonly bool _canSendEmailReport;
    private bool _isPasswordRevealed;
    private bool _syncingPasswordInput;

    private static readonly SolidColorBrush WeakBrush = CreateFrozenBrush("#DC2626");
    private static readonly SolidColorBrush FairBrush = CreateFrozenBrush("#D97706");
    private static readonly SolidColorBrush GoodBrush = CreateFrozenBrush("#2563EB");
    private static readonly SolidColorBrush StrongBrush = CreateFrozenBrush("#15803D");

    public BatchUpdateRequest? BuiltRequest { get; private set; }
    public bool SendEmailReport { get; private set; }

    public BatchUpdateDialog(
        IReadOnlyList<ServiceItem> selectedServices,
        bool isDemoMode,
        bool defaultDryRun = false,
        RemoteCredentialSession? remoteSession = null,
        bool canSendEmailReport = false,
        string? emailReportSummary = null)
    {
        InitializeComponent();
        _selectedServices = selectedServices;
        _isDemoMode = isDemoMode;
        _remoteSession = remoteSession;
        _canSendEmailReport = canSendEmailReport && !isDemoMode;

        _serverCount = selectedServices
            .Select(s => s.ServerName)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Count();
        var sqlCount = selectedServices.Count(s => s.Kind == ServiceKind.SqlServerService);
        var winCount = selectedServices.Count - sqlCount;
        var gmsaCount = selectedServices.Count(s => s.IsGmsaAccount);

        var waveGroups = selectedServices
            .GroupBy(s => TargetServer.NormalizeWave(s.ServerExecutionWave))
            .OrderBy(g => g.Key)
            .Select(g => $"Wave {g.Key} ({g.Select(s => s.ServerName).Distinct(StringComparer.OrdinalIgnoreCase).Count()} srv)")
            .ToList();

        ScopeSummaryText.Text =
            $"Selected: {selectedServices.Count} service(s) across {_serverCount} server(s)";
        ScopeDetailText.Text =
            $"• {sqlCount} SQL Server service(s) -> updated via SQL Server WMI (SetServiceAccount)\n" +
            $"• {winCount} Windows service(s) -> updated via Windows WMI (Win32_Service.Change)" +
            (waveGroups.Count > 1 ? $"\n• Execution order: {string.Join(" → ", waveGroups)}" : string.Empty);

        if (gmsaCount > 0)
        {
            GmsaWarningText.Text =
                $"Note: {gmsaCount} selected service(s) already use a gMSA ($) and will be skipped automatically.";
            GmsaWarningText.Visibility = Visibility.Visible;
        }

        var selectedOverrideCount = remoteSession is null
            ? 0
            : selectedServices
                .Select(s => s.ServerName)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count(h => remoteSession.HasServerOverride(h));
        var overrideSuffix = selectedOverrideCount > 0
            ? $" (+ {selectedOverrideCount} server-specific login override(s))"
            : string.Empty;

        ModeHintText.Text = isDemoMode
            ? "DEMO MODE active: No real Active Directory or servers will be modified. (Tip: click Suggest Strong for 1-step AD rotation, or try 'wrongold' as current password to test abort.)"
            : remoteSession?.HasCredentials == true
                ? $"LIVE MODE active: Authenticating remote servers as '{remoteSession.Username}'{overrideSuffix} (Local Machine uses your Windows login)."
                : $"LIVE MODE active: Changes will be applied using your current Windows credentials{overrideSuffix}.";

        if (_canSendEmailReport)
        {
            SendEmailReportCheck.Visibility = Visibility.Visible;
            SendEmailReportCheck.IsChecked = !defaultDryRun;
            if (!string.IsNullOrWhiteSpace(emailReportSummary))
            {
                SendEmailReportCheck.ToolTip = $"Relays the completion summary and audit CSV to {emailReportSummary} through SvcPilot.Service.exe.";
            }
        }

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
        UpdatePasswordStrengthUi(GetCurrentNewPassword());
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
        NewPasswordRevealBox.IsEnabled = !isDryRun;
        ConfirmPasswordBox.IsEnabled = !isDryRun;
        SuggestPasswordButton.IsEnabled = !isDryRun;
        ToggleRevealButton.IsEnabled = !isDryRun;
        CopyPasswordButton.IsEnabled = !isDryRun && GetCurrentNewPassword().Length > 0;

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

        if (_canSendEmailReport)
        {
            SendEmailReportCheck.IsEnabled = !isDryRun;
            if (isDryRun)
            {
                SendEmailReportCheck.IsChecked = false;
            }
        }

        ExecuteButton.Content = isDryRun
            ? "Run Dry-Run Preview"
            : changeAd
                ? "Change AD & Update Services"
                : "Apply Batch Update";
    }

    private void OnSuggestPasswordClick(object sender, RoutedEventArgs e)
    {
        var suggested = StrongPasswordGenerator.Generate();

        _syncingPasswordInput = true;
        try
        {
            NewPasswordBox.Password = suggested;
            NewPasswordRevealBox.Text = suggested;
            ConfirmPasswordBox.Password = suggested;
        }
        finally
        {
            _syncingPasswordInput = false;
        }

        SetPasswordRevealed(true);
        UpdatePasswordStrengthUi(suggested);
        GeneratorStatusText.Text =
            "Generated a 20-character AD & SQL-safe password (both fields filled). Click Copy and store it in your password vault — SvcPilot never saves passwords.";
        GeneratorStatusText.Visibility = Visibility.Visible;
        CopyPasswordButton.Focus();
    }

    private void OnCopyPasswordClick(object sender, RoutedEventArgs e)
    {
        var pwd = GetCurrentNewPassword();
        if (string.IsNullOrEmpty(pwd))
        {
            return;
        }

        if (SecureClipboardService.CopyWithAutoClear(pwd))
        {
            GeneratorStatusText.Text =
                "Copied to clipboard — will auto-clear in 45 seconds if unchanged. Save it in your vault before applying.";
            GeneratorStatusText.Visibility = Visibility.Visible;
        }
        else
        {
            GeneratorStatusText.Text =
                "Could not access Windows clipboard right now. Click Show and copy manually.";
            GeneratorStatusText.Visibility = Visibility.Visible;
        }
    }

    private void OnToggleRevealClick(object sender, RoutedEventArgs e)
    {
        SetPasswordRevealed(!_isPasswordRevealed);
    }

    private void OnNewPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (_syncingPasswordInput)
        {
            return;
        }

        var pwd = NewPasswordBox.Password;
        _syncingPasswordInput = true;
        try
        {
            NewPasswordRevealBox.Text = pwd;
        }
        finally
        {
            _syncingPasswordInput = false;
        }

        UpdatePasswordStrengthUi(pwd);
    }

    private void OnNewPasswordRevealTextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        if (_syncingPasswordInput)
        {
            return;
        }

        var pwd = NewPasswordRevealBox.Text;
        _syncingPasswordInput = true;
        try
        {
            NewPasswordBox.Password = pwd;
        }
        finally
        {
            _syncingPasswordInput = false;
        }

        UpdatePasswordStrengthUi(pwd);
    }

    private void SetPasswordRevealed(bool reveal)
    {
        _isPasswordRevealed = reveal;
        if (reveal)
        {
            _syncingPasswordInput = true;
            try
            {
                NewPasswordRevealBox.Text = NewPasswordBox.Password;
            }
            finally
            {
                _syncingPasswordInput = false;
            }

            NewPasswordBox.Visibility = Visibility.Collapsed;
            NewPasswordRevealBox.Visibility = Visibility.Visible;
            ToggleRevealButton.Content = "Hide";
        }
        else
        {
            _syncingPasswordInput = true;
            try
            {
                NewPasswordBox.Password = NewPasswordRevealBox.Text;
            }
            finally
            {
                _syncingPasswordInput = false;
            }

            NewPasswordRevealBox.Visibility = Visibility.Collapsed;
            NewPasswordBox.Visibility = Visibility.Visible;
            ToggleRevealButton.Content = "Show";
        }
    }

    private void UpdatePasswordStrengthUi(string password)
    {
        var isDryRun = DryRunCheck.IsChecked == true;
        CopyPasswordButton.IsEnabled = !isDryRun && password.Length > 0;

        if (string.IsNullOrEmpty(password))
        {
            PasswordStrengthPanel.Visibility = Visibility.Collapsed;
            PasswordStrengthHint.Visibility = Visibility.Collapsed;
            return;
        }

        var assessment = StrongPasswordGenerator.EvaluateStrength(password.AsSpan());
        var brush = assessment.Level switch
        {
            PasswordStrengthLevel.Weak => WeakBrush,
            PasswordStrengthLevel.Fair => FairBrush,
            PasswordStrengthLevel.Good => GoodBrush,
            PasswordStrengthLevel.Strong => StrongBrush,
            _ => WeakBrush
        };

        PasswordStrengthBar.Value = assessment.Score;
        PasswordStrengthBar.Foreground = brush;
        PasswordStrengthLabel.Text = assessment.Label;
        PasswordStrengthLabel.Foreground = brush;

        var requiresStrong = ChangeAdPasswordCheck.IsChecked == true;
        PasswordStrengthHint.Text = requiresStrong && assessment.Level != PasswordStrengthLevel.Strong
            ? $"Strong password required for AD rotation — {assessment.Hint} (or click Suggest Strong)."
            : assessment.Hint;
        PasswordStrengthPanel.Visibility = Visibility.Visible;
        PasswordStrengthHint.Visibility = Visibility.Visible;
    }

    private string GetCurrentNewPassword() =>
        _isPasswordRevealed ? NewPasswordRevealBox.Text : NewPasswordBox.Password;

    private void FocusNewPasswordInput()
    {
        if (_isPasswordRevealed)
        {
            NewPasswordRevealBox.Focus();
        }
        else
        {
            NewPasswordBox.Focus();
        }
    }

    private static SolidColorBrush CreateFrozenBrush(string hex)
    {
        var brush = (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
        brush.Freeze();
        return brush;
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
            var newPwd = GetCurrentNewPassword();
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

            var policyDecision = StrongPasswordGenerator.EvaluatePolicy(newPwd.AsSpan(), isChangingAdPassword: changeAd);
            if (policyDecision.Action == PasswordPolicyAction.Block)
            {
                MessageBox.Show(
                    this,
                    $"{policyDecision.Message}\n\nClick 'Suggest Strong' to generate a 20-character AD & SQL-safe password automatically.",
                    "Strong Password Required",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                FocusNewPasswordInput();
                return;
            }

            if (policyDecision.Action == PasswordPolicyAction.WarnAndConfirm)
            {
                var proceedNonStrong = MessageBox.Show(
                    this,
                    policyDecision.Message,
                    "Non-Strong Password Warning",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning,
                    MessageBoxResult.No);

                if (proceedNonStrong != MessageBoxResult.Yes)
                {
                    FocusNewPasswordInput();
                    return;
                }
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

        var resilience = ResilienceCheck.IsChecked == true
            ? (_isDemoMode
                ? new BatchResilienceOptions
                {
                    EnableWaveOrdering = true,
                    MaxTransientRetries = 2,
                    BaseRetryDelayMs = 250,
                    InterWaveStabilizationDelayMs = 500
                }
                : new BatchResilienceOptions())
            : BatchResilienceOptions.Disabled;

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
            CanaryFirstServerOnly = CanaryCheck.IsChecked == true,
            Resilience = resilience
        };

        SendEmailReport = _canSendEmailReport && !isDryRun && SendEmailReportCheck.IsChecked == true;
        ClearAllPasswordBoxes();
        DialogResult = true;
    }

    private void ClearAllPasswordBoxes()
    {
        _syncingPasswordInput = true;
        try
        {
            CurrentPasswordBox.Clear();
            NewPasswordBox.Clear();
            NewPasswordRevealBox.Clear();
            ConfirmPasswordBox.Clear();
        }
        finally
        {
            _syncingPasswordInput = false;
        }
    }
}
