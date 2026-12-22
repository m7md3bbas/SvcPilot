using System.Windows;

namespace SvcPilot.App.Views;

public partial class ConnectAsDialog : Window
{
    public string ResultUsername { get; private set; } = string.Empty;
    public char[] ResultPasswordChars { get; private set; } = Array.Empty<char>();
    public bool RememberMe { get; private set; }
    public bool ClearedToWindowsLogin { get; private set; }

    public ConnectAsDialog(
        string? suggestedUsername,
        bool hasActiveCredentials,
        bool isCurrentlyRemembered = false,
        string? targetServerLabel = null)
    {
        InitializeComponent();

        if (!string.IsNullOrWhiteSpace(targetServerLabel))
        {
            Title = $"Server Login — {targetServerLabel}";
            DialogHeadingText.Text = $"Login for {targetServerLabel}";
            DialogSubtitleText.Text =
                "Overrides the profile default Connect As login for this server only (ideal for cross-domain or local admin servers).";
            ClearButton.Content = "Use Profile Default";
            ClearButton.ToolTip = "Remove this server's override (and any saved DPAPI entry) and inherit the profile default login";
        }

        if (!string.IsNullOrWhiteSpace(suggestedUsername))
        {
            UsernameBox.Text = suggestedUsername.Trim();
        }

        RememberMeCheck.IsChecked = isCurrentlyRemembered;
        ClearButton.Visibility = (hasActiveCredentials || isCurrentlyRemembered)
            ? Visibility.Visible
            : Visibility.Collapsed;

        Loaded += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(UsernameBox.Text))
            {
                UsernameBox.Focus();
            }
            else
            {
                PasswordInputBox.Focus();
            }
        };

        Closed += (_, _) => PasswordInputBox.Clear();
    }

    private void OnApplyClick(object sender, RoutedEventArgs e)
    {
        var user = UsernameBox.Text.Trim();
        var pwd = PasswordInputBox.Password;

        if (string.IsNullOrWhiteSpace(user))
        {
            MessageBox.Show(
                this,
                "Please enter a domain username (e.g., DOMAIN\\username).",
                "Username Required",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            UsernameBox.Focus();
            return;
        }

        if (string.IsNullOrEmpty(pwd))
        {
            MessageBox.Show(
                this,
                "Please enter the password for the remote account.",
                "Password Required",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            PasswordInputBox.Focus();
            return;
        }

        ResultUsername = user;
        ResultPasswordChars = pwd.ToCharArray();
        RememberMe = RememberMeCheck.IsChecked == true;
        PasswordInputBox.Clear();
        DialogResult = true;
    }

    private void OnClearClick(object sender, RoutedEventArgs e)
    {
        ClearedToWindowsLogin = true;
        PasswordInputBox.Clear();
        DialogResult = true;
    }
}
