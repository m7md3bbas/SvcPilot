using System.Windows;

namespace SvcPilot.App.Views;

public partial class VaultSecretDialog : Window
{
    public string ResultUsername { get; private set; } = string.Empty;
    public char[] ResultPasswordChars { get; private set; } = Array.Empty<char>();
    public bool RemovedSecret { get; private set; }

    public VaultSecretDialog(
        string title,
        string heading,
        string usernameLabel,
        string? suggestedUsername,
        bool hasExistingSecret)
    {
        InitializeComponent();
        Title = title;
        HeadingText.Text = heading;
        UsernameLabelText.Text = usernameLabel;
        UsernameBox.Text = suggestedUsername?.Trim() ?? string.Empty;
        RemoveButton.Visibility = hasExistingSecret ? Visibility.Visible : Visibility.Collapsed;

        Loaded += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(UsernameBox.Text))
            {
                UsernameBox.Focus();
            }
            else
            {
                // Auto-focus password box when username is already pre-filled so password is never typed into username!
                PasswordInputBox.Focus();
            }
        };
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        var user = UsernameBox.Text.Trim();
        var pwd = PasswordInputBox.Password;

        if (string.IsNullOrWhiteSpace(user))
        {
            MessageBox.Show(this, "Enter the account or username first.", Title, MessageBoxButton.OK, MessageBoxImage.Warning);
            UsernameBox.Focus();
            return;
        }

        if (string.IsNullOrEmpty(pwd))
        {
            MessageBox.Show(this, "Enter the password.", Title, MessageBoxButton.OK, MessageBoxImage.Warning);
            PasswordInputBox.Focus();
            return;
        }

        ResultUsername = user;
        ResultPasswordChars = pwd.ToCharArray();
        PasswordInputBox.Clear();
        DialogResult = true;
    }

    private void OnRemoveClick(object sender, RoutedEventArgs e)
    {
        var confirm = MessageBox.Show(
            this,
            "Remove this saved credential from vault.dpapi?",
            Title,
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        PasswordInputBox.Clear();
        RemovedSecret = true;
        DialogResult = true;
    }
}
