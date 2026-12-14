using System.Windows;
using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.App.Views;

public partial class AddServerDialog : Window
{
    public TargetServer? CreatedServer { get; private set; }

    public AddServerDialog()
    {
        InitializeComponent();
        Loaded += (_, _) => HostnameBox.Focus();
    }

    private void OnAddClick(object sender, RoutedEventArgs e)
    {
        var host = HostnameBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(host))
        {
            MessageBox.Show(
                "Please enter a server hostname or FQDN.",
                "Validation",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            HostnameBox.Focus();
            return;
        }

        CreatedServer = new TargetServer
        {
            Hostname = host,
            DisplayName = DisplayNameBox.Text.Trim(),
            EnvironmentTag = string.IsNullOrWhiteSpace(EnvCombo.Text) ? "Production" : EnvCombo.Text.Trim(),
            Enabled = true
        };

        DialogResult = true;
    }
}
