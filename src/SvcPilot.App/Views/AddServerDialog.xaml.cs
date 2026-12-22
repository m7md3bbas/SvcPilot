using System.Windows;
using SvcPilot.Core.Models;

namespace SvcPilot.App.Views;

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

        var wave = WaveCombo.SelectedItem is System.Windows.Controls.ComboBoxItem { Tag: string tag } &&
                   int.TryParse(tag, out var parsedWave)
            ? TargetServer.NormalizeWave(parsedWave)
            : TargetServer.MinWave;

        CreatedServer = new TargetServer
        {
            Hostname = host,
            DisplayName = DisplayNameBox.Text.Trim(),
            EnvironmentTag = string.IsNullOrWhiteSpace(EnvCombo.Text) ? "Production" : EnvCombo.Text.Trim(),
            ExecutionWave = wave,
            Enabled = true
        };

        DialogResult = true;
    }
}
