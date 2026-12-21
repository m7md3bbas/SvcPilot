using System.Windows;

namespace SvcPilot.App.Views;

public partial class NewProfileDialog : Window
{
    public string ProfileName { get; private set; } = string.Empty;
    public string ProfileDescription { get; private set; } = string.Empty;

    public NewProfileDialog()
    {
        InitializeComponent();
        Loaded += (_, _) => NameBox.Focus();
    }

    private void OnCreateClick(object sender, RoutedEventArgs e)
    {
        var name = NameBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(name))
        {
            MessageBox.Show(
                this,
                "Please enter a profile name (e.g., VPN Site).",
                "Profile Name Required",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            NameBox.Focus();
            return;
        }

        ProfileName = name;
        ProfileDescription = DescriptionBox.Text.Trim();
        DialogResult = true;
    }
}
