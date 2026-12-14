using System.Windows;

namespace ServiceAccountGuard.App;

public partial class App : Application
{
    public static bool LaunchedAtWindowsStartup { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        LaunchedAtWindowsStartup = e.Args.Any(a =>
            a.Equals("--startup", StringComparison.OrdinalIgnoreCase));

        DispatcherUnhandledException += (_, args) =>
        {
            MessageBox.Show(
                $"An unexpected error occurred:\n\n{args.Exception.Message}",
                "ServiceAccountGuard",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            args.Handled = true;
        };

        var mainWindow = new MainWindow(LaunchedAtWindowsStartup);
        MainWindow = mainWindow;
        mainWindow.Show();
    }
}
