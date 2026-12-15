using System.Runtime.Versioning;
using Microsoft.Win32;

namespace SvcPilot.Core.Services;

/// <summary>
/// Manages per-user Windows Startup registration (HKCU\...\Run) so the dashboard
/// can automatically scan servers at login and alert on stopped Automatic services.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class StartupRegistrationService
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string AppValueName = "SvcPilot";
    private const string LegacyAppValueName = "ServiceAccountGuard";

    public bool IsEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            var existing = key?.GetValue(AppValueName) as string;
            return !string.IsNullOrWhiteSpace(existing);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(StartupRegistrationService), "Could not read HKCU Run registry key", ex);
            return false;
        }
    }

    public void SetEnabled(bool enabled, string? executablePath = null)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true)
            ?? Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true);

        // Clean up legacy registry value name when updating SvcPilot startup registration
        key.DeleteValue(LegacyAppValueName, throwOnMissingValue: false);

        if (enabled)
        {
            var exe = executablePath ?? Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exe))
            {
                throw new InvalidOperationException("Unable to determine executable path for Windows Startup registration.");
            }

            key.SetValue(AppValueName, $"\"{exe}\" --startup", RegistryValueKind.String);
        }
        else
        {
            key.DeleteValue(AppValueName, throwOnMissingValue: false);
        }
    }
}
