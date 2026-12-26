using System.Text;

namespace SvcPilot.Core.Services;

/// <summary>
/// Lightweight, rotating structured diagnostic logger for production troubleshooting.
/// Never logs passwords or credential secrets.
/// </summary>
public static class AppDiagnostics
{
    private const long MaxLogBytes = 2 * 1024 * 1024;
    private static readonly object Sync = new();

    public static string LogFilePath { get; private set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SvcPilot",
        "Logs",
        "diagnostics.log");

    /// <summary>
    /// Overrides the diagnostics log directory (e.g., C:\ProgramData\SvcPilot\Logs when running
    /// as the LocalSystem Windows Service so IT admins can find logs easily).
    /// </summary>
    public static void ConfigureLogDirectory(string directory)
    {
        if (string.IsNullOrWhiteSpace(directory))
        {
            return;
        }

        lock (Sync)
        {
            LogFilePath = Path.Combine(directory.Trim(), "diagnostics.log");
        }
    }

    public static void Info(string component, string message) => Write("INFO", component, message, null);
    public static void Warn(string component, string message, Exception? ex = null) => Write("WARN", component, message, ex);
    public static void Error(string component, string message, Exception? ex = null) => Write("ERROR", component, message, ex);

    private static void Write(string level, string component, string message, Exception? ex)
    {
        try
        {
            lock (Sync)
            {
                var dir = Path.GetDirectoryName(LogFilePath);
                if (!string.IsNullOrWhiteSpace(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                if (File.Exists(LogFilePath) && new FileInfo(LogFilePath).Length > MaxLogBytes)
                {
                    var archive = LogFilePath + ".old";
                    File.Move(LogFilePath, archive, overwrite: true);
                }

                var line = new StringBuilder()
                    .Append(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff"))
                    .Append(" [").Append(level).Append("] ")
                    .Append('[').Append(component).Append("] ")
                    .Append(message);

                if (ex is not null)
                {
                    var detail = !string.IsNullOrWhiteSpace(ex.Message)
                        ? ex.Message.Trim()
                        : $"0x{unchecked((uint)ex.HResult):X8}";
                    line.Append(" | ").Append(ex.GetType().Name).Append(": ").Append(detail);
                }

                line.AppendLine();
                File.AppendAllText(LogFilePath, line.ToString(), Encoding.UTF8);
            }
        }
        catch
        {
            // Diagnostics must never crash the main application workflow
        }
    }
}
