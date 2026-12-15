using System.Text;

namespace ServiceAccountGuard.Core.Services;

/// <summary>
/// Writes files atomically via a temporary sibling file + replace so a crash mid-write
/// never leaves a truncated or corrupted JSON/CSV/DPAPI file on disk.
/// </summary>
public static class AtomicFileWriter
{
    public static void WriteAllText(string path, string content, Encoding? encoding = null)
    {
        EnsureDirectory(path);
        var tempPath = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tempPath, content, encoding ?? new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tempPath, path, overwrite: true);
        }
        finally
        {
            TryDelete(tempPath);
        }
    }

    public static void WriteAllBytes(string path, byte[] bytes)
    {
        EnsureDirectory(path);
        var tempPath = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllBytes(tempPath, bytes);
            File.Move(tempPath, path, overwrite: true);
        }
        finally
        {
            TryDelete(tempPath);
        }
    }

    private static void EnsureDirectory(string path)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Best-effort cleanup of temp file
        }
    }
}
