using System.Text;

namespace SvcPilot.Core.Services;

/// <summary>
/// Writes files durably and atomically via a temporary sibling file, explicit OS disk flush
/// (<see cref="FileStream.Flush(bool)"/>), and atomic replace/rename so a sudden power cut
/// or process crash never leaves a zero-byte or truncated JSON/CSV/DPAPI file on disk.
/// </summary>
public static class AtomicFileWriter
{
    public static void WriteAllText(
        string path,
        string content,
        Encoding? encoding = null,
        bool keepBackup = false)
    {
        var enc = encoding ?? new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var preamble = enc.GetPreamble();
        var body = enc.GetBytes(content);
        if (preamble.Length == 0)
        {
            WriteAllBytes(path, body, keepBackup);
            return;
        }

        var combined = new byte[preamble.Length + body.Length];
        Buffer.BlockCopy(preamble, 0, combined, 0, preamble.Length);
        Buffer.BlockCopy(body, 0, combined, preamble.Length, body.Length);
        WriteAllBytes(path, combined, keepBackup);
    }

    public static void WriteAllBytes(string path, byte[] bytes, bool keepBackup = false)
    {
        EnsureDirectory(path);
        var tempPath = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            if (keepBackup && File.Exists(path))
            {
                var backupPath = path + ".bak";
                File.Replace(tempPath, path, backupPath, ignoreMetadataErrors: true);
            }
            else
            {
                File.Move(tempPath, path, overwrite: true);
            }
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
