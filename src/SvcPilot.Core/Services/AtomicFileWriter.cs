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

    /// <summary>
    /// Streams text directly into an atomic temporary sibling file with O(1) memory overhead
    /// (avoiding full-file intermediate string + byte[] copies) before flushing to disk and renaming.
    /// </summary>
    public static void WriteStream(
        string path,
        Action<StreamWriter> writeAction,
        Encoding? encoding = null,
        bool keepBackup = false)
    {
        EnsureDirectory(path);
        var enc = encoding ?? new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        var tempPath = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, bufferSize: 16384))
            using (var writer = new StreamWriter(fs, enc, bufferSize: 16384, leaveOpen: true))
            {
                writeAction(writer);
                writer.Flush();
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
