using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Threading;
using SvcPilot.Core.Services;

namespace SvcPilot.App.Services;

/// <summary>
/// Copies sensitive passwords to the Windows clipboard and automatically clears the clipboard
/// after a short TTL (default 45s) or on application exit, ONLY if the clipboard still holds
/// the exact text copied by SvcPilot (verified via SHA-256 without retaining plaintext).
/// </summary>
public static class SecureClipboardService
{
    public static readonly TimeSpan DefaultClearDelay = TimeSpan.FromSeconds(45);

    private static readonly object Sync = new();
    private static byte[]? _copiedTextSha256;
    private static DispatcherTimer? _clearTimer;

    public static bool CopyWithAutoClear(string secretText, TimeSpan? clearDelay = null)
    {
        if (string.IsNullOrEmpty(secretText))
        {
            return false;
        }

        var copied = TrySetClipboardText(secretText);
        if (!copied)
        {
            return false;
        }

        var hash = ComputeSha256(secretText);
        var delay = clearDelay ?? DefaultClearDelay;

        lock (Sync)
        {
            ZeroHashLocked();
            _copiedTextSha256 = hash;
        }

        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is not null)
        {
            dispatcher.Invoke(() =>
            {
                if (_clearTimer is null)
                {
                    _clearTimer = new DispatcherTimer(DispatcherPriority.Background, dispatcher);
                    _clearTimer.Tick += (_, _) => ClearIfUnchanged();
                }

                _clearTimer.Stop();
                _clearTimer.Interval = delay;
                _clearTimer.Start();
            });
        }

        return true;
    }

    public static void ClearIfUnchanged()
    {
        byte[]? expectedHash;
        lock (Sync)
        {
            expectedHash = _copiedTextSha256;
            _copiedTextSha256 = null;
        }

        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is not null && !dispatcher.HasShutdownFinished)
        {
            try
            {
                dispatcher.Invoke(() =>
                {
                    _clearTimer?.Stop();
                    if (expectedHash is not null)
                    {
                        ClearClipboardIfHashMatches(expectedHash);
                    }
                });
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(SecureClipboardService), "Could not run clipboard auto-clear on UI dispatcher", ex);
            }
            finally
            {
                if (expectedHash is not null)
                {
                    CryptographicOperations.ZeroMemory(expectedHash);
                }
            }
        }
        else if (expectedHash is not null)
        {
            CryptographicOperations.ZeroMemory(expectedHash);
        }
    }

    private static void ClearClipboardIfHashMatches(byte[] expectedHash)
    {
        try
        {
            if (!Clipboard.ContainsText())
            {
                return;
            }

            var current = Clipboard.GetText();
            if (string.IsNullOrEmpty(current))
            {
                return;
            }

            var currentHash = ComputeSha256(current);
            try
            {
                if (CryptographicOperations.FixedTimeEquals(currentHash, expectedHash))
                {
                    Clipboard.Clear();
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(currentHash);
            }
        }
        catch (ExternalException ex)
        {
            AppDiagnostics.Warn(nameof(SecureClipboardService), "Clipboard was busy during scheduled auto-clear", ex);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(SecureClipboardService), "Unexpected error during clipboard auto-clear", ex);
        }
    }

    private static bool TrySetClipboardText(string text)
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                Clipboard.SetText(text);
                return true;
            }
            catch (ExternalException) when (attempt < 2)
            {
                Thread.Sleep(40);
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(SecureClipboardService), "Failed to copy password to clipboard", ex);
                return false;
            }
        }

        return false;
    }

    private static byte[] ComputeSha256(string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        try
        {
            return SHA256.HashData(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static void ZeroHashLocked()
    {
        if (_copiedTextSha256 is not null)
        {
            CryptographicOperations.ZeroMemory(_copiedTextSha256);
            _copiedTextSha256 = null;
        }
    }
}
