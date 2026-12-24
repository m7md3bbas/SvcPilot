using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

/// <summary>
/// Result of inspecting the Authenticode signature on a staged installer.
/// </summary>
public sealed class InstallerSignatureResult
{
    public bool IsSigned { get; init; }
    public bool IsTrusted { get; init; }
    public string SignerSubject { get; init; } = string.Empty;
    public string ThumbprintSha1 { get; init; } = string.Empty;
    public string ThumbprintSha256 { get; init; } = string.Empty;
    public string Message { get; init; } = string.Empty;

    public static InstallerSignatureResult Unsigned(string message) => new() { Message = message };
}

/// <summary>
/// Offline Authenticode verification for staged installers. Uses WinVerifyTrust with revocation
/// checks disabled and cache-only URL retrieval so no network calls are made, then pins the signer
/// certificate against <see cref="UpdateCheckConfig.TrustedPublisherThumbprints"/>.
/// </summary>
public static class InstallerSignatureVerifier
{
    public static InstallerSignatureResult Inspect(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return InstallerSignatureResult.Unsigned($"File not found: '{filePath}'.");
        }

        X509Certificate2 signer;
        try
        {
            using var raw = X509Certificate.CreateFromSignedFile(filePath);
            signer = new X509Certificate2(raw);
        }
        catch (CryptographicException)
        {
            return InstallerSignatureResult.Unsigned("Installer is not Authenticode signed.");
        }

        using (signer)
        {
            var trustCode = WinTrust.Verify(filePath);
            var trusted = trustCode == 0;
            return new InstallerSignatureResult
            {
                IsSigned = true,
                IsTrusted = trusted,
                SignerSubject = signer.Subject,
                ThumbprintSha1 = NormalizeThumbprint(signer.Thumbprint),
                ThumbprintSha256 = NormalizeThumbprint(signer.GetCertHashString(HashAlgorithmName.SHA256)),
                Message = trusted
                    ? $"Valid signature by '{signer.Subject}'."
                    : $"Signature by '{signer.Subject}' is not trusted (WinVerifyTrust 0x{trustCode:X8})."
            };
        }
    }

    /// <summary>
    /// Applies the update signing policy. Enforcement is active when at least one publisher
    /// thumbprint is pinned or <see cref="UpdateCheckConfig.RequireSignedInstaller"/> is set.
    /// Malformed pins fail closed so a configuration typo cannot silently disable verification.
    /// </summary>
    public static (bool Allowed, string Message) EvaluatePolicy(
        InstallerSignatureResult signature,
        UpdateCheckConfig? policy)
    {
        var rawPins = (policy?.TrustedPublisherThumbprints ?? new List<string>())
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .ToList();

        var pins = new List<string>(rawPins.Count);
        foreach (var raw in rawPins)
        {
            if (!TryNormalizeThumbprint(raw, out var normalized))
            {
                return (false,
                    $"Invalid trusted publisher thumbprint '{raw.Trim()}' in update policy (expected 40-char SHA-1 or 64-char SHA-256 hex). Update refused.");
            }

            pins.Add(normalized);
        }

        var enforce = pins.Count > 0 || (policy?.RequireSignedInstaller ?? false);

        if (!enforce)
        {
            return (true, signature.IsSigned
                ? $"{signature.Message} Publisher pinning is not configured."
                : "Installer signature not enforced (no trusted publisher configured).");
        }

        if (!signature.IsSigned)
        {
            return (false, "Installer is not signed. Update refused by signing policy.");
        }

        if (!signature.IsTrusted)
        {
            return (false, $"{signature.Message} Update refused by signing policy.");
        }

        if (pins.Count > 0 &&
            !pins.Contains(signature.ThumbprintSha1) &&
            !pins.Contains(signature.ThumbprintSha256))
        {
            return (false,
                $"Installer signer '{signature.SignerSubject}' ({signature.ThumbprintSha1}) is not a trusted publisher. Update refused.");
        }

        return (true, signature.Message);
    }

    public static bool TryNormalizeThumbprint(string? value, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var sb = new System.Text.StringBuilder(64);
        foreach (var ch in value)
        {
            if (char.IsWhiteSpace(ch) || ch is ':' or '-')
            {
                continue;
            }

            if (!Uri.IsHexDigit(ch))
            {
                return false;
            }

            sb.Append(char.ToUpperInvariant(ch));
        }

        if (sb.Length is not (40 or 64))
        {
            return false;
        }

        normalized = sb.ToString();
        return true;
    }

    public static string NormalizeThumbprint(string? value) =>
        string.IsNullOrWhiteSpace(value)
            ? string.Empty
            : new string(value.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();

    private static class WinTrust
    {
        private static readonly Guid ActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        private const uint WtdUiNone = 2;
        private const uint WtdRevokeNone = 0;
        private const uint WtdChoiceFile = 1;
        private const uint WtdStateActionVerify = 1;
        private const uint WtdStateActionClose = 2;
        private const uint WtdCacheOnlyUrlRetrieval = 0x00001000;
        private const uint WtdRevocationCheckNone = 0x00000010;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WinTrustFileInfo
        {
            public uint cbStruct;
            public IntPtr pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WinTrustData
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int WinVerifyTrust(IntPtr hwnd, [In] ref Guid action, [In, Out] ref WinTrustData data);

        public static int Verify(string filePath)
        {
            var pathPtr = Marshal.StringToCoTaskMemUni(filePath);
            var fileInfoPtr = IntPtr.Zero;
            try
            {
                var fileInfo = new WinTrustFileInfo
                {
                    cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                    pcwszFilePath = pathPtr
                };
                fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

                var data = new WinTrustData
                {
                    cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                    dwUIChoice = WtdUiNone,
                    fdwRevocationChecks = WtdRevokeNone,
                    dwUnionChoice = WtdChoiceFile,
                    pFile = fileInfoPtr,
                    dwStateAction = WtdStateActionVerify,
                    dwProvFlags = WtdCacheOnlyUrlRetrieval | WtdRevocationCheckNone
                };

                var action = ActionGenericVerifyV2;
                var result = WinVerifyTrust(IntPtr.Zero, ref action, ref data);

                data.dwStateAction = WtdStateActionClose;
                WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                return result;
            }
            finally
            {
                if (fileInfoPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(fileInfoPtr);
                Marshal.FreeCoTaskMem(pathPtr);
            }
        }
    }
}
