using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Service;

/// <summary>
/// Live, non-intrusive SMTP connection and authentication verifier (RFC 5321 / RFC 4954).
/// Connects to the configured SMTP server, negotiates STARTTLS (or implicit TLS on port 465),
/// and verifies AUTH LOGIN using the vaulted SMTP password WITHOUT sending any email to recipients.
/// Lives strictly inside <c>SvcPilot.Service</c> so <c>SvcPilot.exe</c> stays 100% offline.
/// </summary>
public sealed class SmtpAuthVerifier
{
    private readonly IMachineVaultStore _vault;

    public SmtpAuthVerifier(IMachineVaultStore vault)
    {
        _vault = vault;
    }

    public async Task<(bool Success, string Message)> VerifyAsync(
        AutomationConfig config,
        CancellationToken cancellationToken = default)
    {
        var email = config.Email;
        if (string.IsNullOrWhiteSpace(email.SmtpHost))
        {
            return (false, "SMTP Host is empty. Enter an SMTP server (e.g., smtp.office365.com) first.");
        }

        var host = email.SmtpHost.Trim();
        var port = Math.Clamp(email.SmtpPort, 1, 65535);

        // Determine effective username: prefer SmtpUsername, or check if vault slot holds a saved username
        var authUser = email.SmtpUsername?.Trim() ?? string.Empty;
        char[] passwordChars = Array.Empty<char>();
        var hasVaultSecret = _vault.TryGetSecret(MachineVaultStore.SlotSmtpAuth, out var vaultUser, out passwordChars);

        try
        {
            var effectiveUser = !string.IsNullOrWhiteSpace(authUser)
                ? authUser
                : (hasVaultSecret && !string.IsNullOrWhiteSpace(vaultUser) ? vaultUser.Trim() : string.Empty);

            var requireAuth = !string.IsNullOrWhiteSpace(effectiveUser);
            if (requireAuth && (!hasVaultSecret || passwordChars.Length == 0))
            {
                return (false, $"SMTP username '{effectiveUser}' is configured, but no SMTP password is saved in vault.dpapi.");
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(20));
            var ct = timeoutCts.Token;

            using var tcp = new TcpClient();
            await tcp.ConnectAsync(host, port, ct);

            Stream activeStream = tcp.GetStream();
            SslStream? sslStream = null;
            try
            {
                // Implicit TLS (SMTPS port 465)
                if (port == 465 && email.UseStartTls)
                {
                    sslStream = new SslStream(activeStream, leaveInnerStreamOpen: false);
                    await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, ct);
                    activeStream = sslStream;
                }

                var banner = await ReadResponseAsync(activeStream, ct);
                if (!banner.Code.StartsWith("220", StringComparison.Ordinal))
                {
                    return (false, $"Unexpected SMTP greeting from {host}:{port}: {banner.FullText}");
                }

                var ehlo = await SendCommandAsync(activeStream, $"EHLO {SafeHeloName()}", ct);
                if (!ehlo.Code.StartsWith("250", StringComparison.Ordinal))
                {
                    return (false, $"EHLO rejected by {host}:{port}: {ehlo.FullText}");
                }

                // Upgrade to TLS via STARTTLS on submission ports (587 / 25)
                if (email.UseStartTls && port != 465)
                {
                    if (!ehlo.FullText.Contains("STARTTLS", StringComparison.OrdinalIgnoreCase))
                    {
                        return (false, $"Server {host}:{port} did not advertise STARTTLS (uncheck 'Use STARTTLS' only for internal relays).");
                    }

                    var tlsResp = await SendCommandAsync(activeStream, "STARTTLS", ct);
                    if (!tlsResp.Code.StartsWith("220", StringComparison.Ordinal))
                    {
                        return (false, $"STARTTLS failed on {host}:{port}: {tlsResp.FullText}");
                    }

                    sslStream = new SslStream(activeStream, leaveInnerStreamOpen: false);
                    await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, ct);
                    activeStream = sslStream;

                    ehlo = await SendCommandAsync(activeStream, $"EHLO {SafeHeloName()}", ct);
                    if (!ehlo.Code.StartsWith("250", StringComparison.Ordinal))
                    {
                        return (false, $"Post-STARTTLS EHLO rejected by {host}:{port}: {ehlo.FullText}");
                    }
                }

                if (!requireAuth)
                {
                    await TrySendQuitAsync(activeStream, ct);
                    return (true, $"Connected to {host}:{port} ({(email.UseStartTls ? "STARTTLS" : "Plain")}) — unauthenticated relay ready.");
                }

                // Verify credentials via AUTH LOGIN (supported by Microsoft 365, Exchange, and standard SMTP relays)
                var authInit = await SendCommandAsync(activeStream, "AUTH LOGIN", ct);
                if (!authInit.Code.StartsWith("334", StringComparison.Ordinal))
                {
                    await TrySendQuitAsync(activeStream, ct);
                    return (false, $"SMTP server {host}:{port} rejected AUTH LOGIN: {authInit.FullText}");
                }

                var userB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(effectiveUser));
                var userResp = await SendCommandAsync(activeStream, userB64, ct);
                if (!userResp.Code.StartsWith("334", StringComparison.Ordinal))
                {
                    await TrySendQuitAsync(activeStream, ct);
                    return (false, $"SMTP username '{effectiveUser}' rejected: {userResp.FullText}");
                }

                var pwdBytes = Encoding.UTF8.GetBytes(passwordChars);
                string pwdB64;
                try
                {
                    pwdB64 = Convert.ToBase64String(pwdBytes);
                }
                finally
                {
                    Array.Clear(pwdBytes, 0, pwdBytes.Length);
                }

                var authResult = await SendCommandAsync(activeStream, pwdB64, ct);
                await TrySendQuitAsync(activeStream, ct);

                if (authResult.Code.StartsWith("235", StringComparison.Ordinal))
                {
                    var warnBlank = string.IsNullOrWhiteSpace(authUser)
                        ? " (Note: save Settings to store SMTP Auth Username in automation.json)"
                        : string.Empty;
                    return (true, $"Authenticated as '{effectiveUser}' on {host}:{port} ({(email.UseStartTls ? "TLS" : "Plain")}).{warnBlank}");
                }

                return (false, $"SMTP authentication failed for '{effectiveUser}' on {host}:{port}: {authResult.FullText}");
            }
            finally
            {
                if (sslStream is not null)
                {
                    await sslStream.DisposeAsync();
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (false, $"Timed out connecting to SMTP server {host}:{port} (check firewall/network).");
        }
        catch (SocketException ex)
        {
            return (false, $"Cannot reach SMTP server {host}:{port}: {ex.Message}");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return (false, $"SMTP verification failed ({host}:{port}): {ex.Message}");
        }
        finally
        {
            if (passwordChars.Length > 0)
            {
                Array.Clear(passwordChars, 0, passwordChars.Length);
            }
        }
    }

    private static async Task<(string Code, string FullText)> SendCommandAsync(Stream stream, string command, CancellationToken ct)
    {
        var bytes = Encoding.ASCII.GetBytes(command + "\r\n");
        await stream.WriteAsync(bytes, ct);
        await stream.FlushAsync(ct);
        return await ReadResponseAsync(stream, ct);
    }

    private static async Task TrySendQuitAsync(Stream stream, CancellationToken ct)
    {
        try
        {
            var bytes = Encoding.ASCII.GetBytes("QUIT\r\n");
            await stream.WriteAsync(bytes, ct);
            await stream.FlushAsync(ct);
        }
        catch
        {
            // Best-effort graceful close
        }
    }

    private static async Task<(string Code, string FullText)> ReadResponseAsync(Stream stream, CancellationToken ct)
    {
        var sb = new StringBuilder();
        var code = string.Empty;

        while (true)
        {
            var line = await ReadLineAsync(stream, ct);
            if (line is null)
            {
                break;
            }

            if (sb.Length > 0)
            {
                sb.Append(" | ");
            }

            sb.Append(line.Trim());
            if (line.Length >= 3)
            {
                code = line[..3];
            }

            // Multi-line SMTP responses have '-' at index 3 (e.g., "250-STARTTLS"); final line has ' ' or ends
            if (line.Length < 4 || line[3] == ' ')
            {
                break;
            }
        }

        return (code, sb.ToString());
    }

    private static async Task<string?> ReadLineAsync(Stream stream, CancellationToken ct)
    {
        var buf = new List<byte>(128);
        var single = new byte[1];
        while (true)
        {
            var read = await stream.ReadAsync(single.AsMemory(0, 1), ct);
            if (read == 0)
            {
                return buf.Count == 0 ? null : Encoding.ASCII.GetString(buf.ToArray());
            }

            var b = single[0];
            if (b == (byte)'\n')
            {
                return Encoding.ASCII.GetString(buf.ToArray()).TrimEnd('\r');
            }

            if (buf.Count < 4096)
            {
                buf.Add(b);
            }
        }
    }

    private static string SafeHeloName()
    {
        var name = Environment.MachineName;
        var clean = new string(name.Where(c => char.IsLetterOrDigit(c) || c == '-' || c == '.').ToArray());
        return string.IsNullOrWhiteSpace(clean) ? "svcpilot.local" : clean;
    }
}
