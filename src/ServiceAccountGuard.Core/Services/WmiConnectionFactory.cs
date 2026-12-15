using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Versioning;

namespace ServiceAccountGuard.Core.Services;

/// <summary>
/// Centralizes host-locality detection (including local NIC IPv4/FQDN addresses) and
/// authenticated WMI ManagementScope + bounded EnumerationOptions creation.
/// </summary>
[SupportedOSPlatform("windows")]
public static class WmiConnectionFactory
{
    public static readonly TimeSpan DefaultConnectTimeout = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan DefaultQueryTimeout = TimeSpan.FromSeconds(25);

    private static readonly Lazy<HashSet<string>> LocalAliases = new(BuildLocalAliases, isThreadSafe: true);

    public static bool IsLocalHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return true;
        }

        return LocalAliases.Value.Contains(host.Trim());
    }

    public static ManagementScope CreateScope(
        string host,
        string wmiNamespace,
        string? remoteAuthAccount = null,
        string? remoteAuthPassword = null)
    {
        if (IsLocalHost(host))
        {
            return new ManagementScope($@"\\.\{wmiNamespace}");
        }

        var options = new ConnectionOptions
        {
            Impersonation = ImpersonationLevel.Impersonate,
            Authentication = AuthenticationLevel.PacketPrivacy,
            EnablePrivileges = true,
            Timeout = DefaultConnectTimeout
        };

        if (!string.IsNullOrWhiteSpace(remoteAuthAccount) && !string.IsNullOrEmpty(remoteAuthPassword))
        {
            options.Username = remoteAuthAccount;
            options.Password = remoteAuthPassword;
        }

        return new ManagementScope($@"\\{host.Trim()}\{wmiNamespace}", options);
    }

    public static System.Management.EnumerationOptions CreateQueryOptions(TimeSpan? timeout = null) => new()
    {
        Timeout = timeout ?? DefaultQueryTimeout,
        ReturnImmediately = true,
        Rewindable = false
    };

    private static HashSet<string> BuildLocalAliases()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".",
            "localhost",
            "127.0.0.1",
            "::1",
            Environment.MachineName
        };

        try
        {
            var dnsName = Dns.GetHostName();
            if (!string.IsNullOrWhiteSpace(dnsName))
            {
                set.Add(dnsName);
            }

            var fqdn = IPGlobalProperties.GetIPGlobalProperties().DomainName;
            if (!string.IsNullOrWhiteSpace(fqdn))
            {
                set.Add($"{Environment.MachineName}.{fqdn}");
            }

            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                foreach (var unicast in nic.GetIPProperties().UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                    {
                        set.Add(unicast.Address.ToString());
                    }
                }
            }
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(WmiConnectionFactory), "Partial failure enumerating local NIC aliases", ex);
        }

        return set;
    }
}
