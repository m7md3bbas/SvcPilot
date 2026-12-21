namespace SvcPilot.Core.Models;

/// <summary>
/// Represents an isolated network workspace (e.g., Default Office LAN vs. Remote VPN Site),
/// each maintaining its own server inventory, optional DPAPI-encrypted Connect As credentials,
/// and target account preferences.
/// </summary>
public sealed class ConnectionProfile
{
    public const string DefaultProfileId = "default";

    public string Id { get; set; } = DefaultProfileId;
    public string Name { get; set; } = "Default";
    public string Description { get; set; } = string.Empty;
    public string TargetAccount { get; set; } = string.Empty;
    public bool ScanAllCustomDomainAccounts { get; set; } = true;

    public bool IsDefault => Id.Equals(DefaultProfileId, StringComparison.OrdinalIgnoreCase);

    public override string ToString() => Name;
}

public sealed class ProfileCatalog
{
    public string ActiveProfileId { get; set; } = ConnectionProfile.DefaultProfileId;
    public List<ConnectionProfile> Profiles { get; set; } = new();
}
