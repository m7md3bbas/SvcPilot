namespace ServiceAccountGuard.Core.Models;

public enum NavSection
{
    Services = 0,
    Servers = 1,
    Activity = 2,
    Settings = 3
}

public enum ServiceFilterMode
{
    All = 0,
    StoppedAlerts = 1,
    Sql = 2,
    Running = 3
}
