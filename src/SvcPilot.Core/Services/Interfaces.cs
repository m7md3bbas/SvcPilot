using SvcPilot.Core.Models;

namespace SvcPilot.Core.Services;

public interface IServiceScanner
{
    Task<ServerScanResult> ScanServerAsync(
        TargetServer server,
        string? targetAccount,
        bool scanAllCustomDomainAccounts,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Fast state-only scan used by post-rotation verification: skips SQL WMI namespace
    /// discovery and OS-wide dependency enumeration and only queries live state/start-mode
    /// of the specified services. Defaults to <see cref="ScanServerAsync"/> for mocks/fakes.
    /// </summary>
    Task<ServerScanResult> ScanServerStatesOnlyAsync(
        TargetServer server,
        string? targetAccount,
        IReadOnlyCollection<string> targetServiceNames,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default) =>
        ScanServerAsync(
            server,
            targetAccount,
            scanAllCustomDomainAccounts: false,
            remoteAuthAccount,
            remoteAuthPassword,
            cancellationToken);
}

public interface IServiceCredentialUpdater
{
    Task<(bool Reachable, string Message)> CheckServerReachableAsync(
        string serverName,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default);

    Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
        ServiceItem service,
        string accountName,
        ReadOnlyMemory<char> password,
        bool restartService,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default);

    Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
        ServiceItem service,
        string accountName,
        ReadOnlyMemory<char> password,
        bool restartService,
        ServiceRestartContext? restartContext,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default) =>
        UpdateServiceCredentialsAsync(
            service,
            accountName,
            password,
            restartService,
            remoteAuthAccount,
            remoteAuthPassword,
            cancellationToken);

    Task<(bool Success, string AfterState, string Message)> StartServiceAsync(
        ServiceItem service,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Optional high-throughput updater capability implemented by <see cref="WmiServiceUpdater"/>:
/// allows <see cref="BatchOrchestrator"/> to reuse connected WMI scopes across all services on
/// a server and to serialize fast credential writes while restarting independent sibling services
/// concurrently at the same dependency layer.
/// </summary>
public interface IPhaseSplitServiceUpdater : IServiceCredentialUpdater
{
    IDisposable BeginServerBatchSession(string serverName);

    Task<(bool Success, string AfterState, string Message)> RestartServiceOnlyAsync(
        ServiceItem service,
        ServiceRestartContext? restartContext,
        string? remoteAuthAccount = null,
        ReadOnlyMemory<char> remoteAuthPassword = default,
        CancellationToken cancellationToken = default);
}

public interface IActiveDirectoryService
{
    Task<AccountHealthInfo> GetAccountHealthAsync(
        string accountName,
        string? directoryAuthAccount = null,
        ReadOnlyMemory<char> directoryAuthPassword = default,
        CancellationToken cancellationToken = default);

    Task<(bool IsValid, string Message)> ValidateCredentialsAsync(
        string accountName,
        ReadOnlyMemory<char> password,
        string? directoryAuthAccount = null,
        ReadOnlyMemory<char> directoryAuthPassword = default,
        CancellationToken cancellationToken = default);

    Task<(bool Success, string Message)> ChangePasswordAsync(
        string accountName,
        ReadOnlyMemory<char> currentPassword,
        ReadOnlyMemory<char> newPassword,
        string? directoryAuthAccount = null,
        ReadOnlyMemory<char> directoryAuthPassword = default,
        CancellationToken cancellationToken = default);
}
