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
