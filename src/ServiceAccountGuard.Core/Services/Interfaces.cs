using ServiceAccountGuard.Core.Models;

namespace ServiceAccountGuard.Core.Services;

public interface IServiceScanner
{
    Task<ServerScanResult> ScanServerAsync(
        TargetServer server,
        string? targetAccount,
        bool scanAllCustomDomainAccounts,
        CancellationToken cancellationToken = default);
}

public interface IServiceCredentialUpdater
{
    Task<(bool Success, string AfterState, string Message)> UpdateServiceCredentialsAsync(
        ServiceItem service,
        string accountName,
        ReadOnlyMemory<char> password,
        bool restartService,
        CancellationToken cancellationToken = default);

    Task<(bool Success, string AfterState, string Message)> StartServiceAsync(
        ServiceItem service,
        CancellationToken cancellationToken = default);
}

public interface IActiveDirectoryService
{
    Task<AccountHealthInfo> GetAccountHealthAsync(
        string accountName,
        CancellationToken cancellationToken = default);

    Task<(bool IsValid, string Message)> ValidateCredentialsAsync(
        string accountName,
        ReadOnlyMemory<char> password,
        CancellationToken cancellationToken = default);
}
