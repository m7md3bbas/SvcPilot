# Contributing to ServiceAccountGuard

Thank you for your interest in contributing to **ServiceAccountGuard**! Forks, bug reports, security reviews, documentation improvements, and pull requests are welcome.

## How to Contribute

1. **Fork the repository** on GitHub and clone your fork locally:
   ```powershell
   git clone https://github.com/<your-username>/ServiceAccountGuard.git
   cd ServiceAccountGuard
   ```
2. **Create a feature or fix branch** from `main`:
   ```powershell
   git checkout -b feat/your-feature-name
   ```
3. **Build & run unit tests** (requires [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) on Windows):
   ```powershell
   dotnet build ServiceAccountGuard.sln -c Release
   dotnet test ServiceAccountGuard.sln -c Release
   ```
4. **Test safely using Demo Mode** (check **Demo Mode (Simulated)** in the top bar) before testing against any real lab server.
5. **Commit your changes** with clear commit messages and push to your fork.
6. **Open a Pull Request** against `main` using the PR template.

## Security & Privacy Rules (Mandatory)

Because this tool manages privileged Windows and SQL Server service accounts, all contributions must follow strict security rules:

- **Never commit real infrastructure data:** Do not include real domain names, server hostnames, IP addresses, service account names, screenshots of production servers, or CSV audit logs. Always use generic placeholders (`CONTOSO\svc_app`, `SQL-SRV-01.contoso.local`).
- **Never persist credentials:** Do not write passwords to disk, settings files, logs, registry keys, or telemetry. Clear in-memory password buffers (`char[]`) in `finally` / `Dispose()` blocks.
- **Respect SQL Server WMI compliance:** SQL Server services must be updated through SQL Server's WMI provider (`SqlService.SetServiceAccount`), never generic `sc.exe` / `Win32_Service.Change`.
- **Avoid retry loops that trigger AD lockouts:** Never automatically retry failed starts or credential checks in loops.

## Good First Areas to Contribute

- **v1.1:** Windows Scheduled Tasks discovery/updater, IIS Application Pool discovery/updater, Active Directory OU server picker.
- **v1.2:** System Tray background monitor, Teams/Slack webhook alerts, CLI runner (`ServiceAccountGuard.Cli`) reusing `ServiceAccountGuard.Core`.
- **Quality:** Additional unit tests, UI accessibility improvements, and localization.

## Code Style

- Target `.NET 8` (`net8.0-windows`) with nullable reference types enabled (`<Nullable>enable</Nullable>`).
- Keep all business logic inside `ServiceAccountGuard.Core` (free of WPF dependencies) so it stays reusable for CLI tools and unit tests.
- Keep zero build warnings (`dotnet build -c Release`).

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE) and follow the [Code of Conduct](CODE_OF_CONDUCT.md).
