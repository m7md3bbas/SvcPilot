# Security Policy

## Credential Handling Guarantees

`SvcPilot` is designed for Windows System Administrators managing privileged domain service accounts. Security and transparency are core design principles:

1. **Zero Plaintext Password Persistence:** Passwords entered for batch updates are never written to disk, configuration files, Windows Registry, event logs, diagnostics logs, or CSV audit exports.
2. **Optional Opt-In "Remember Me" via Windows DPAPI:** By default, **Connect As** remote credentials stay in memory for the current session only. If you explicitly check **"Remember me on this PC"**, credentials are encrypted using **Windows DPAPI (`ProtectedData`, `DataProtectionScope.CurrentUser`)** in `%LocalAppData%\SvcPilot\connectas.dpapi` — decryptable only by your Windows user account on that machine, never stored in plaintext, and deleted immediately when you click **Use Windows Login**.
3. **In-Memory Clearing & .NET Runtime Honesty:** Owned password buffers (`char[]` and decrypted DPAPI `byte[]`) are explicitly zeroed (`Array.Clear`) in `finally` / `Dispose()` blocks once a batch finishes, when you clear **Connect As**, or when the app exits. *Transparency note:* Windows WMI (`System.Management`), `System.DirectoryServices.AccountManagement`, and WPF `PasswordBox.Password` require passing `System.String` values at the API boundary; because `.NET` `System.String` is immutable, transient copies remain in managed RAM until overwritten by the garbage collector.
4. **Pre-Flight Safety Guards:** Before changing an Active Directory password in 1-step rotation mode, the app verifies the current password against AD and checks WMI reachability for every selected server so an offline server aborts the run before AD is touched. In standard batch mode, it validates the new password against AD (`PrincipalContext.ValidateCredentials`) to prevent typos from causing lockouts.
5. **Strict SQL Server WMI Compliance (No Silent Fallback):** SQL Server services are updated exclusively through Microsoft's SQL Server Configuration Management WMI provider (`root\Microsoft\SqlServer\ComputerManagementXX` -> `SqlService.SetServiceAccount`), preserving SQL encryption keys and ACLs. If a SQL Server service is detected while SQL WMI is unavailable, updates are **blocked for safety** rather than silently falling back to `Win32_Service.Change`.
6. **No Silent Retry Loops:** Startup monitoring detects stopped `Automatic` services and alerts the administrator rather than blindly retrying service starts in a loop (which could trigger Active Directory bad-password lockouts).
7. **Non-Sensitive Team Lock Metadata & Fail-Closed Coordination:** Optional distributed team locks (`HKLM\SOFTWARE\SvcPilot\Locks` in Server WMI mode or `*.lock` files in Shared Folder SMB mode) store only a random `LockId` GUID, resource name, username, workstation name, and UTC expiry timestamp — **never** passwords or secrets. When a distributed lock mode is enabled, unreachable lock targets or active teammate leases **fail closed** (block the batch before changing AD or any service).
8. **Zero Telemetry:** This application makes no outbound internet connections. All network traffic stays strictly within your Windows domain (WMI/DCOM/RPC and LDAP/Kerberos).

## Code Signing Policy

Free code signing is provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org) *(program onboarding in progress; until signing is active in the release workflow, verify every download against the published `SHA256SUMS.txt`)*.

- **Build & Signing Pipeline:** Official release binaries are built strictly from this public repository on GitHub-hosted Actions runners ([release.yml](.github/workflows/release.yml)).
- **Team Roles:** Committers, Reviewers, and Release Approvers are restricted to repository maintainer `@m7md3bbas`.

## Privacy Policy

`SvcPilot` is a **100% offline desktop application** and does **not** collect, store externally, or transmit any personal data, telemetry, analytics, crash reports, credentials, or server inventories to the maintainer or any third party. Network communications occur solely when explicitly initiated by the administrator against their own local Windows servers (WMI/DCOM/RPC) and Active Directory domain (LDAP/Kerberos).

## Operational Recommendations

- **Always run Dry-Run first** and test against a non-production or canary server before rolling out across production.
- **Prefer gMSA where supported:** Group Managed Service Accounts eliminate manual password rotations entirely for supported Windows and SQL Server services.
- **Keep real inventories out of Git:** Never commit `servers.json`, `*.dpapi`, CSV exports, or real server screenshots to a public repository.

## Reporting a Vulnerability

If you discover a security issue in `SvcPilot`, please open a private security advisory on GitHub rather than posting exploit details in a public issue.
