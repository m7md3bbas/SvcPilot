# Security Policy

## Credential Handling Guarantees

`ServiceAccountGuard` is designed for Windows System Administrators managing privileged domain service accounts. Security and transparency are core design principles:

1. **Zero Password Persistence:** Passwords entered for batch updates or optional session-only **Connect As** remote credentials are never written to disk, configuration files, Windows Registry, event logs, or CSV audit exports.
2. **In-Memory Clearing:** Current (old), new, and optional **Connect As** password buffers (`char[]`) are zeroed (`Array.Clear`) immediately in `finally` / `Dispose()` blocks once a batch finishes, when the user clears **Connect As**, or when the app exits.
3. **Pre-Flight Safety Guards:** Before changing an Active Directory password in 1-step rotation mode, the app verifies the current password against AD and checks WMI reachability for every selected server so an offline server aborts the run before AD is touched. In standard batch mode, it validates the new password against AD (`PrincipalContext.ValidateCredentials`) to prevent typos from causing lockouts.
4. **No Silent Retry Loops:** Startup monitoring detects stopped `Automatic` services and alerts the administrator rather than blindly retrying service starts in a loop (which could trigger Active Directory bad-password lockouts).
5. **SQL Server WMI Compliance:** SQL Server services are updated through Microsoft's SQL Server Configuration Management WMI provider (`root\Microsoft\SqlServer\ComputerManagementXX` -> `SqlService.SetServiceAccount`), not generic `sc.exe` / `Win32_Service.Change`, preserving SQL encryption keys and ACLs.
6. **Zero Telemetry:** This application makes no outbound internet connections. All network traffic stays strictly within your Windows domain (WMI/DCOM/RPC and LDAP/Kerberos).

## Operational Recommendations

- **Always run Dry-Run first** and test against a non-production or canary server before rolling out across production.
- **Prefer gMSA where supported:** Group Managed Service Accounts eliminate manual password rotations entirely for supported Windows and SQL Server services.
- **Keep real inventories out of Git:** Never commit `servers.json`, CSV exports, or real server screenshots to a public repository.

## Reporting a Vulnerability

If you discover a security issue in `ServiceAccountGuard`, please open a private security advisory on GitHub rather than posting exploit details in a public issue.
