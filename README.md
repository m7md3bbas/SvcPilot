<p align="left">
  <img src="assets/icon-256.png" alt="ServiceAccountGuard Icon" width="64" />
</p>

# ServiceAccountGuard

An open-source, **agentless Windows & SQL Server Service Account Auditor and Batch Credential Manager** built with **.NET 8 (WPF)**.

Designed for Windows System Administrators who manage legacy domain service accounts across multiple servers — giving you one screen to discover where a service account is used, spot stopped `Automatic` services on startup, check Active Directory account health, and safely update credentials in one batch (including **SQL Server WMI compliance**).

> **Best Practice Note:** Whenever your environment and applications support it, Microsoft recommends migrating services (including SQL Server) to **Group Managed Service Accounts (gMSA)** so Active Directory rotates passwords automatically. `ServiceAccountGuard` helps you safely manage existing accounts today **and** highlights gMSA migration candidates across your servers.

---

## Key Features

- **Agentless Multi-Server Scanning (WMI / CIM):** Discover all Windows Services and SQL Server Services running under a specific domain account (`DOMAIN\user` or `user@domain.local`) — or switch to **Audit All Custom Domain Accounts** mode to inventory every non-built-in service account across your servers.
- **SQL Server WMI Compliance:** Automatically detects installed SQL Server WMI namespaces (`root\Microsoft\SqlServer\ComputerManagementXX`) and updates SQL Server services via `SqlService.SetServiceAccount` (matching SQL Server Configuration Manager) rather than generic `Win32_Service.Change`, preserving SQL encryption keys and ACLs.
- **Active Directory Account Health & Pre-Validation:**
  - Displays live AD status: **Password Expiration countdown**, **Locked Out** state, **Bad Logon Count**, and **Enabled** flag.
  - **Pre-validates the new password against Active Directory** before touching any service, preventing typos from causing domain-wide account lockouts.
- **Connect As Remote Credentials with Opt-In Windows DPAPI Remember Me (v1.2–v1.4):**
  - Run from your standard workstation and authenticate remote WMI, SQL Server WMI, and Active Directory connections as a domain/server administrator account — without RDPing into servers.
  - Defaults to in-memory session-only; optionally check **"Remember me on this PC"** to store encrypted per-user credentials via **Windows DPAPI (`DataProtectionScope.CurrentUser`)** (automatically refreshed after 1-step AD rotations and deleted immediately via **Use Windows Login**).
- **1-Step Active Directory Password Rotation + Multi-Server Propagation (v1.1):**
  - Optionally check **"Also change Active Directory password first"** inside the batch dialog to rotate the AD account password (using Old + New password — **no Domain Admin rights required** when `User may change password = Yes`) and immediately update every selected service across all servers in one run.
  - **Pre-Flight Reachability Guard:** Validates the current password and verifies every selected server is reachable via WMI **before** changing Active Directory, preventing partial rotations.
  - **Session-Aware Remote WMI Auth:** Automatically supplies the fresh password to remote WMI connections when rotating the account currently running the app.
- **One-Batch Credential Updates with Safety Guardrails:**
  - Checkbox selection across servers (with quick filters for **Stopped Auto Alerts** and **SQL Services**).
  - **Dry-Run Preview Mode** to review every planned action before making changes.
  - **Canary Mode** to apply to the first server only before rolling out to all servers.
  - Optional **Dependency-Aware Restart** (cleanly stops and restarts dependent services such as SQL Server Agent).
  - **Before → After** state tracking and automatic **CSV Audit Log** export.
- **Startup Service Health Monitor (`--startup`):**
  - Optional per-user Windows Startup registration (`HKCU\...\Run`) that scans on login and immediately alerts you if any `Automatic` service is currently `Stopped`.
  - Safe one-click **"Start Stopped Auto Services"** action that skips `Manual`/`Disabled` services and blocks starting if the AD account is locked out.
- **Built-in Demo / Simulation Mode:** Explore every workflow safely using sample `CONTOSO` lab servers without touching real infrastructure.

---

## Security Guarantees

See [SECURITY.md](SECURITY.md) for the full security policy. In summary:

- **Zero password persistence:** Passwords are never saved to disk, config files, registry, or CSV audit logs.
- **In-memory zeroing:** Password buffers (`char[]`) are cleared immediately (`Array.Clear`) after each batch run.
- **Local inventory kept out of Git:** Your real server list (`servers.json`), settings (`settings.json`), and audit logs are stored under `%LocalAppData%\ServiceAccountGuard` and excluded via `.gitignore`.
- **Zero telemetry:** All network traffic stays strictly within your local Windows domain.

---

## Architecture

```text
ServiceAccountGuard/
├── src/
│   ├── ServiceAccountGuard.Core/   # Reusable .NET 8 Windows class library
│   │   ├── Models/                 # TargetServer, ServiceItem, AccountHealthInfo, BatchUpdateModels
│   │   └── Services/               # WmiServiceScanner, WmiServiceUpdater, ActiveDirectoryService,
│   │                               # BatchOrchestrator, DemoBackendProvider, AuditLogger, Stores
│   └── ServiceAccountGuard.App/    # .NET 8 WPF Desktop UI (MVVM)
├── tests/
│   └── ServiceAccountGuard.Tests/  # xUnit tests for matching, AD abort safety, dry-run, canary, CSV
├── servers.example.json            # Sample server inventory template
├── SECURITY.md                     # Credential handling guarantees
└── LICENSE                         # MIT License
```

---

## Prerequisites

- **OS:** Windows 10 / Windows 11 / Windows Server 2016+
- **SDK (to build from source):** [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)
- **Permissions (Live Mode):**
  - Run as a domain account with **Local Administrator** and **Remote WMI/RPC** rights on target servers (TCP 135 + dynamic RPC ports).
  - Read access to Active Directory (standard domain user is sufficient for health checks & `ValidateCredentials`).

---

## Quick Start

### Option A — Download Pre-Built Release (No .NET Install Required)
1. Download `ServiceAccountGuard-v1.0.0-win-x64.zip` (or the standalone `.exe`) from the **GitHub Releases** page.
2. Verify the download hash against `SHA256SUMS.txt`.
3. Run `ServiceAccountGuard.exe` (click **Restart as Admin** in the top bar for live remote WMI & service updates).

### Option B — Build & Run From Source
```powershell
dotnet build ServiceAccountGuard.sln -c Release
dotnet test ServiceAccountGuard.sln -c Release
dotnet run --project src/ServiceAccountGuard.App/ServiceAccountGuard.App.csproj
```

### Live Mode & Demo Mode
- **Live Mode (Default):** Connects directly to your Windows/SQL servers and Active Directory. Add your target servers in the **Server Inventory** sidebar (or click **Import** with a `.json`, `.csv`, or `.txt` list — see `servers.example.json`), enter your target account (or check **Audit all custom domain accounts**), and click **Scan Servers**.
- **Demo Mode (Optional):** Check **Demo Mode (Simulated)** in the top-right header anytime to explore workflows safely with simulated `CONTOSO` servers without touching real infrastructure.
- Always run **Dry-Run Preview** first, then consider **Canary Mode** (first server only) for production rollouts.

### Publish a Portable Single-File `.exe` Locally
```powershell
dotnet publish src/ServiceAccountGuard.App/ServiceAccountGuard.App.csproj `
  -c Release `
  -r win-x64 `
  --self-contained true `
  -p:PublishSingleFile=true `
  -p:IncludeNativeLibrariesForSelfExtract=true `
  -p:EnableCompressionInSingleFile=true `
  -p:DebugType=none `
  -p:DebugSymbols=false `
  -o publish/win-x64
```

### Automated GitHub Releases
Pushing a semantic version tag (`v1.0.0`, `v1.1.0`, etc.) triggers `.github/workflows/release.yml`, which automatically runs all tests, compiles the self-contained single-file `ServiceAccountGuard.exe`, generates `SHA256SUMS.txt`, and publishes a GitHub Release.

---

## Roadmap

- **v1.0:** Windows Services + SQL Server WMI scanner & batch updater, AD health & pre-validation, Dry-Run, Canary mode, Demo Mode, Startup auto-scan alerts, CSV audit logs.
- **v1.1:** Windows 11 Fluent UI redesign, custom multi-resolution app icon, **1-Step AD Password Change + Multi-Server Service Rotation** with pre-flight reachability guard and fresh-credential remote WMI auth.
- **v1.2:** Built-in **Connect As (Remote Credentials)** for remote WMI, SQL Server WMI, WMI dependent-service discovery, and cross-domain Active Directory lookups.
- **v1.3:** Smooth pixel virtualization & frozen-brush rendering, `O(1)` lookup indexing & debounced search, Dashboard **Server Label + IP** display, smart AD expiry pill, and Replace/Merge server import with IP↔hostname alias deduplication.
- **v1.4 (Current):** Opt-in Windows DPAPI **"Remember me"** for Connect As, strict SQL WMI safety guard (never falls back to `Win32_Service`), dependency-aware remote WMI restarts, hybrid batch execution (parallel across up to 4 servers, strictly sequential per server with fault isolation), atomic file writes, corrupt `servers.json` recovery, bounded WMI query timeouts, rotating diagnostics log, and clean ViewModel DI.
- **v1.5:** Windows Scheduled Tasks & IIS Application Pools discovery/updates, Active Directory OU server import, System Tray monitor, CLI runner.

---

## Contributing

Forks, issues, and pull requests are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

- Report bugs or suggest features using the GitHub Issue templates (please sanitize all internal server/domain names first).
- See [SECURITY.md](SECURITY.md) for credential-handling guarantees and vulnerability reporting.

---

## License

MIT License — see [LICENSE](LICENSE). Provided **AS IS** without warranty; always test in a staging environment before running batch updates against production servers.
