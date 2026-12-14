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

### 1. Build & Test
```powershell
dotnet build ServiceAccountGuard.sln -c Release
dotnet test ServiceAccountGuard.sln -c Release
```

### 2. Run Locally
```powershell
dotnet run --project src/ServiceAccountGuard.App/ServiceAccountGuard.App.csproj
```

On first launch, **Demo / Simulation Mode** is enabled by default so you can explore the scanner, AD health banner, Stopped Automatic Service alerts, Dry-Run preview, and Batch Update dialog safely.

### 3. Switch to Live Mode
1. Uncheck **DEMO / SIMULATION MODE** in the top-right header.
2. Add your target servers in the **Server Inventory** sidebar (or click **Import** with a `.json`, `.csv`, or `.txt` list — see `servers.example.json` for format).
3. Enter your target domain account (e.g., `YOURDOMAIN\svc_account`) or check **Audit all custom domain accounts**.
4. Click **Scan Servers**.
5. Always run **Dry-Run Preview** first, then consider **Canary Mode** for production rollouts.

### 4. Publish as a Single Portable `.exe`
```powershell
dotnet publish src/ServiceAccountGuard.App/ServiceAccountGuard.App.csproj `
  -c Release `
  -r win-x64 `
  --self-contained true `
  -p:PublishSingleFile=true `
  -p:IncludeNativeLibrariesForSelfExtract=true `
  -o publish/win-x64
```

---

## Roadmap

- **v1.0 (Current):** Windows Services + SQL Server WMI scanner & batch updater, AD health & pre-validation, Dry-Run, Canary mode, Demo Mode, Startup auto-scan alerts, CSV audit logs.
- **v1.1:** Windows Scheduled Tasks & IIS Application Pools discovery/updates, Active Directory OU server import.
- **v1.2:** System Tray background monitor, Teams/Slack webhook alerts, CLI mode (`ServiceAccountGuard.Cli`) for scheduled audits.

---

## License

MIT License — see [LICENSE](LICENSE). Provided **AS IS** without warranty; always test in a staging environment before running batch updates against production servers.
