<p align="center">
  <img src="assets/social-preview.jpg" alt="SvcPilot — Agentless Windows & SQL Server Service Account Manager" width="100%" />
</p>

# SvcPilot

[![Build & Test](https://github.com/m7md3bbas/SvcPilot/actions/workflows/ci.yml/badge.svg)](https://github.com/m7md3bbas/SvcPilot/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/m7md3bbas/SvcPilot?color=0067C0)](https://github.com/m7md3bbas/SvcPilot/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/m7md3bbas/SvcPilot/total?color=15803D&label=downloads)](https://github.com/m7md3bbas/SvcPilot/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20%7C%20Server-0078D4)](https://github.com/m7md3bbas/SvcPilot/releases)
[![.NET](https://img.shields.io/badge/.NET-8.0%20LTS-512BD4)](https://dotnet.microsoft.com/download/dotnet/8.0)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)

An open-source, **100% offline, agentless Windows & SQL Server Service Account Manager** built with **.NET 8 (WPF)**.

Stop RDPing into 10+ servers every time a domain service account password rotates. `SvcPilot` gives Windows System Administrators **one clean desktop screen** to audit every server, spot stopped `Automatic` services on login, track Active Directory password expiration, and rotate credentials safely across Windows Services and SQL Server — with zero server agents, zero database setup, and zero outbound internet connections.

> ⭐ **If SvcPilot saved you from RDPing into 10 servers, leave a star** — it helps other SysAdmins discover it. Questions or ideas? Start a thread in [**GitHub Discussions**](https://github.com/m7md3bbas/SvcPilot/discussions).

> **Best Practice Note:** Whenever your applications and servers support it, Microsoft recommends migrating services (including SQL Server) to **Group Managed Service Accounts (gMSA)** so Active Directory rotates passwords automatically. `SvcPilot` helps you safely manage existing accounts today **and** highlights gMSA migration candidates across your fleet.

---

## Screenshots

### Services Dashboard — Fleet Audit, AD Expiry & Stopped Alerts
![SvcPilot Services Dashboard](assets/screenshots/services-dashboard.jpg)

| Connect As (Remote Auth + Opt-In Windows DPAPI) | Team Coordination (Zero-Share WMI Distributed Locking) |
| :---: | :---: |
| ![Connect As Dialog](assets/screenshots/connect-as-dpapi.jpg) | ![Team Distributed Locking Settings](assets/screenshots/team-locking-settings.jpg) |

*(Screenshots captured in built-in **Demo Mode** using simulated `CONTOSO` lab servers.)*

---

## Why SvcPilot?

| Manual Process (`services.msc` + SQL Config Manager) | With SvcPilot |
| :--- | :--- |
| RDP into every server one by one after a password change | Scan **all servers in parallel** from one workstation |
| Easy to miss a service and trigger AD account lockouts | **AD pre-validation** + **pre-flight reachability check** before touching AD |
| Risk accidentally editing SQL Server via `services.msc` | **Strict SQL Server WMI (`SetServiceAccount`)** — never silently falls back to `Win32_Service` |
| Slow manual updates across 50+ services | **Hybrid batch engine**: up to 4 servers in parallel, strictly sequential per server |
| Two admins accidentally collide during password rotation | **Team Distributed Locking** (zero-share WMI server leases or SMB shared folder) + Active Locks viewer |
| No record of what changed or what was stopped before | **Before → After** state tracking + automatic **CSV audit log** |

---

## Key Features

- **Agentless Multi-Server & Isolated Single-Server Scanning (WMI / CIM):** Scan all enabled servers in parallel, or scan **one server in isolation** right when you add it or click **Scan** on its row — without wiping or rescanning your other servers. Includes a live **Cancel** button for offline/VPN hosts and displays your friendly **Server Label** alongside the full IP/hostname.
- **Network Profiles (Office LAN vs. VPN Site):** Create separate profiles with isolated server lists and per-profile DPAPI-encrypted **Connect As** credentials (`DOMAIN\user` or `email@domain.com`), switchable in 1 click from the sidebar.
- **Fast Filtering & Sorting (Built for 50–1,000+ Services):** Smooth pixel-virtualized `DataGrid`, comma-separated multi-keyword service name filtering (e.g., `AX, Agent`), **Server filter dropdown**, live `Showing X of Y` count, and **click-to-sort** columns.
- **Strict SQL Server WMI Compliance:** Auto-detects `root\Microsoft\SqlServer\ComputerManagementXX` and updates SQL services via `SqlService.SetServiceAccount`. If SQL WMI is unavailable, updates are **blocked for safety** rather than corrupting SQL keys via generic `Win32_Service.Change`.
- **Connect As Remote Credentials (with Opt-In DPAPI Remember Me):** Run directly from your standard workstation and authenticate remote WMI, SQL WMI, and AD lookups as a server admin. Defaults to session-only RAM; optionally encrypt per-user with **Windows DPAPI (`DataProtectionScope.CurrentUser`)** and delete anytime via **Use Windows Login**.
- **1-Step AD Password Rotation + Multi-Server Propagation:** Optionally check **"Also change Active Directory password first"** (uses Old + New password — **no Domain Admin login required** when `User may change password = Yes`), verifies all selected servers are online first, changes AD, and immediately propagates to all selected services across servers.
- **Team Distributed Locking (No File Share Required):** Always-on local workstation mutex plus optional multi-admin locking via **Server WMI Leases** (`HKLM\SOFTWARE\SvcPilot\Locks` over WMI/RPC + `Connect As`, with an optional Coordinator Server for AD-account-wide locking) or a **Windows SMB Shared Folder** (`FileMode.CreateNew`), complete with TTL auto-expiry, background heartbeat renewal, Dry-Run lock warnings, and an **Active Team Locks / Force Unlock** panel in Settings.
- **Active Directory Health Pill:** Automatically displays the account name and exact password expiration date (`AD (svc_app): 40d left (2027-01-24)`), cached with a 2-minute TTL and updated live when clicking any service row.
- **Single-Instance App Mode:** Launching `SvcPilot.exe` again in the same Windows user session restores and focuses your open window instead of spawning duplicates, while supporting multi-admin RDP sessions and clean elevation handovers.
- **Startup Service Health Monitor (`--startup`):** Optional Windows login scan alerting on stopped `Automatic` services, plus an opt-in **"Always run as Administrator on launch"** toggle that safely skips UAC during `--startup`.
- **Cross-Server Execution Waves (`Wave 1 DB → Wave 2 App/ERP → Wave 3 Edge`):** Order multi-server rotations so SQL Server database nodes update and stabilize before dependent ERP/application servers (e.g., Dynamics AX AOS, SSRS, BI apps) restart.
- **Smart Retry & 3-Level Circuit Breaker:** Automatically retries transient WMI/SCM faults (`Error 1055`) with backoff while **never** retrying bad-password/logon errors (`Error 1069` / `1326`), tripping Global Auth/Lockout, Per-Server Unreachable, and Cross-Wave Dependency circuit breakers automatically.
- **Per-Server Connect As Credentials:** Assign dedicated `DOMAIN\user` or local `.\Administrator` logins per server inline from the **Servers** tab (DPAPI-encrypted per profile) while other servers inherit the profile default.
- **Offline Strong Password Generator & Policy:** One-click **Suggest Strong** generates 20-char cryptographically random (`RandomNumberGenerator`) AD & SQL-safe passwords with live strength scoring, Show/Hide, 45-second auto-clearing clipboard, and Strong-only enforcement during 1-step AD rotations.
- **Headless VM Automation Windows Service (`SvcPilot.Service.exe`) + Guided 4-Step Setup Wizard + Background Staged Updates:** Self-healing background Windows Service (starts on VM boot, 5-second SCM auto-recovery, crash-safe write-ahead vault & automatic partial-failure reconciliation), visual **VM Automation** tab + 4-step Setup Wizard inside `SvcPilot.exe`, quiet **background download + SHA-256 staging** displaying an in-app **`Update ready — Restart to Update`** prompt (zero update email spam), plus **SHA-256-verified WinRM remote push (`scripts/Update-SvcPilotRemote.ps1`)** — while keeping `SvcPilot.exe` **100% offline**. See [VM Automation Guide](docs/VM-AUTOMATION-SERVICE.md).
- **Built-in Demo & 50-Server Stress Lab:** Explore every workflow safely with 3 standard `CONTOSO` servers or toggle the **50-Server Stress Lab (1,000 simulated services)** in Settings.

---

## Security Guarantees

See [SECURITY.md](SECURITY.md) for the complete security policy:

- **Zero plaintext password persistence:** Batch passwords are never saved; optional **Remember me** uses per-user **Windows DPAPI** (`%LocalAppData%\SvcPilot\connectas.dpapi`).
- **In-memory zeroing:** Owned `char[]` and decrypted `byte[]` buffers are cleared (`Array.Clear`) immediately in `finally` / `Dispose()` blocks.
- **Local operational files kept out of Git:** Server lists (`servers.json`), settings, DPAPI files, diagnostics logs, and CSV audit logs live in `%LocalAppData%\SvcPilot` and are excluded via `.gitignore`.
- **Zero telemetry:** No outbound internet connections; all traffic stays strictly inside your local Windows domain.

---

## Quick Start

### Option A — Download Pro Windows Installer *(Recommended)*
1. Download **`SvcPilot-Setup-v2.5.1-win-x64.exe`** from [**GitHub Releases**](https://github.com/m7md3bbas/SvcPilot/releases/latest) (or grab the portable `SvcPilot-v2.5.1-win-x64.zip` if you prefer zero-install use).
2. Verify the download hash against `SHA256SUMS.txt`.
3. Run **`SvcPilot-Setup-v2.5.1-win-x64.exe`** and choose:
   - **Management VM:** installs SvcPilot + starts the self-healing `SvcPilotService` Windows Service, creates your Desktop shortcut, and automatically opens the guided **4-Step VM Automation Setup Wizard** (AD vault, Friday schedule, Outlook test email, and read-only preflight check).
   - **Admin Workstation Only:** installs the 100% offline Desktop app with a Desktop shortcut (no background service).
4. **Automatic Background Updates:** On Management VMs, `SvcPilotService` automatically checks for new releases, downloads and SHA-256-verifies the installer in the background (no email spam), and displays a 1-click **`Update ready — Restart to Update`** card in the sidebar. For batch fleet rollouts across multiple VMs, you can also push from your laptop using `scripts\Update-SvcPilotRemote.ps1`.

> **Code Signing:** Free code signing for official GitHub Actions releases is provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org) *(program onboarding in progress — see [Code Signing Policy](SECURITY.md#code-signing-policy))*.

### Option B — Build & Test From Source
Requires [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) on Windows:
```powershell
dotnet build SvcPilot.sln -c Release
dotnet test SvcPilot.sln -c Release
dotnet run --project src/SvcPilot.App/SvcPilot.App.csproj
```

### Live Mode & Demo Mode
- **Live Mode (Default):** Open **Servers** → add servers (or **Import CSV / JSON** with Replace or Merge/Deduplicate — see [servers.example.json](servers.example.json)). If running from a workstation whose Windows user isn't a server admin, click **Connect As...**. Then click **Scan** on **Services**.
- **Demo Mode (Optional):** Click the bottom-left **Live Mode** card (or toggle in **Settings**) anytime to practice safely with simulated `CONTOSO` servers.
- Always run **Dry-Run Preview** first, and use **Canary Mode** when testing live rotations on a single server first.

---

## Architecture

```text
SvcPilot/
├── src/
│   ├── SvcPilot.Core/      # Reusable .NET 8 Windows library (WMI, SQL WMI, AD, DPAPI, Waves/Circuit-Breaker Batch Engine, Automation)
│   ├── SvcPilot.App/       # 100% Offline .NET 8 WPF Fluent Desktop UI (MVVM + Constructor DI)
│   └── SvcPilot.Service/   # Headless .NET 8 Windows Service for unattended VM Friday rotations & Outlook/SMTP alerting
├── scripts/                # Self-healing Windows Service installer/uninstaller & SHA-256-verified WinRM remote updater
├── docs/                   # VM Automation Service deployment & controlled lab validation guides
├── tests/
│   └── SvcPilot.Tests/     # 186 xUnit tests (wave auto-classifier, recipient CSV parsing, background staged updates, SHA-256 verification, crash recovery, reconciliation, preflight, real Windows WMI integration, VM config/controller, waves, retry, circuit breakers, automation, locks, DPAPI, SQL safety)
├── assets/
│   ├── icon-512.png        # App icon
│   ├── social-preview.jpg  # GitHub Social Preview banner (1280x640)
│   └── screenshots/        # Demo Mode UI screenshots
├── servers.example.json    # Sample server inventory template
├── CHANGELOG.md            # Release history
├── SECURITY.md             # Credential handling & security policy
├── CONTRIBUTING.md         # Contribution & PR guide
└── LICENSE                 # GNU GPLv3 License
```

---

## Roadmap

See [CHANGELOG.md](CHANGELOG.md) for full release history.

- **v2.4 (Current):** 1-click **`Auto-Assign Waves`** (automatic SQL DB → ERP/BI App → Edge tier classification after scan), clean sidebar without permanent `Live Mode` clutter, title-only toggles, compact inline **`✓ Verified` / `✓ Connected`** credential badges, and zero sample placeholder defaults in live inputs.
- **v2.3:** Streamlined **VM Automation** UI with live **Verify AD** & **Verify SMTP** (STARTTLS + `AUTH LOGIN` without sending email), vault auto-sync, removable **Recipient Chips + Smart CSV Import & Sample Template**, collapsible Advanced Schedule & Diagnostics, and concise enterprise UI copy.
- **v2.2:** Seamless **Background Staged Updates** — `SvcPilot.Service.exe` downloads & SHA-256-verifies new releases quietly in the background (zero update email spam) and shows a 1-click **`Update ready — Restart to Update`** card in the `SvcPilot.exe` sidebar (plus a live version badge and apply-on-exit when elevated) while keeping `SvcPilot.exe` 100% offline.
- **v2.1:** Safe enterprise remote updates — SHA-256-verified WinRM silent push script (`scripts/Update-SvcPilotRemote.ps1`) with active-rotation protection + `New-Service` Program Files hardening.
- **v2.0:** Unified Pro Windows Installer (`SvcPilot-Setup-vX.Y.Z-win-x64.exe` via Inno Setup 6) with Management VM vs. Admin Workstation roles + guided 4-Step **VM Automation Setup Wizard** (`--setup-wizard`).
- **v1.9:** Visual **VM Automation** tab inside `SvcPilot.exe` (zero manual JSON editing or PowerShell prompts), 1-click Server Sync, masked DPAPI vault dialogs, and live CLI output console.
- **v1.8:** Cross-server Execution Waves (DB → App/ERP → Edge), Smart Transient Retry & 3-Level Circuit Breakers, write-ahead vault durability, crash-safe partial-failure reconciliation, preflight lockout-risk scanner, Windows Event Log auditing, and headless `SvcPilot.Service.exe` VM Windows Service.
- **v1.7:** Isolated per-server scanning, Network Profiles (Office LAN vs. VPN), Strong Password Generator & Strong-only AD rotation policy, manual scan on launch by default, Live AD expiry fix, mixed gMSA skip fix, and 50-server / 1,000-service scale optimizations + Stress Lab.
- **v1.6:** Team Distributed Locking (always-on local mutex, zero-share Server WMI lease locks + optional Coordinator Server, SMB Shared Folder atomic locks, background heartbeat renewal, Active Team Locks inspector & Force Unlock), Single-Instance App Mode, and GNU GPLv3 relicensing.
- **v1.5:** Studio-grade HD SvcPilot branding, multi-keyword service name filtering, Server filter dropdown, click-to-sort columns, opt-in auto-elevation, hybrid parallel-across-servers / sequential-per-server batch engine, DPAPI Remember Me, strict SQL WMI safety guard, and 1-step AD rotation.
- **v1.9 (Planned):** On-demand Server Diagnostics (Active RDP Sessions, recent service events `7036`/`7040`/`7045`, Bad-Password / Lockout Hunter `4625`/`4740`), Windows Scheduled Tasks & IIS App Pools, and AD OU server import.

---

## Contributing

Forks, issues, and pull requests are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

- Report bugs or suggest features using the GitHub Issue templates (please sanitize all internal server/domain names first).
- See [SECURITY.md](SECURITY.md) for credential-handling guarantees and vulnerability reporting.

---

## License

GNU General Public License v3.0 (GPLv3) — see [LICENSE](LICENSE). Free to use, audit, and contribute; modified or redistributed versions must remain open source under GPLv3 and preserve copyright attribution. Provided **AS IS** without warranty; always test in a staging environment before running batch updates against production servers.
