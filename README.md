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
- **Built-in Demo / Simulation Mode:** Explore every workflow safely with sample `CONTOSO` servers without touching real infrastructure.

---

## Security Guarantees

See [SECURITY.md](SECURITY.md) for the complete security policy:

- **Zero plaintext password persistence:** Batch passwords are never saved; optional **Remember me** uses per-user **Windows DPAPI** (`%LocalAppData%\SvcPilot\connectas.dpapi`).
- **In-memory zeroing:** Owned `char[]` and decrypted `byte[]` buffers are cleared (`Array.Clear`) immediately in `finally` / `Dispose()` blocks.
- **Local operational files kept out of Git:** Server lists (`servers.json`), settings, DPAPI files, diagnostics logs, and CSV audit logs live in `%LocalAppData%\SvcPilot` and are excluded via `.gitignore`.
- **Zero telemetry:** No outbound internet connections; all traffic stays strictly inside your local Windows domain.

---

## Quick Start

### Option A — Download Portable Release *(Recommended — No .NET Install Required)*
1. Download `SvcPilot-v1.7.0-win-x64.zip` (or the standalone `.exe`) from [**GitHub Releases**](https://github.com/m7md3bbas/SvcPilot/releases/latest).
2. Verify the download hash against `SHA256SUMS.txt`.
3. Extract and run `SvcPilot.exe` (no installation needed).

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
│   ├── SvcPilot.Core/   # Reusable .NET 8 Windows library (WMI, SQL WMI, AD, DPAPI, Batch Engine)
│   └── SvcPilot.App/    # .NET 8 WPF Fluent Desktop UI (MVVM + Constructor DI)
├── tests/
│   └── SvcPilot.Tests/  # 74 xUnit tests (matching, concurrency, 50x20 scale stress, profiles, team locks, DPAPI, SQL safety)
├── assets/
│   ├── icon-512.png                # App icon
│   ├── social-preview.jpg          # GitHub Social Preview banner (1280x640)
│   └── screenshots/                # Demo Mode UI screenshots
├── servers.example.json            # Sample server inventory template
├── CHANGELOG.md                    # Release history
├── SECURITY.md                     # Credential handling & security policy
├── CONTRIBUTING.md                 # Contribution & PR guide
└── LICENSE                         # GNU GPLv3 License
```

---

## Roadmap

See [CHANGELOG.md](CHANGELOG.md) for full release history.

- **v1.7 (Current):** Isolated per-server scanning (auto-scan new servers without resetting others, inline Scan per row, ghost-service cleanup), Network Profiles (Office LAN vs. VPN with isolated server lists & per-profile DPAPI Connect As), Cancel Scan, mid-batch close guard, and end-to-end UX polish.
- **v1.6:** Team Distributed Locking (always-on local mutex, zero-share Server WMI lease locks + optional Coordinator Server, SMB Shared Folder atomic locks, background heartbeat renewal, Active Team Locks inspector & Force Unlock), Single-Instance App Mode, and GNU GPLv3 relicensing.
- **v1.5:** Studio-grade HD SvcPilot branding, multi-keyword service name filtering, Server filter dropdown, click-to-sort columns, opt-in auto-elevation, hybrid parallel-across-servers / sequential-per-server batch engine, DPAPI Remember Me, strict SQL WMI safety guard, and 1-step AD rotation.
- **v1.8 (Planned):** Windows Scheduled Tasks & IIS Application Pools discovery/updates, Active Directory OU server import, System Tray monitor, and optional CLI (`SvcPilot.Cli`).

---

## Contributing

Forks, issues, and pull requests are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

- Report bugs or suggest features using the GitHub Issue templates (please sanitize all internal server/domain names first).
- See [SECURITY.md](SECURITY.md) for credential-handling guarantees and vulnerability reporting.

---

## License

GNU General Public License v3.0 (GPLv3) — see [LICENSE](LICENSE). Free to use, audit, and contribute; modified or redistributed versions must remain open source under GPLv3 and preserve copyright attribution. Provided **AS IS** without warranty; always test in a staging environment before running batch updates against production servers.
