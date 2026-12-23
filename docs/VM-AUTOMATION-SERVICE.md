# SvcPilot Automation Service (VM Unattended Rotation Guide)

`SvcPilot.Service.exe` is the headless Windows Service companion to the `SvcPilot.exe` desktop app. It runs 24/7 on a dedicated IT management VM, starts automatically on OS boot (with no user logged in), automatically restarts within **5 seconds** if killed or crashed, and performs safe unattended Friday password rotations with post-rotation verification and Outlook / Exchange / Microsoft 365 email reports.

> **Why two executables?**
> Keeping SMTP email alerting exclusively inside `SvcPilot.Service.exe` keeps the portable `SvcPilot.exe` desktop app **100% offline**.

> **Recommended — 1-Click Pro Installer & Guided Setup Wizard (No JSON or PowerShell Needed!):**
> Run **`SvcPilot-Setup-v2.1.0-win-x64.exe`** on your Management VM, choose **Management VM (Desktop App + Always-On Automation Service)**, and click **Finish**. It installs both binaries cleanly to `C:\Program Files\SvcPilot\`, creates your Desktop shortcut, locks `C:\ProgramData\SvcPilot` NTFS permissions, starts `SvcPilotService`, and launches the guided **4-Step VM Automation Setup Wizard** automatically!

---

## 1. Manual / CLI Setup on Your Management VM (Optional Alternative)

1. Place `SvcPilot.Service.exe` and `scripts\Install-SvcPilotService.ps1` in a folder on your IT management VM (e.g., `C:\Tools\SvcPilotService\`).
2. Open an **Administrator PowerShell** window and install the Windows Service:
   ```powershell
   cd C:\Tools\SvcPilotService
   .\Install-SvcPilotService.ps1
   ```
   This automatically:
   - Locks `C:\ProgramData\SvcPilot` NTFS permissions to **`SYSTEM` + `Administrators` only**
   - Creates starter `C:\ProgramData\SvcPilot\automation.json` and `servers.json`
   - Registers **`SvcPilotService`** as **Automatic (Delayed Start)**
   - Configures Windows SCM auto-recovery (**restarts in 5s → 15s → 60s** if killed or crashed)

3. Copy your `servers.json` (with `ExecutionWave`: `1` = SQL/DB, `2` = ERP/App, `3` = Edge) into `C:\ProgramData\SvcPilot\servers.json`.

4. Edit `C:\ProgramData\SvcPilot\automation.json`:
   - Set `"Enabled": true`
   - Set `"TargetAccount": "DOMAIN\\svc_account"`
   - Confirm schedule (`"PreferredRotationDay": "Friday"`, `"RotationWindowStartHour": 2`, `"RotationWindowEndHour": 5`, `"RotateOnPreferredDayWhenDaysLeftAtMost": 7`)
   - *(Optional for large 20+ server fleets)* Tune `"MaxParallelServers"` (default `4`, max `16`) and `"Resilience.PostAdChangeReplicationDelayMs"` (default `5000` ms)
   - Configure `"Email"` (`Enabled: true`, `SmtpHost`, `SmtpPort`, `UseStartTls`, `FromAddress`, `ToAddresses`, `SmtpUsername`)
   - *(Optional)* `"IncludeNewPasswordInEmail"` defaults to `false` (recommended — status & error reports only; admins can run `--reveal-ad-password` on the VM). Only set to `true` if your IT team explicitly accepts receiving rotated passwords in internal email.
   - Diagnostics logs are written automatically to `C:\ProgramData\SvcPilot\Logs\diagnostics.log` and CSV audit reports to `C:\ProgramData\SvcPilot\AuditLogs\`.

5. Store encrypted passwords in the NTFS-hardened DPAPI machine vault (`vault.dpapi` — never written to `automation.json`):
   ```powershell
   .\SvcPilot.Service.exe --set-ad-password
   .\SvcPilot.Service.exe --set-smtp-password
   ```
   *(If you use a separate admin account for WMI connections, also run `--set-connectas-password`.)*

6. Run read-only preflight check (verifies AD, WMI, SQL WMI, Scheduled Tasks & IIS App Pools), verify Outlook/SMTP email delivery, and test safely in Demo Mode:
   ```powershell
   .\SvcPilot.Service.exe --preflight-check
   .\SvcPilot.Service.exe --test-email
   .\SvcPilot.Service.exe --force-rotate --demo
   .\SvcPilot.Service.exe --health
   ```

> **Multiple Active Directories:** Run completely isolated Windows Services per AD using `-InstanceName`:
> ```powershell
> .\Install-SvcPilotService.ps1 -InstanceName "AD2" -DataDirectory "C:\ProgramData\SvcPilot-AD2"
> ```
> Before enabling unattended production rotation, complete every scenario in [Controlled Lab Validation Plan](PRODUCTION-LAB-TEST-PLAN.md).

---

## 2. How Friday Rotation Protects Production

1. **Schedule Check:** Runs every `CheckIntervalMinutes` (default 30 min). Rotates during your Friday window whenever `DaysLeft <= 7` (catching mid-week expiries on the prior Friday) and sends an urgent alert if `DaysLeft <= 2` outside Friday or if the account is locked out.
2. **Pre-Flight Reachability Gate:** Scans every enabled server first. If **any** server is offline, rotation aborts **before touching Active Directory** and emails the exact unreachable server(s).
3. **Crash-Safe Strong Rotation:** Generates a 20-character AD & SQL-safe Strong password, rotates Active Directory, and immediately writes the new password to encrypted `vault.dpapi` **before** updating services.
4. **Wave Execution + Smart Retry + 3-Level Circuit Breaker:** Updates Wave 1 (Databases) → stabilization pause → Wave 2 (ERP/App) → Wave 3 (Edge), retrying transient faults up to 2× while never retrying logon errors and halting downstream waves if a database server fails.
5. **60-Second Post-Rotation Verification:** Waits 60 seconds after updates, re-scans all updated servers, auto-retries any stopped Automatic service once, exports the audit CSV, and emails the IT team a clean green success report or high-priority failure table with exact error reasons and suggested next steps.

---

## 3. Operational Commands

| Command | Purpose |
| :--- | :--- |
| `SvcPilot.Service.exe --init-config` | Initialize `C:\ProgramData\SvcPilot\automation.json` & `servers.json` |
| `SvcPilot.Service.exe --set-ad-password` | Save/update rotating AD account password in `vault.dpapi` (Admin) |
| `SvcPilot.Service.exe --set-smtp-password` | Save/update SMTP password in `vault.dpapi` (Admin) |
| `SvcPilot.Service.exe --reveal-ad-password` | Audited reveal of current rotated AD password on the VM (Admin) |
| `SvcPilot.Service.exe --preflight-check` | Read-only check of AD, WMI, SQL WMI, Scheduled Tasks & IIS App Pools |
| `SvcPilot.Service.exe --health` | Check worker heartbeat, vault status, and active reconciliation jobs |
| `SvcPilot.Service.exe --check-update` | Read-only release update check (GitHub HTTPS or internal UNC `latest.json`) |
| `SvcPilot.Service.exe --test-email` | Send a test Outlook/SMTP email immediately |
| `SvcPilot.Service.exe --run-once` | Run one schedule evaluation cycle interactively |
| `SvcPilot.Service.exe --force-rotate --demo` | Run a safe simulated end-to-end rotation in Demo Mode |
| `scripts\Update-SvcPilotRemote.ps1` | Push a SHA-256-verified silent upgrade remotely to one or more VMs over WinRM |
| `scripts\Uninstall-SvcPilotService.ps1` | Stop and uninstall `SvcPilotService` |

---

## 4. Safe Remote Updates & Passive Release Alerts

To protect corporate endpoints from antivirus heuristics and prevent unattended restarts during active rotations, SvcPilot **never** auto-downloads or auto-executes unsigned installers from the internet. Instead, it combines two enterprise-safe mechanisms:

1. **Admin-Initiated Silent Remote Push (`scripts\Update-SvcPilotRemote.ps1`):**
   From your IT workstation (no internet required on target VMs):
   ```powershell
   .\scripts\Update-SvcPilotRemote.ps1 `
     -Computers "VM-MGMT-01","VM-MGMT-02" `
     -InstallerPath "C:\Downloads\SvcPilot-Setup-v2.1.0-win-x64.exe"
   ```
   - Automatically checks `SHA256SUMS.txt` (or `-ExpectedSha256`) locally **and** on the remote VM after transfer over WinRM (`Copy-Item -ToSession`).
   - Refuses to interrupt any VM that has an active in-progress rotation (`active-job.json`) unless `-Force` is passed.
   - Supports `-DryRun` to inspect installed versions and active jobs first without making changes.
   - Stops extra multi-AD `SvcPilotService-*` instances cleanly, runs `/VERYSILENT /NORESTART`, preserves `C:\ProgramData\SvcPilot*`, and restarts all services.

2. **Opt-In Passive Release Update Alerts (`SvcPilot.Service.exe --check-update`):**
   - Enable **Release Update Alerts (Read-Only)** in the Desktop **VM Automation** tab (or `"UpdateCheck": { "Enabled": true }` in `automation.json`).
   - Checks either the official HTTPS GitHub Releases API or an air-gapped internal UNC manifest (`\\FILESERVER\SvcPilotUpdates\latest.json`) once every 24 hours.
   - Emails IT **once per new version** with the changelog, installer SHA-256 hash, and ready-to-paste `Update-SvcPilotRemote.ps1` command, and logs Event ID `1020` in Windows Event Viewer.
