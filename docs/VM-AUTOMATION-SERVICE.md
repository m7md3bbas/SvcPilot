# SvcPilot Automation Service (VM Unattended Rotation Guide)

`SvcPilot.Service.exe` is the headless Windows Service companion to the `SvcPilot.exe` desktop app. It runs 24/7 on a dedicated IT management VM, starts automatically on OS boot (with no user logged in), automatically restarts within **5 seconds** if killed or crashed, and performs safe unattended Friday password rotations with post-rotation verification and Outlook / Exchange / Microsoft 365 email reports.

> **Why two executables?**
> Keeping SMTP email alerting exclusively inside `SvcPilot.Service.exe` keeps the portable `SvcPilot.exe` desktop app **100% offline**.

> **Recommended — 1-Click Pro Installer & Guided Setup Wizard (No JSON or PowerShell Needed!):**
> Run **`SvcPilot-Setup-v2.6.0-win-x64.exe`** on your Management VM, choose **Management VM (Desktop App + Always-On Automation Service)**, and click **Finish**. It installs both binaries cleanly to `C:\Program Files\SvcPilot\`, creates your Desktop shortcut, locks `C:\ProgramData\SvcPilot` NTFS permissions, starts `SvcPilotService`, and launches the guided **4-Step VM Automation Setup Wizard** automatically!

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
> Before enabling unattended production rotation, complete every scenario in [Controlled Lab Validation Plan](PRODUCTION-LAB-TEST-PLAN.md) and review [Rotation Rollback & Recovery Runbook](ROLLBACK-RUNBOOK.md).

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
| `SvcPilot.Service.exe --inspect-signature <installer.exe>` | Inspect Authenticode signer, SHA-1/SHA-256 thumbprints, and update signing policy |
| `SvcPilot.Service.exe --verify-ad-auth` | Read-only live AD credential & password expiration verification |
| `SvcPilot.Service.exe --verify-smtp-auth` | Live SMTP STARTTLS + `AUTH LOGIN` check (sends no email) |
| `SvcPilot.Service.exe --test-email` | Send a test Outlook/SMTP email immediately |
| `SvcPilot.Service.exe --send-batch-report <json>` | Send IT email report & Event Log audit for a completed manual desktop batch |
| `SvcPilot.Service.exe --run-once` | Run one schedule evaluation cycle interactively |
| `SvcPilot.Service.exe --force-rotate --demo` | Run a safe simulated end-to-end rotation in Demo Mode |
| `scripts\Update-SvcPilotRemote.ps1` | Push a SHA-256- and publisher-verified silent upgrade remotely over WinRM |
| `scripts\Sign-SvcPilotFiles.ps1` | Authenticode-sign SvcPilot binaries and installers with SHA-256 + RFC 3161 timestamp |
| `scripts\Uninstall-SvcPilotService.ps1` | Stop and uninstall `SvcPilotService` |

---

## 4. Automatic Background Updates & Remote Fleet Rollouts

1. **Automatic Background Download + "Restart to Update" (Default on Management VMs):**
   - `SvcPilotService` checks for new releases quietly in the background every 6 hours (HTTPS GitHub Releases or an internal UNC `\\FILESERVER\SvcPilotUpdates\latest.json` manifest) with **zero update email spam**.
   - Downloads the installer into `C:\ProgramData\SvcPilot\Updates\` (NTFS-locked to `SYSTEM`/`Administrators` for write, read-only for `Users`) and **strictly verifies its 64-char SHA-256 digest** against `SHA256SUMS.txt` before staging.
   - **Optional Authenticode publisher pinning (recommended for production):** Inspect a signed installer with `SvcPilot.Service.exe --inspect-signature <installer.exe>` and add its SHA-1 or SHA-256 thumbprint to `UpdateCheck.TrustedPublisherThumbprints` (or set `UpdateCheck.RequireSignedInstaller: true`) in `automation.json`. Both `SvcPilot.Service.exe` (at staging time) and `SvcPilot.exe` / the detached upgrade script (at apply time) refuse unsigned, untrusted, or differently signed installers, and fail closed on malformed thumbprints.
   - When ready, `SvcPilot.exe` shows an **`Update ready: vX.Y.Z` → `[ Restart to Update ]`** card in the left sidebar (while keeping `SvcPilot.exe` 100% offline). Clicking **Restart to Update** verifies no AD rotation is active, applies the upgrade silently, and reopens `SvcPilot.exe` on the new version (or close an elevated window to apply on exit).

2. **Admin-Initiated Silent Remote Push (`scripts\Update-SvcPilotRemote.ps1`):**
   For air-gapped or batch multi-VM rollouts from your IT workstation:
   ```powershell
   .\scripts\Update-SvcPilotRemote.ps1 `
     -Computers "VM-MGMT-01","VM-MGMT-02" `
     -InstallerPath "C:\Downloads\SvcPilot-Setup-v2.2.0-win-x64.exe"
   ```
   - Automatically checks `SHA256SUMS.txt` (or `-ExpectedSha256`) locally **and** on the remote VM after transfer over WinRM (`Copy-Item -ToSession`). Pass `-TrustedPublisherThumbprint <sha1-or-sha256>` to enforce Authenticode publisher pinning before transfer.
   - Refuses to interrupt any VM that has an active in-progress rotation (`active-job.json`) unless `-Force` is passed, and verifies `SvcPilotService=Running` after upgrade.
