# Rotation Rollback & Recovery Runbook

Use this runbook when a rotation, a service update, or a SvcPilot upgrade goes wrong. Keep a printed or offline copy next to the management VM.

> [!IMPORTANT]
> SvcPilot does **not** keep the previous AD password once the change succeeds. Recovery always moves **forward**: read the current password from the vault and apply it where it is missing. You cannot roll AD back to the old password.

---

## 0. Before You Start

| Item | Location / Command |
|---|---|
| Data folder | `C:\ProgramData\SvcPilot` (or the instance folder from `-DataDirectory`) |
| Active job | `active-job.json` (present = a rotation is still in progress or awaiting reconciliation) |
| Audit CSVs | `AuditLogs\` under the data folder |
| Upgrade snapshots | `Backups\upgrade_YYYYMMDD_HHMMSS\` (saved automatically before service upgrades) |
| Logs | `Logs\` under the data folder, plus Windows Application Event Log (source `SvcPilotService`) |
| Current status | `SvcPilot.Service.exe --health` |
| Current password | `SvcPilot.Service.exe --reveal-ad-password` (Administrator, audited as Event ID `4001`) |

Log on with a **separate, non-rotating admin account**. Never log on with the rotating service account. For multi-AD instances (`SvcPilotService-<InstanceName>`), append `--config C:\ProgramData\SvcPilot-<InstanceName>\automation.json` to every `SvcPilot.Service.exe` command below.

---

## 1. Stop Automation (Freeze)

Do this first in every scenario so nothing else changes while you work.

```powershell
Get-Service SvcPilotService, 'SvcPilotService-*' -ErrorAction SilentlyContinue | Stop-Service -Force
Get-Service SvcPilotService, 'SvcPilotService-*' -ErrorAction SilentlyContinue | Set-Service -StartupType Disabled
```

SCM recovery restarts the worker only after a crash, not after a clean stop. Setting it to `Disabled` also blocks reboots from restarting it.

---

## 2. Identify the Situation

Run `SvcPilot.Service.exe --health` and check the last report email or Event ID.

| Signal | Situation | Go to |
|---|---|---|
| `[SvcPilot ABORTED]`, Event `2003`, no `active-job.json` | Stopped **before** AD changed | §3 |
| `[SvcPilot ACTION REQUIRED]`, Event `2001` / `2002`, `active-job.json` present | AD changed, some services not updated | §4 |
| Worker crashed or VM rebooted mid-run | Unknown phase | §5 |
| Account locks out after rotation | Unknown password consumer | §6 |
| `vault.dpapi` missing, corrupt, or VM lost | Vault loss | §7 |
| Problem started right after a SvcPilot upgrade | Bad upgrade | §8 |

---

## 3. Aborted Before AD Change

Nothing changed in AD or on any server. The old password is still valid.

1. Fix the cause shown in the report (unreachable server, lock held, missing vault secret).
2. Run `SvcPilot.Service.exe --preflight-check` until it is clean.
3. Re-enable automation (§9).

---

## 4. Partial Failure (AD Changed, Some Services Not Updated)

Services that were not updated still hold the **old** password and will fail at their next logon or restart.

1. **Preferred: let reconciliation finish.** Fix connectivity to the failed servers, then run:
   ```powershell
   SvcPilot.Service.exe --run-once
   ```
   It updates only the remaining services with the same vaulted password and does **not** rotate AD again. Repeat until `active-job.json` is gone and a `[SvcPilot RECONCILED]` email arrives.
2. **Manual fallback** (server stays unreachable for SvcPilot):
   1. `SvcPilot.Service.exe --reveal-ad-password` and copy the password.
   2. On each failed server, update the service logon password (SvcPilot desktop **Services** page, `services.msc`, or SQL Server Configuration Manager for SQL services). Restart only services that were running before.
   3. Run `--run-once` again so the job records the services as complete, or rescan in the desktop app to confirm.
3. Check the audit CSV and confirm every service is listed as updated and `Running` (or intentionally `Stopped`).

---

## 5. Crash or Reboot Mid-Rotation

The worker recovers automatically on restart using `active-job.json` and the `ad_account_pending` vault slot:

- If AD still accepts the **previous** password, the pending job is cleared and nothing changed.
- If AD accepts the **pending** password, it is promoted to the active slot and the job continues as a partial failure (§4).

Steps:

1. Do **not** delete `active-job.json` or `vault.dpapi`.
2. Run `SvcPilot.Service.exe --run-once` interactively and read its output.
3. Continue with §3 or §4 based on the result.

---

## 6. Account Lockouts After Rotation

Something outside the services list is still using the old password.

1. On the PDC emulator, find Security Event ID **4740** for the account. The *Caller Computer Name* is the source.
2. Common sources: Scheduled Tasks, IIS application pools, SSRS data sources, SQL linked servers and SQL Agent proxies, mapped drives, disconnected RDP sessions, application config files.
3. Update the source with the password from `--reveal-ad-password`, or remove it.
4. Unlock the account in Active Directory Users and Computers.
5. Add the finding to the non-service consumer list and re-run `--preflight-check` before the next rotation.

---

## 7. Vault Loss (Password Unknown)

1. A domain administrator resets the account password in AD to a new strong value.
2. On the management VM (Administrator):
   ```powershell
   SvcPilot.Service.exe --set-ad-password
   SvcPilot.Service.exe --verify-ad-auth
   ```
3. Push the password to all services using the SvcPilot desktop **Services** page (batch update, AD change disabled).
4. Remove any stale `active-job.json` **only after** every service has been confirmed on the new password.
5. Restore `vault.dpapi` backups (including `Backups\upgrade_*\vault.dpapi`) only on the **same machine**: DPAPI machine keys do not move between VMs.

---

## 8. Bad SvcPilot Upgrade

Configuration, vault, and job files under `C:\ProgramData\SvcPilot` are kept on uninstall.

1. Freeze automation (§1) and confirm `active-job.json` is absent (or resolve it first via §4).
2. Uninstall the current version from *Apps & features*.
3. Install the previous `SvcPilot-Setup-vX.Y.Z-win-x64.exe` after checking its SHA-256 against `SHA256SUMS.txt` and its Authenticode signature:
   ```powershell
   SvcPilot.Service.exe --inspect-signature .\SvcPilot-Setup-vX.Y.Z-win-x64.exe
   ```
   *(If `SvcPilot.Service.exe` is already uninstalled, check with `Get-AuthenticodeSignature .\SvcPilot-Setup-vX.Y.Z-win-x64.exe`.)*
4. If config files need restoration, recover them from the latest `Backups\upgrade_*\` snapshot on the same VM.
5. Run `--health` and `--preflight-check`, then re-enable automation (§9).
6. Set `UpdateCheck.AutoDownloadInBackground` to `false` until the fixed release is available.

---

## 9. Re-Enable Automation

```powershell
$services = Get-Service SvcPilotService, 'SvcPilotService-*' -ErrorAction SilentlyContinue
foreach ($svc in $services) {
    sc.exe config $svc.Name start= delayed-auto | Out-Null
    Start-Service -Name $svc.Name
}
SvcPilot.Service.exe --health
```

---

## 10. After Every Incident

- Attach the audit CSV, report email, and Event Log export to the incident ticket.
- Record the root cause and the time from detection to recovery.
- Update the lab test plan if a new failure mode was found.
