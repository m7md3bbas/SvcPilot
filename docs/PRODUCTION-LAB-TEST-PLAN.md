# Controlled Windows / Active Directory Lab Validation Plan

> **Important:** Automated unit tests and localhost WMI checks verify code logic and local WMI queries, **not** your specific Active Directory policies, firewalls, SQL Server instances, or ERP dependencies. Do **not** enable unattended rotation on a production service account until every scenario below passes in a controlled lab.

---

## 1. Lab Setup (Zero Impact on Production)

1. **Create a dedicated test-only AD account** (e.g., `CONTOSO\svc_svcpilot_test`) with:
   - `User cannot change password` = **Unchecked**
   - `Password never expires` = **Unchecked** (assign a test expiry policy if available)
   - Local Administrator / Log on as a service rights on **2 test VMs** (`LAB-SQL-01` in Wave 1, `LAB-APP-01` in Wave 2).
   - **Never** use a production account or an account you personally use for RDP logins during lab testing.
2. **Create realistic test workloads running under `svc_svcpilot_test`:**
   - **Test Service A (`Running`, `Automatic`)** on `LAB-SQL-01` (Wave 1) + **Test Dependent Service B (`Running`, `Automatic`, depends on A)** using the **same** account (validates shared-account deferred dependent restart!).
   - **Test Service C (`Stopped`, `Manual`)** and **Test Service D (`Stopped`, `Disabled`)** on `LAB-APP-01` (validates SvcPilot updates their passwords without unexpectedly starting them!).
   - **Test Scheduled Task** (and optional **Test IIS App Pool**) running under `svc_svcpilot_test` (validates `--preflight-check` lockout-risk detection!).
3. **Install `SvcPilot.Service.exe`** on a test management VM using Administrator PowerShell:
   ```powershell
   .\Install-SvcPilotService.ps1 -InstanceName "Lab" -DataDirectory "C:\ProgramData\SvcPilot-Lab"
   ```

---

## 2. Mandatory Lab Verification Scenarios

| # | Scenario | How to Trigger | Required Pass Criteria |
|---|---|---|---|
| **1** | **Read-Only Preflight & Lockout-Risk Audit** | Run `SvcPilot.Service.exe --preflight-check --config C:\ProgramData\SvcPilot-Lab\automation.json` | Reports AD expiry, validates vaulted password, confirms all servers reachable, flags the test Scheduled Task / IIS App Pool under `[WARN] [LockoutRisk]`. Zero AD/service changes occur. Remove the test Scheduled Task/App Pool before Scenario 2. |
| **2** | **Clean End-to-End Rotation** | Run `--force-rotate --config ...` | AD password changes; Wave 1 (`Service A` → `Service B`) updates & restarts cleanly before Wave 2; `Manual` & `Disabled` services remain `Stopped` with updated credentials; 60s verification passes; Event Viewer logs Event ID `1010`; Outlook receives green `[SvcPilot OK]` email with audit CSV; `active-job.json` is cleared. |
| **3** | **Offline Server Pre-Flight Abort** | Block WMI / stop `LAB-APP-01` before running `--force-rotate` | Rotation aborts **before** touching AD; AD password stays unchanged; `[SvcPilot ABORTED]` email names `LAB-APP-01`; `ad_account_pending` is cleaned up. |
| **4** | **Partial Failure + Automatic Reconciliation** | Let Wave 1 (`LAB-SQL-01`) succeed, then cut network to `LAB-APP-01` mid-run (or stop Winmgmt on `LAB-APP-01`) | Wave 1 succeeds; `LAB-APP-01` fails; `active-job.json` stays on disk; High-Priority `[SvcPilot ACTION REQUIRED]` email arrives. Restore `LAB-APP-01` and run `--run-once` (or wait for next tick): **AD is NOT rotated a second time**, `LAB-SQL-01` is NOT re-touched, ONLY `LAB-APP-01` updates using the **same vaulted password**, `[SvcPilot RECONCILED]` email arrives, and `active-job.json` clears. |
| **5** | **Hard Process Kill / Crash Recovery** | Kill `SvcPilot.Service.exe` in Task Manager while running | Windows SCM restarts the service automatically within **5 seconds**; if killed mid-rotation, the restarted worker recovers from `active-job.json` + `ad_account_pending` / `vault.dpapi` without losing the password. |
| **6** | **AD Account Lockout Alert** | Lock out `svc_svcpilot_test` in AD and run `--run-once` | Rotation does NOT attempt updates; `[SvcPilot CRITICAL]` email arrives immediately; Event Viewer logs Event ID `2003`. |
| **7** | **Privileged Password Reveal & Health Check** | Run `--reveal-ad-password` and `--health` as Administrator, then try `--reveal-ad-password` as a standard non-admin user | Admin reveal prints the current password and logs **Event ID `4001`** in Application Event Log; non-admin user is denied; `--health` prints `Overall Health : HEALTHY` (exit code `0`). |
| **8** | **SMTP Failure Isolation** | Temporarily point `SmtpHost` to an invalid hostname and run `--force-rotate` | Rotation and service updates STILL succeed completely, new password is safe in `vault.dpapi`, `--reveal-ad-password` works, and SMTP failure is logged cleanly without crashing the worker. |

---

## 3. Pre-Production Go-Live Sign-Off Checklist

- [ ] All 8 lab scenarios passed with evidence (audit CSVs, Event Viewer screenshots, Outlook emails).
- [ ] All non-service consumers of the production account have been audited & documented (Scheduled Tasks, IIS App Pools, SSRS data sources, ERP/AX Business Connector proxy, SQL linked servers, mapped drives, disconnected RDP sessions).
- [ ] At least **2 IT administrators** have separate non-rotating admin accounts to log into the management VM and run `--reveal-ad-password`.
- [ ] Eligible SQL 2012+ and Windows services have been evaluated for migration to **gMSA** so manual rotation is minimized over time.
- [ ] `C:\ProgramData\SvcPilot` NTFS ACLs verified (`SYSTEM` + `Administrators` only) and VM backup/snapshot policy is active.
- [ ] Monitoring checks `SvcPilot.Service.exe --health` (or Windows Event Log IDs `2001`, `2002`, `2003`, `3001`, `4001`).
