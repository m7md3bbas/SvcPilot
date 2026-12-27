# Changelog

All notable changes to **SvcPilot** are documented in this file.

## [2.7.0] - 2026-12-27
### Added
- **Per-Service Health & Rotation Policy (`Must Run` / `Password Only` / `Excluded` + Smart Defaults):**
  - Added `ServicePolicyResolver` with smart defaults (`Automatic` and `Running` services default to `MustRun`; stopped `Manual`/`Disabled` services default to `PasswordOnly`), host alias/FQDN & wildcard (`*`) matching, and lockout/dependency conflict detection.
  - `PasswordOnly` services rotate credentials safely without restarting, without failing post-rotation health verification, and without trapping reconciliation loops on non-critical failures.
  - Added a split **Service Health & Rotation Policy** UI in **VM Automation** (Server dropdown + live IP/Server/Service search + multi-select checkboxes + bulk apply + separate **Active Policy Rules** panel), a one-time dismissible upgrade banner + smart **Blue (New) / Red (Incomplete Job)** sidebar indicator dot, and proactive `[PolicyTip]` preflight warnings for stopped `Automatic` services.
- **Unified Anti-Spam Alert Engine & Stale-Job Deadlock Prevention (`AlertThrottleService`):**
  - Replaced single global alert cooldowns with independent per-category + fingerprint throttling (`Aborted` deduplicated per 12h; `Critical` lockout alerts always break through immediately and cap at 1 reminder/24h; `Urgent` expiry capped at 1 reminder/24h).
  - Stopped infinite 6-hour `[SvcPilot INCOMPLETE JOB]` email loops: intermediate reconciliation retries stay silent, escalated jobs cap at `MaxEscalationEmails` (default `2`, configurable `1–5`), and stale escalated jobs never silence AD lockout/expiry alerts or deadlock the next scheduled rotation window.
  - Reconciliation now auto-resolves failed services that were removed, reassigned off `TargetAccount`, or marked `Excluded`, and fixes escalated email summaries previously showing `across 0 server(s) (0 wave(s))`.
- **1-Click Incomplete Job Recovery & Audited Dismissal (`--reconcile-only`, `--dismiss-active-job`):**
  - Added **`Retry Remaining Now`**, **`Set Password Only & Dismiss`**, **`Exclude Failed & Dismiss`**, and **`Dismiss Job`** buttons in the VM Automation incomplete-job banner (recording Event ID `1012` + `job-history.jsonl` audit entries).

## [2.6.0] - 2026-12-26
### Added & Fixed
- **Automatic SQL Server WMI UPN Normalization (`user@domain` → `DOMAIN\username`):** `WmiServiceUpdater` now resolves UPN service accounts (e.g., `Dynamics365@oilsandgrains.com`) into authoritative down-level `NETBIOS_DOMAIN\sAMAccountName` format before invoking `SqlService.SetServiceAccount` (via Windows LSA SID translation → Active Directory `msDS-PrincipalName` → NetBIOS prefix fallback, with a 5-minute TTL cache) so SQL Engine, Agent, SSAS, SSRS, and SSIS services update cleanly even when previously configured with UPNs.
- **Full WMI Exception Diagnostics & Non-Retryable Invalid-Config Classification:** Fixed blank `Update failed: ` messages when SQL WMI throws an empty-message `ManagementException` by surfacing `ManagementException.ErrorCode`, `__ExtendedStatus` (`Description`, `StatusCode`, `ParameterInfo`), and `HResult`; added `FailureCategory.InvalidConfiguration` so Win32 `87` / `1057` / `1060` and `0x80041008` fail fast without pointless retries or tripping unrelated circuit breakers.
- **Preferred Rotation Window Threshold Up to 50 Days:** Raised `RotateOnPreferredDayWhenDaysLeftAtMost` consistently from `30` to `50` days (`AutomationConfig.MaxRotateWhenDaysLeft = 50`) across the UI setter, config loader, and `RotationScheduleEvaluator`.

### Performance & Scalability
- **5x–20x Faster Server Scans (`O(M)` Dependents + Parallel SQL WMI Discovery):** `WmiServiceScanner` now queries `Win32_Service` first and resolves `DependentServices` only for matched services (eliminating ~300 OS-wide SCM RPC calls and native handles per server), overlaps SQL WMI discovery concurrently, and introduces lightweight `ScanServerStatesOnlyAsync` for post-rotation verification.
- **Pooled WMI Scopes, Direct CIM Binding & Adaptive Polling:** `WmiServiceUpdater` now reuses connected `ManagementScope` instances across a server batch (`3M–4M` → `1–2` DCOM connects per server), binds `Win32_Service.Name='...'` directly, removes redundant post-start `QueryLiveState` round-trips, and replaces fixed `500ms` polling with adaptive `100ms → 250ms → 500ms` polling.
- **DAG Layer Parallel Restarts & Parallel Dependent Stop/Start:** `BatchOrchestrator` builds `O((M + E) log M)` topological layers (ensuring SQL Engine completes before co-located SQL Agent/SSRS/SSAS/SSIS) and serializes fast credential config writes while restarting independent sibling services (and same-depth dependents) up to 4-way concurrently.
- **Single-Session Parallel WMI Locks & `O(1)` Streaming/Filtering:** Combined WMI registry lock Read+Write / Renew / Release into a single `StdRegProv` connection with 8-way parallel server lock acquisition & rollback, replaced `O(S × N)` / `O(F²)` checkpoint & failure lookups with `O(1)` indexes, pre-parsed WPF search terms for zero per-row filter allocations, and switched `AuditLogger` CSV exports to atomic `O(1)`-memory `StreamWriter` streaming.

## [2.5.1] - 2026-12-25
### Fixed & Hardened
- **Ambiguous AD Password Change Protection:** When `ChangePassword` fails after a transient DC drop, `ActiveDirectoryService` checks whether the fallback DC already accepted the new password, and `AutomationCycleRunner` verifies the old vs. pending password against AD before ever deleting `ad_account_pending` — preventing password loss on mid-call network drops.
- **SQL Server WMI Return Code Decoding:** `WmiServiceUpdater` now decodes decimal Win32 HRESULTs from `SqlService.SetServiceAccount` (e.g., `2147942405` / `0x80070005` Access Denied, `2147943469` / `1069` Logon Failure, `2147943726` / `1326` Bad Password, `2147944309` / `1909` Locked Out) and sets an explicit 120s WMI invoke timeout so auth errors immediately trip the Auth Circuit Breaker with zero retries.
- **Reconciliation & Non-Prod Wave Isolation:** Reconciliation passes now disable the cross-wave breaker so a persistent single-service failure in Wave 1 cannot permanently block Wave 2/3 servers from receiving the already-rotated password; `WaveAutoClassifier` also places non-production (`Test`, `Dev`, `UAT`, `QA`, `Staging`, `Lab`) hosts into Wave 3 to protect Production Wave 1.
- **LocalSystem Crash Recovery Bind Credentials:** `PendingAdChange` crash recovery now binds to AD with `SlotConnectAs` or candidate account credentials instead of `null`, preventing anonymous/machine-account lookup failures under `NT AUTHORITY\SYSTEM`.
- **Pending Service Transitions & Multi-Level Dependents:** Service restarts now wait up to 30s for `Start Pending` / `Stop Pending` states to settle before issuing `StopService`, and recursively traverse dependent service trees (stopping deepest grandchildren first, starting parents first, with cycle protection).
- **Clean Self-Upgrade Shutdown:** Both `StagedUpdateManager` and `installer/SvcPilot.iss` now stop `SvcPilotService` (and extra multi-AD instances) and wait up to 15–20s for full process exit before overwriting binaries.
- **`pwdLastSet = 0` Critical Detection:** Accounts with *User must change password at next logon* checked are now surfaced as `Critical` in `AccountHealthInfo`, `--preflight-check`, and `RotationScheduleEvaluator`.

## [2.5.0] - 2026-12-25
### Added
- **1-Click `Rotate Now...` in VM Automation:** Trigger a full live rotation directly from the UI (with confirmation dialog and live streaming output) — verifies all servers are reachable before touching AD, generates a 20-char strong password, propagates updates in wave order, updates `vault.dpapi` and matching desktop Connect As credentials, runs 60-second verification, and emails IT recipients.
- **Manual Batch Vault Sync & Offline-Safe IT Email Relay (`--send-batch-report`):**
  - Manual runs from **Services → Update Credentials...** automatically sync updated passwords into `C:\ProgramData\SvcPilot\vault.dpapi` (when elevated and matching the configured automation account) and refresh remembered **Connect As** DPAPI credentials.
  - Added an optional **Send IT email report via SvcPilot Service** checkbox in the batch dialog that relays a non-sensitive summary JSON + Audit CSV to `SvcPilot.Service.exe --send-batch-report` while keeping `SvcPilot.exe` 100% offline.
- **Authenticode Publisher Pinning & Code Signing Pipeline:**
  - Added offline Authenticode signature verification (`InstallerSignatureVerifier`), publisher thumbprint pinning (`UpdateCheck.TrustedPublisherThumbprints` / `RequireSignedInstaller`, fail-closed on malformed pins), and `SvcPilot.Service.exe --inspect-signature <file>`.
  - Added `scripts\Sign-SvcPilotFiles.ps1`, `-TrustedPublisherThumbprint` support in `scripts\Update-SvcPilotRemote.ps1`, and optional CI signing in `.github/workflows/release.yml`.
- **Operations & Recovery Runbook:** Added [docs/ROLLBACK-RUNBOOK.md](docs/ROLLBACK-RUNBOOK.md) and bundled it into the installer and service release packages.
### Improved
- **Smarter Scheduled Task Lockout Filter:** Preflight consumer scanning now ignores disabled tasks and interactive-only logon tasks (such as `OneDrive` and `User_Feed_Synchronization`) so `[LockoutRisk]` alerts highlight only tasks that actually store passwords (`LogonType` Password / InteractiveTokenOrPassword).
- **Automatic Vault-to-Config Sync:** Saving a new AD or SMTP account under **Stored Credentials** now automatically updates **Target AD Service Account** and **SMTP Username** so form fields and `vault.dpapi` stay in sync.

## [2.4.0] - 2026-12-24
### Added
- **1-Click `Auto-Assign Waves` (`WaveAutoClassifier`):** Automatically classifies scanned servers into Wave 1 (DB — SQL Server Engine/Agent), Wave 2 (App — Dynamics AX AOS, SSRS, SSIS, SSAS, Management Reporter), and Wave 3 (Edge — IIS, connectors, custom workers), skipping unscanned hosts while preserving manual overrides.
### Improved
- **Minimal Enterprise UI Polish:**
  - Removed the permanent `Live Mode` card from the sidebar (showing a compact `Demo Mode` pill only when evaluation mode is active, with Demo Mode & Stress Lab tucked inside a collapsed **Evaluation Mode** section in Settings).
  - Replaced redundant toggle descriptions with concise title-only controls across **Settings** and **VM Automation**.
  - Replaced verbose verification banners in **Stored Credentials** with compact inline status badges (`✓ Verified · Xd left`, `✓ Connected`, `✓ Sent`) showing details on hover and error text only on failure.
  - Removed sample placeholder data (`CONTOSO` defaults, starter fake servers in `--init-config`, and `(e.g., ...)` hints) from live fields and labels.

## [2.3.0] - 2026-12-24
### Added
- **Live AD & SMTP Credential Verification (`--verify-ad-auth`, `--verify-smtp-auth`, `SmtpAuthVerifier`):**
  - Added inline **Verify AD** (read-only AD bind, credential validation, and password expiration check) and **Verify SMTP** (TCP + STARTTLS/TLS + `AUTH LOGIN` check without sending any email) buttons with live status banners directly inside the Machine Vault card.
  - Auto-syncs `Target AD Service Account` when saving the AD vault secret (if empty or placeholder) and auto-syncs `SMTP Auth Username` (and `From Email` if empty) when saving the SMTP vault secret.
- **Recipient Chip Editor & Smart CSV Importer (`RecipientListParser`):**
  - Replaced the plain multi-line recipient box with a validated manual input bar (Enter or `+ Add`, supports multi-email pastes), removable rounded recipient chips with live count, smart **Import CSV...** (auto-detects single-column lists, semicolon-delimited Outlook exports, and multi-column `Email` headers), and a 1-click **Sample CSV** template export.
### Improved
- **Streamlined VM Automation Workspace & Enterprise UI Copy:**
  - Hides `Reinstall / Upgrade Service` when `SvcPilotService` is already installed (showing `Install Windows Service` only when Not Installed).
  - Tucked advanced schedule & tuning controls into a collapsed **Advanced Schedule & Tuning** expander, moved **Send Test Email** inline inside the Email card, collapsed technical diagnostics into **Diagnostics & Preflight Tools**, and kept background updates enabled quietly without UI clutter.
  - Polished UI copy across `MainWindow`, Setup Wizard, Vault, and Connect As dialogs to concise enterprise wording.

## [2.2.1] - 2026-12-23
### Improved
- **Sidebar Version Badge:** Added a compact live version badge (`v2.2.1`) next to the `SvcPilot` brand header in the left navigation rail so installed version changes are immediately visible after a 1-click **Restart to Update**.
- **Clean Release Documentation & Metadata:** Polished changelog and code comments for release consistency.

## [2.2.0] - 2026-12-23
### Added
- **Seamless Background Staged Updates (`StagedUpdateManager`, `ReleaseUpdateChecker`):**
  - `SvcPilot.Service.exe` quietly checks for new releases in the background (every 6 hours by default, zero update email spam), downloads the official installer into ACL-protected `C:\ProgramData\SvcPilot\Updates\`, and **strictly enforces mandatory 64-char SHA-256 verification** against `SHA256SUMS.txt` (or internal UNC `latest.json`) before staging `staged-update.json`.
  - **1-Click "Restart to Update" Card in `SvcPilot.exe` Sidebar:** When a verified update is staged on disk, a Fluent blue **`Update ready: vX.Y.Z` → `[ Restart to Update ]`** card appears in the left sidebar — keeping `SvcPilot.exe` **100% offline** (pure local file read, zero `HttpClient`).
  - **Seamless Reload & Apply-on-Exit:** Clicking **Restart to Update** re-verifies SHA-256, checks that no AD password rotation is actively running (`active-job.json`), closes `SvcPilot.exe`, silently upgrades both binaries and `SvcPilotService`, cleans up staged files, and automatically reopens `SvcPilot.exe` on the new version. Closing an elevated `SvcPilot.exe` also silently applies any ready staged update on exit so reopening launches straight into the new version.
  - Logs Windows Event ID `1021` (`EventUpdateStaged`) when a verified update is downloaded and staged.

## [2.1.1] - 2026-12-23
### Fixed
- **Windows Service Registration Under `C:\Program Files\SvcPilot\` (`scripts/Install-SvcPilotService.ps1`):** Replaced `sc.exe create` with PowerShell's native `New-Service` + `sc.exe config start= delayed-auto` (plus an SCM deletion wait loop) so paths containing spaces (`Program Files`) never fail with `sc.exe` exit code `1639` under Windows PowerShell 5.1 during installer runs or silent remote upgrades.
- **Post-Upgrade Service Verification (`scripts/Update-SvcPilotRemote.ps1`):** Explicitly fails the rollout if `SvcPilot.Service.exe` is installed on a Management VM but `SvcPilotService` is missing or not `Running` after silent setup.
- **CI Test Stability (`ScaleAndStressTests`):** Updated `ScaleTest_50ServerImportMerge_ParallelDnsPreResolution` to assert true concurrent DNS execution (`peakConcurrency >= 2`) alongside a CI-safe timing ceiling so busy 2-vCPU GitHub Actions runners do not flake by ~25 ms.

## [2.1.0] - 2026-12-23
### Added
- **Admin-Initiated Safe Remote Push Script (`scripts/Update-SvcPilotRemote.ps1`):**
  - Pushes `SvcPilot-Setup-vX.Y.Z-win-x64.exe` silently (`/VERYSILENT /NORESTART /CLOSEAPPLICATIONS`) to one or more remote Management VMs or IT workstations over PowerShell Remoting (WinRM `Copy-Item -ToSession` — zero internet required on target VMs, zero double-hop SMB issues, zero antivirus self-download heuristics).
  - Verifies installer **SHA-256** locally (auto-reading adjacent `SHA256SUMS.txt` or `-ExpectedSha256`) **and** remotely after copy before executing.
  - Built-in **active-rotation safety guard:** inspects `C:\ProgramData\SvcPilot*\active-job.json` and skips any VM currently executing a rotation job unless `-Force` is passed; supports `-DryRun` inspection and cleanly stops/restarts multi-AD `SvcPilotService-*` instances.
  - Bundled automatically into `C:\Program Files\SvcPilot\scripts\` by the Windows Installer and included in GitHub Release archives.
- **Opt-In Passive Read-Only Release Update Alerts (`ReleaseManifestParser`, `ReleaseUpdateChecker`, `--check-update`):**
  - Strictly read-only check running exclusively inside `SvcPilot.Service.exe` (keeping `SvcPilot.exe` and `SvcPilot.Core` **100% offline** with zero `HttpClient` or `SmtpClient` references).
  - Supports HTTPS GitHub Releases API (`https://api.github.com/repos/m7md3bbas/SvcPilot/releases/latest`, auto-enriching `SHA256SUMS.txt`) **or** an air-gapped internal UNC/local `latest.json` manifest; blocks insecure plain `http://` sources.
  - Deduplicates IT email notifications via atomic `update-state.json` (alerts once per new version with release highlights, SHA-256 checksum, and a ready-to-paste `Update-SvcPilotRemote.ps1` rollout command) and writes Windows Event Log ID `1020`.
  - Visual controls added to the Desktop **VM Automation** tab (**Release Update Alerts (Read-Only)** card + **Check for Updates** button streaming local `SvcPilot.Service.exe --check-update`).

## [2.0.0] - 2026-12-23
### Added
- **Pro Windows Installer (`SvcPilot-Setup-v2.0.0-win-x64.exe`, `installer/SvcPilot.iss`):**
  - Unified Inno Setup 6 installer offering two setup roles: **Management VM** (Desktop App + Always-On `SvcPilotService` Windows Service with NTFS ACL lockdown & 5-second SCM auto-recovery) or **Admin Workstation Only** (100% offline Desktop App).
  - Installs cleanly into `C:\Program Files\SvcPilot\`, creates Desktop & Start Menu shortcuts, registers in Windows Installed Apps with a clean uninstaller (preserving `C:\ProgramData\SvcPilot` data), supports automatic in-place service upgrades, and is built automatically in `.github/workflows/release.yml`.
- **Guided 4-Step First-Run "VM Automation Setup Wizard" (`VmSetupWizardDialog`, `--setup-wizard`):**
  - Automatically opens right after installing on a Management VM (and re-openable anytime via **Setup Wizard...** in the **VM Automation** tab).
  - Walks through **1. AD Service Account & Encrypted Vault** → **2. Maintenance Schedule & Time Zone** → **3. Outlook / SMTP Email Alerts (with inline Send Test Email)** → **4. Server Import/Sync, Live Read-Only Preflight Check & Enable Toggle**.
- **Seamless Single-App Experience:** Automatically hides the technical `SvcPilot.Service.exe` path row inside the **VM Automation** tab whenever the background helper is auto-detected in `C:\Program Files\SvcPilot\`.

## [1.9.0] - 2026-12-23
### Added
- **Visual "VM Automation" Tab Inside `SvcPilot.exe` (`AutomationViewModel`, `VmServiceController`, `VaultSecretDialog`):**
  - Full graphical configuration and operations manager for `SvcPilotService` — zero manual `automation.json` Notepad editing and zero interactive PowerShell password prompts.
  - **Windows Service Control & Multi-AD Instances:** Auto-discovers installed `SvcPilotService` / `SvcPilotService-*` instances, shows live Running/Stopped status, version, heartbeat, and incomplete-job alerts, and supports **Start / Stop / Restart**, **Install / Upgrade Service**, and **+ New AD Instance** directly from the UI.
  - **1-Click "Sync Servers from Desktop Tab":** Copies your Desktop Servers list (with Wave 1/2/3 assignments) straight into `C:\ProgramData\SvcPilot\servers.json`.
  - **Masked Encrypted Machine Vault Dialogs (`VaultSecretDialog`):** Displays `Saved` / `Not configured` badges for AD Account, SMTP Auth, and optional Separate WMI Admin slots; pre-fills usernames and auto-focuses the masked `PasswordBox` so passwords cannot be accidentally typed into username prompts, plus an Event-Log-audited **Reveal** button.
  - **Visual Schedule & Outlook/SMTP Form:** Dropdowns for Preferred Day, Start/End Hour, and Windows TimeZone, plus a multi-line Recipients editor (no JSON array commas).
  - **Live Verification Output Console (100% Offline Desktop Preserved):** One-click **Run Preflight Check (Read-Only)**, **Send Test Email**, **Check Health**, and **Run Safe Demo Rotation** buttons invoke the local `SvcPilot.Service.exe` CLI subprocess and stream its output live in the UI — keeping `SvcPilot.exe` strictly free of `SmtpClient` and outbound internet calls.
- **Shared Trailing-Comma-Tolerant `AutomationConfigStore` in `SvcPilot.Core`:** Both `SvcPilot.Service` and `SvcPilot.App` now share a single atomic `AutomationConfigStore` with `AllowTrailingCommas = true` and comment tolerance.

## [1.8.2] - 2026-12-23
### Added
- **Write-Ahead Vault Durability & Crash Recovery (`AtomicFileWriter`, `MachineVaultStore`, `BatchOrchestrator`):**
  - `AtomicFileWriter` now forces an OS disk flush (`FileStream.Flush(flushToDisk: true)`) before atomic swap/rename, with atomic `.bak` backup retention (`File.Replace`) for critical files.
  - `MachineVaultStore` keeps an ACL-hardened `vault.dpapi.bak`, auto-recovers if the primary file is truncated, and **fails closed** on unrecoverable corruption instead of silently wiping other stored secrets.
  - New passwords are now staged in `ad_account_pending` **before** calling Active Directory (`OnBeforeAdPasswordChange`); if disk/vault write fails, rotation aborts before touching AD.
- **Persistent Job State & Automatic Partial-Failure Reconciliation (`RotationJobStore`, `AutomationCycleRunner`, `EmailReportFormatter`):**
  - Persists crash-safe per-service checkpoints in `active-job.json` (zero passwords stored) and append-only execution history in `job-history.jsonl`.
  - If AD rotation succeeds but some servers fail or the VM restarts mid-run, the worker automatically resumes **only** failed/pending services using the **exact same vaulted password** (never generating a second password or re-rotating AD), sends `[SvcPilot RECONCILED]` when complete, or escalates after `MaxReconciliationAttempts`.
- **Read-Only Readiness & Lockout-Risk Preflight (`--preflight-check`, `PreflightCheckRunner`, `WmiNonServiceConsumerScanner`):**
  - Verifies AD health, vaulted credentials, server WMI reachability, SQL WMI safety, SMTP settings, and scans target servers for **Scheduled Tasks** and **IIS Application Pools** running under the rotating account to warn against post-rotation AD lockouts.
- **Windows Event Log Auditing, Worker Health Heartbeat & Audit Retention (`WindowsEventAudit`, `RotationBackgroundService`, `AuditLogger`):**
  - Logs structured events (rotations, reconciliations, circuit breakers, failures, `--reveal-ad-password` Event ID `4001`, password-emailed audit Event ID `4002`) to the Windows Application Event Log.
  - Publishes `health.json` heartbeat + `SvcPilot.Service.exe --health` CLI exit-code check, and prunes expired `svcpilot_*.csv` logs via `AuditRetentionDays` (default 90 days).
- **Multi-Instance Isolated Service Deployment (`scripts/Install-SvcPilotService.ps1`, `Uninstall-SvcPilotService.ps1`):**
  - Supports `-InstanceName` and `-DataDirectory` (wiring explicit `--config` & `--service-name` into the Windows Service `binPath` plus automatic pre-upgrade config/vault snapshots) so multiple AD domains can run completely isolated services.
- **Controlled Lab Validation Plan (`docs/PRODUCTION-LAB-TEST-PLAN.md`) & Real Local Windows WMI Integration Tests (`WindowsRealIntegrationTests`).**

### Improved
- **Time-Zone-Aware Scheduling & Missed-Window Alerts (`RotationScheduleEvaluator`):** Added `TimeZoneId` support, fixed cross-midnight maintenance windows (e.g., `Friday 22:00 → Saturday 02:00`), and added `NotifyOnMissedWindow` alerting.
- **Active Directory DC Failover Retry & Exponential Backoff (`ActiveDirectoryService`, `BatchOrchestrator`, `SmtpEmailNotifier`):** Added optional `PreferredDomainController` + transient DC retry on `PrincipalServerDownException` / `ERROR_DS_SERVER_DOWN`, and upgraded retry delays to capped exponential backoff with jitter.

## [1.8.1] - 2026-12-23
### Fixed
- **Shared-Account Dependent Service Coordination (`BatchOrchestrator`, `WmiServiceUpdater`, `ServiceRestartContext`):** Fixed a critical production edge case where restarting a parent service (e.g., `MSSQLSERVER`) prematurely tried to restart a sibling dependent service (`SQLSERVERAGENT`) sharing the same rotating AD account before the dependent received the new password. Services within each server now execute in topological parent-before-dependent order, deferring restart of batch-queued dependents until their own credentials are updated and then starting them cleanly with the new password.
- **Service Start/Stop Timeout Classification (`ResilienceClassifier`, `WmiServiceUpdater`):** Separated slow service start/stop transition timeouts (`System.ServiceProcess.TimeoutException`, `WaitForStatus`, WMI state waits) from network/RPC unreachable failures so heavy SQL Server or ERP services retry cleanly as `Transient` without falsely tripping the Per-Server Unreachable Circuit Breaker.
- **`Disabled` and Pre-Stopped Service Safety (`WmiServiceUpdater`):** Updating credentials with restart enabled now checks live state and `StartMode` before restarting — cleanly updating passwords while never attempting to start `Disabled` services or unexpectedly launching services that were already `Stopped` before the batch (unless stopped by an upstream parent in the same batch).
- **Post-Rotation Verification Guard (`AutomationCycleRunner`):** Post-rotation auto-start retries now target only services whose Stage 4 credential update succeeded and were expected to remain running — preventing old-password logon attempts against failed/halted services or false alarms on pre-stopped maintenance services.
- **Unauthenticated SMTP Relays & `--test-email` Clarity (`SmtpEmailNotifier`, `Program`, `EmailReportFormatter`):** Leaving `SmtpUsername` blank in `automation.json` now explicitly uses unauthenticated SMTP relay mode without loading stale vaulted SMTP passwords, `--test-email` prints friendly errors cleanly without unhandled exceptions, and test emails are clearly labeled `[SvcPilot TEST]`.

### Improved
- **Multi-DC Active Directory Replication Wait (`BatchOrchestrator`, `BatchResilienceOptions`):** Added a configurable `PostAdChangeReplicationDelayMs` pause (default `5000 ms`) right after Stage 3 changes the AD password so multi-DC networks replicate before Stage 4 restarts services.
- **Enterprise Timeouts, Early Crash Detection & Targeted WMI Queries (`WmiServiceUpdater`):** Raised `ServiceOperationTimeout` from 60s to 120s, added `CancellationToken` support and immediate crash-back-to-`Stopped` detection during start polling, and replaced full `Win32_DependentService` table scans with targeted WQL `ASSOCIATORS OF` queries.
- **Large-Fleet Scale & VM Operations (`DistributedLeaseHandle`, `AutomationConfig`, `AutomationConfigStore`, `AppDiagnostics`, `SmtpEmailNotifier`):** Parallelized distributed lock heartbeat renewal (8-way bounded concurrency), exposed `MaxParallelServers` in `automation.json`, routed `SvcPilot.Service` diagnostics to `C:\ProgramData\SvcPilot\Logs\diagnostics.log`, serialized enum settings as readable strings (`"Friday"`, `"TargetServerWmi"`) while omitting computed `Effective*` properties (100% backward-compatible with legacy numeric configs), and added transient SMTP retry (up to 3 attempts, never retrying permanent auth/policy errors).

## [1.8.0] - 2026-12-22
### Added
- **Headless VM Automation Windows Service (`SvcPilot.Service`, `AutomationCycleRunner`, `MachineVaultStore`, `RotationScheduleEvaluator`, `SmtpEmailNotifier`):**
  - Runs automatically on VM boot (`Automatic (Delayed Start)`) with zero logged-in users and self-healing **5-second SCM auto-recovery** (`scripts/Install-SvcPilotService.ps1`) if killed or crashed.
  - **Smart Friday Schedule:** Rotates automatically inside your preferred day/hour window when `<= 7` days remain (catching mid-week expirations on the preceding Friday), plus daily urgent alerts when `<= 2` days remain and immediate alerts on AD lockout/disable.
  - **Pre-Flight Safety & Crash-Safe Vault:** Aborts before changing AD if any server is unreachable; persists newly generated 20-char Strong passwords to an NTFS-hardened DPAPI Machine Vault (`SYSTEM` + `Administrators` only) the millisecond AD rotation succeeds, before updating services.
  - **60-Second Post-Rotation Verification & Auto-Retry:** Re-scans updated servers after stabilization, automatically retries any stopped Automatic service once, and delivers clear HTML/Outlook status & failure reports via Exchange / Microsoft 365 SMTP (keeping desktop `SvcPilot.exe` 100% offline).
- **Per-Server Connect As Credentials (`PerServerCredentialStore`, `RemoteCredentialSession`):**
  - Assign a dedicated administrator login (`DOMAIN\user`, `user@domain`, or `.\Administrator`) to individual servers directly from the **Login** column in the **Servers** tab while remaining servers inherit the profile default.
  - Optional per-profile Windows DPAPI encryption (`server-creds.dpapi`), automatically honored across isolated scanning, batch updates, pre-flight reachability, Start Stopped, and WMI Team Locking — plus automatic DPAPI password refresh after 1-step AD rotations.
- **Cross-Server Execution Waves (`Wave 1 DB/Core → Wave 2 App/ERP → Wave 3 Edge`):**
  - Assign servers to Wave 1, 2, or 3 inline in the **Servers** grid, in **Add Server**, or via optional 4th CSV import column (`Wave`).
  - `BatchOrchestrator` updates Wave 1 completely (with stabilization wait after restarts) before starting Wave 2 (e.g., Dynamics AX AOS / BI apps) and Wave 3.
- **Smart Transient Retry & 3-Level Circuit Breaker (`BatchOrchestrator`, `ResilienceClassifier`):**
  - Retries transient errors (`Error 1055` SCM busy, transient WMI faults) up to 2× with backoff while **never** retrying logon/password errors (`Error 1069` / `1326` / `Access Denied`).
  - **Global Auth/Lockout Circuit Breaker:** Halts remaining servers after 2 auth failures to prevent AD account lockouts.
  - **Per-Server Unreachable Circuit Breaker:** Fails fast on an offline server's remaining services without slowing down healthy servers.
  - **Cross-Wave Dependency Circuit Breaker:** Holds Wave 2+ (e.g., AX AOS) if an upstream Wave 1 (SQL Server) service fails after retries, and surfaces `Wave`, `Attempts`, and `HALTED` status in Batch Summary & CSV audits.

## [1.7.2] - 2026-12-22
### Fixed
- **Live Active Directory Password Expiration Display (`ActiveDirectoryService`):** Fixed a .NET 8 COM interop issue where reading `msDS-UserPasswordExpiryTimeComputed` via `DirectoryEntry` returned `null`, causing the AD Health badge to hide the expiry date and days remaining. Switched to `DirectorySearcher` (`SearchScope.Base`) with COM `InvokeMember` and domain `maxPwdAge` fallbacks, and added `LastLogon` / `LastBadPasswordAttempt` to the AD Health tooltip.

## [1.7.1] - 2026-12-21
### Fixed
- **Mixed gMSA + Regular Account Batches:** Fixed AD credential pre-validation in `BatchOrchestrator` so AD-managed gMSA (`$`) services included in a multi-service selection are automatically skipped instead of aborting all other regular AD services. Batch summaries and CSV audits now report `Skipped (gMSA)` cleanly separate from real failures.

### Changed
- **Manual Scan on Launch by Default:** `Auto-scan on launch` now defaults to **Off** (toggleable anytime in **Settings**) so opening SvcPilot or switching back to Live Mode never kicks off an unexpected network-wide scan until you click **Scan** or scan an individual server. `--startup` Windows login health checks continue to scan automatically when explicitly enabled.
- **Clearer Idle / Ready State:** The Services header and empty state now distinguish `"Ready to scan"` (before scanning) from `"No matching services found"` (after a scan returns 0 matches).

### Added
- **Offline Strong Password Generator & Strength Meter (`BatchUpdateDialog`, `StrongPasswordGenerator`, `SecureClipboardService`):**
  - One-click **Suggest Strong** generates a 20-character cryptographically random (`RandomNumberGenerator`) password guaranteed to satisfy Active Directory complexity while avoiding visually ambiguous characters (`0`/`O`, `1`/`l`/`I`) and script/SQL/WMI troublemakers (`"`, `'`, `\`, `;`, `%`, `$`, `&`, spaces).
  - Includes inline **Show / Hide**, **Copy** with automatic 45-second clipboard auto-clear (SHA-256 verified so other copied items are never overwritten, plus cleanup on app exit), and a live **Password Strength** meter.
  - **Strong-Only Policy for 1-Step AD Rotation:** Strictly requires a **Strong** password (16+ random characters with all 4 complexity types) when creating a new AD password (`Change AD password first`), enforced in both the dialog and `BatchOrchestrator`; applying an already-existing non-Strong AD password in standard mode shows a clear confirmation warning instead of locking admins out.
- **50-Server / 1,000-Service Scale Optimizations & Interactive Demo Stress Lab:**
  - Parallel DNS pre-resolution during server imports (`ServerInventoryMerger`, up to 10-way parallel — ~8× faster on 50-server imports) and batched single-fencing + parallel release in `WmiTargetServerLockManager` / `DistributedLeaseHandle`.
  - Built-in **50-Server Stress Lab (1,000 simulated services)** toggle inside Demo Mode Settings so teams can stress-test UI scrolling, filtering, and 1,000-service batch updates safely before production.

## [1.7.0] - 2026-12-21
### Added
- **Isolated Per-Server Scanning & Lifecycle:**
  - Adding a new server or merging an import preserves all existing servers' scan statuses and automatically scans **only** the newly added/imported server(s) in isolation — merging only their services into the dashboard without resetting or rescanning other servers.
  - Added inline **`Scan`** button on every server row and **`Scan Selected`** in the **Servers** toolbar to refresh a single server without touching the rest of the fleet.
  - Removing or disabling a server immediately clears its stale services, counters, and server filter entry.
- **Network Profiles / Workspaces (Office LAN vs. Remote VPN Site):**
  - Switchable **Network Profiles** in the sidebar and Settings (`ProfileStore`) so separate networks (e.g., Office LAN vs. VPN site with an email/UPN login) each maintain their own isolated server list, target account, and optional DPAPI-encrypted **Connect As** credentials (100% backward compatible with existing `Default` data).
- **End-to-End Safety & Reliability Polish:**
  - Added live **`Cancel`** button in the Services header and bottom status bar to abort hanging scans on offline/VPN servers immediately.
  - Added **close-window protection** (`OnWindowClosing`) preventing accidental app closure while a live batch credential update is in progress.
  - Updated `BatchUpdateDialog` to display the active **Connect As** identity accurately in Live Mode.
  - Live `Log On Account` grid refresh after successful batch updates using Account Override.
  - Per-server fault isolation inside **Start Stopped** and clearer VPN/cross-domain WMI error messages.

## [1.6.1] - 2026-12-15
### Added
- **Single-Instance App Mode (`SingleInstanceGuard`):** Launching `SvcPilot.exe` a second time in the same Windows user session no longer opens a duplicate window — instead it restores and focuses the already-open window while preserving seamless handover for **Restart as Admin**, **Always run as Administrator**, and multi-session RDP jump servers.

## [1.6.0] - 2026-12-15
### Added
- **Team Distributed Locking (`Team Coordination` in Settings)** so multiple SysAdmins on different workstations cannot collide on the same server or Active Directory account:
  - **Always-On Layer 1 Local Machine Lock (`LocalMutexLockManager`):** Thread-affinity-safe Windows Named `Mutex` preventing overlapping batches from two windows on the same workstation.
  - **Server WMI Locks — No File Share Needed (`WmiTargetServerLockManager`):** Stores non-sensitive TTL lease metadata in `HKLM\SOFTWARE\SvcPilot\Locks` via native WMI `StdRegProv` over the existing WMI/RPC + `Connect As` channel (zero SMB share, zero database, zero agents), with write-then-verify fencing, deterministic sorted lock acquisition, rollback on partial contention, and an optional **Coordinator Server** for AD-account-wide locking across disjoint servers.
  - **Shared Network Folder / SMB Locks (`FileShareLeaseLockManager`):** Strictly atomic `FileMode.CreateNew` lease files on a Windows SMB/UNC share with atomic rename stale-lock takeover.
  - **Crash & Post-Rotation Safety:** Configurable lease TTL (default 10 min) with background heartbeat renewal, owner-`LockId`-checked release (never deletes a teammate's active lock), and automatic use of refreshed credentials when 1-step AD rotation updates the `Connect As` password mid-batch.
  - **Active Team Locks Inspector & Guarded Force Unlock** in Settings, plus non-blocking active-lock warnings during **Dry-Run**.
### Changed
- Relicensed `SvcPilot` from MIT to **GNU General Public License v3.0 (GPLv3)** starting in `v1.6.0` to keep the project open source and auditable while preventing closed-source commercial clones.

## [1.5.0] - 2026-12-15
### Added
- **Rebranded to `SvcPilot`** with a custom dark-slate + electric-cyan Windows 11 Fluent icon, `SvcPilot.exe` output, and automatic one-time migration of existing `%LocalAppData%\ServiceAccountGuard` server lists and DPAPI credentials.
- **Multi-keyword service name filtering** (comma-separated terms such as `AX, Agent`), inline search placeholder, one-click clear (`✕`), and live `Showing X of Y` match counter.
- **Server filter dropdown** on the Services dashboard (`All servers` or any individual scanned server).
- **Click-to-sort column headers** (`Service`, `Server`, `Type`, `Log On Account`, `Status`, `Notes`).
- **Opt-in "Always run as Administrator on launch"** toggle in Settings (with `--no-elevate` loop protection and automatic bypass during `--startup` login scans).
- **About & Releases card** in Settings with direct link to GitHub Releases.

## [1.4.1] - 2026-12-15
### Changed
- Upgraded `BatchOrchestrator` to a **hybrid execution engine**: parallel across up to **4 servers simultaneously**, strictly **sequential inside each server** to preserve dependency order and prevent SCM lock conflicts, with per-server fault isolation and parallel pre-flight reachability checks.

## [1.4.0] - 2026-12-15
### Added
- **Opt-in "Remember me on this PC"** for **Connect As** remote credentials, encrypted per Windows user via **Windows DPAPI** (`ProtectedData`, `DataProtectionScope.CurrentUser`) and cleared immediately via **Use Windows Login**.
- **Strict SQL Server WMI safety guard** (`SqlServiceNameClassifier`): blocks falling back to generic `Win32_Service.Change` if SQL Server WMI is unavailable.
- **Dependency-aware remote WMI restarts** (`RestartViaAuthenticatedWmi`) with `StopService`/`StartService` return-code validation.
- **Rotating diagnostics logger** (`AppDiagnostics`) accessible from Activity & Logs, atomic file writes (`AtomicFileWriter`), and corrupted `servers.json` backup recovery.
- `WmiConnectionFactory` with 25-second `EnumerationOptions` query timeouts and local NIC LAN IP detection.
- Confirmation prompt before `Start Stopped` and `IsBusy` guards on modal action buttons.

## [1.3.1] - 2026-12-15
### Added
- **Replace All vs. Merge & Update Existing** prompt on server import with DNS-assisted **IP ↔ hostname alias deduplication** (`ServerInventoryMerger`).

## [1.3.0] - 2026-12-15
### Added
- Smooth pixel-level WPF `DataGrid` virtualization, row container recycling, static frozen brushes, `BulkObservableCollection<T>`, `O(1)` lookup indices, incremental selection counters, 150ms debounced search, and bounded parallel server scanning (`SemaphoreSlim`).
- **Dashboard Server Label + full IPv4 display** and smart Active Directory expiration pill with 2-minute TTL caching.

## [1.2.0] - 2026-12-15
### Added
- Built-in **Connect As (Remote Credentials)** supporting remote WMI, SQL Server WMI, WMI `Win32_DependentService` lookup, remote starts/restarts, and cross-domain Active Directory queries from a standard workstation.

## [1.1.0] - 2026-12-14
### Added
- **1-Step Active Directory Password Change + Multi-Server Service Rotation** (using Old + New password — no Domain Admin required when `User may change password = Yes`) with pre-flight server reachability guard and automatic fresh-credential remote WMI auth.

## [1.0.2] - 2026-12-14
### Fixed
- Auto-sized `AddServerDialog` and `BatchUpdateDialog` (`SizeToContent="Height"`) so buttons never clip on high-DPI displays.

## [1.0.1] - 2026-12-14
### Changed
- Redesigned UI to a calm Windows 11 Fluent desktop layout with navigation rail and added a custom multi-resolution Fluent shield app icon.

## [1.0.0] - 2026-12-14
### Added
- Initial public release: agentless Windows & SQL Server WMI service account scanner, AD health & credential pre-validation, Dry-Run, Canary mode, CSV audit logs, Demo Mode, and automated GitHub Releases.
