; SvcPilot Pro Windows Installer (Inno Setup 6)
; Builds a single unified installer (SvcPilot-Setup-vX.Y.Z-win-x64.exe) supporting:
;   1. Management VM (Desktop UI + Always-On Windows Automation Service + Guided Setup Wizard)
;   2. Admin Workstation Only (100% Offline Desktop UI)

#ifndef AppVersion
  #define AppVersion "2.6.0"
#endif

#ifndef DesktopSourceDir
  #define DesktopSourceDir "..\publish\svcpilot-v2.6.0\Desktop"
#endif

#ifndef ServiceSourceDir
  #define ServiceSourceDir "..\publish\svcpilot-v2.6.0\VM-Service"
#endif

#ifndef OutputDir
  #define OutputDir "..\publish\svcpilot-v2.6.0\Installer"
#endif

[Setup]
AppId={{A3E4C912-6F1A-4D72-8F0B-94E2C1B7E805}
AppName=SvcPilot
AppVersion={#AppVersion}
AppVerName=SvcPilot v{#AppVersion}
VersionInfoVersion={#AppVersion}.0
VersionInfoProductName=SvcPilot
VersionInfoDescription=SvcPilot Windows Installer
AppPublisher=SvcPilot Contributors
AppPublisherURL=https://github.com/m7md3bbas/SvcPilot
AppSupportURL=https://github.com/m7md3bbas/SvcPilot/issues
AppUpdatesURL=https://github.com/m7md3bbas/SvcPilot/releases
DefaultDirName={autopf}\SvcPilot
DefaultGroupName=SvcPilot
AllowNoIcons=yes
LicenseFile=..\LICENSE
SetupIconFile=..\src\SvcPilot.App\Assets\app.ico
UninstallDisplayIcon={app}\SvcPilot.exe
UninstallDisplayName=SvcPilot v{#AppVersion}
OutputDir={#OutputDir}
OutputBaseFilename=SvcPilot-Setup-v{#AppVersion}-win-x64
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
Compression=lzma2/normal
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Types]
Name: "vm"; Description: "Management VM — Desktop App + Always-On Automation Service (Recommended for VMs)"
Name: "workstation"; Description: "Admin Workstation Only — 100% Offline Desktop App (No Background Service)"

[Components]
Name: "desktop"; Description: "SvcPilot Desktop Control Center (SvcPilot.exe — 100% Offline)"; Types: vm workstation; Flags: fixed
Name: "service"; Description: "SvcPilot Background Automation Windows Service (Auto-Start, 5s Self-Healing, Friday Rotations & Email Alerts)"; Types: vm

[Tasks]
Name: "desktopicon"; Description: "Create a &Desktop shortcut"; GroupDescription: "Shortcuts:"

[Files]
Source: "{#DesktopSourceDir}\SvcPilot.exe"; DestDir: "{app}"; Components: desktop; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Components: desktop; Flags: ignoreversion
Source: "..\SECURITY.md"; DestDir: "{app}"; Components: desktop; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Components: desktop; Flags: ignoreversion
Source: "..\servers.example.json"; DestDir: "{app}"; Components: desktop; Flags: ignoreversion
Source: "..\scripts\Update-SvcPilotRemote.ps1"; DestDir: "{app}\scripts"; Components: desktop; Flags: ignoreversion

Source: "{#ServiceSourceDir}\SvcPilot.Service.exe"; DestDir: "{app}"; Components: service; Flags: ignoreversion
Source: "..\scripts\Install-SvcPilotService.ps1"; DestDir: "{app}\scripts"; Components: service; Flags: ignoreversion
Source: "..\scripts\Uninstall-SvcPilotService.ps1"; DestDir: "{app}\scripts"; Components: service; Flags: ignoreversion
Source: "..\docs\VM-AUTOMATION-SERVICE.md"; DestDir: "{app}\docs"; Components: service; Flags: ignoreversion
Source: "..\docs\PRODUCTION-LAB-TEST-PLAN.md"; DestDir: "{app}\docs"; Components: service; Flags: ignoreversion
Source: "..\docs\ROLLBACK-RUNBOOK.md"; DestDir: "{app}\docs"; Components: service; Flags: ignoreversion

[Icons]
Name: "{group}\SvcPilot"; Filename: "{app}\SvcPilot.exe"; IconFilename: "{app}\SvcPilot.exe"
Name: "{group}\SvcPilot — VM Automation Setup Wizard"; Filename: "{app}\SvcPilot.exe"; Parameters: "--setup-wizard"; Components: service; IconFilename: "{app}\SvcPilot.exe"
Name: "{group}\Uninstall SvcPilot"; Filename: "{uninstallexe}"
Name: "{autodesktop}\SvcPilot"; Filename: "{app}\SvcPilot.exe"; Tasks: desktopicon; IconFilename: "{app}\SvcPilot.exe"

[Run]
; Silently install/upgrade SvcPilotService (hardens NTFS ACLs on C:\ProgramData\SvcPilot + Delayed Auto-Start + 5s SCM recovery)
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\Install-SvcPilotService.ps1"" -BinaryPath ""{app}\SvcPilot.Service.exe"""; Components: service; StatusMsg: "Installing and starting SvcPilot Automation Windows Service..."; Flags: runhidden waituntilterminated

; On Management VM install: launch SvcPilot directly into the 4-step Guided VM Automation Setup Wizard!
Filename: "{app}\SvcPilot.exe"; Parameters: "--setup-wizard --no-elevate"; Components: service; Description: "Launch SvcPilot & open VM Automation Setup Wizard"; Flags: nowait postinstall skipifsilent

; On Workstation-Only install: launch straight into the Services Dashboard as the logged-in user
Filename: "{app}\SvcPilot.exe"; Parameters: "--no-elevate"; Components: not service; Description: "Launch SvcPilot"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
; Cleanly stop & remove SvcPilotService while preserving C:\ProgramData\SvcPilot config & vault
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\Uninstall-SvcPilotService.ps1"""; RunOnceId: "RemoveSvcPilotService"; Flags: runhidden waituntilterminated

[Code]
// Stop any running SvcPilotService and wait up to 15s for full shutdown before overwriting files during an in-place upgrade
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  Exec(
    'powershell.exe',
    '-NoProfile -WindowStyle Hidden -Command "$s = Get-Service -Name SvcPilotService -ErrorAction SilentlyContinue; if ($s -and $s.Status -ne ''Stopped'') { Stop-Service -Name SvcPilotService -Force -ErrorAction SilentlyContinue; try { $s.WaitForStatus(''Stopped'', [TimeSpan]::FromSeconds(15)) } catch {} }"',
    '',
    SW_HIDE,
    ewWaitUntilTerminated,
    ResultCode);
end;
