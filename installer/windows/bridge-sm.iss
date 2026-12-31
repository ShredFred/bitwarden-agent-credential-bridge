; Inno Setup script — Bitwarden Agent Credential Bridge (SM same-user)
; Build with ISCC.exe on Windows. See docs/phase15-windows-installer.md

#define MyAppName "Bitwarden Agent Credential Bridge"
#ifndef MyAppVersion
  #error Run node scripts/native-package.mjs build to stage the tracked payload and bind the package version.
#endif
#define MyAppPublisher "Bitwarden Agent Credential Bridge Maintainers"
#define MyAppURL "https://github.com/ShredFred/bitwarden-agent-credential-bridge"

[Setup]
AppId={{A7C3E91F-5B2D-4E8A-9F01-BRIDGE15SM0001}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
DefaultDirName={autopf}\BitwardenAgentCredentialBridge
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist\installer
OutputBaseFilename=BitwardenAgentCredentialBridge-Setup-{#MyAppVersion}
Compression=lzma
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
UninstallDisplayName={#MyAppName}
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut for Setup"; GroupDescription: "Additional icons:"; Flags: unchecked

[Files]
; Only the clean stage. No runtime package manager, registry or credential access during setup.
Source: "{#Payload}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Setup Bridge"; Filename: "{app}\installer\windows\launchers\Setup Bridge.cmd"; WorkingDir: "{app}"
Name: "{group}\Start Bridge Simulation"; Filename: "{app}\installer\windows\launchers\Start Bridge.cmd"; WorkingDir: "{app}"
Name: "{group}\Bridge CLI"; Filename: "{cmd}"; Parameters: "/d /k bw-sm presets"; WorkingDir: "{app}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Setup Bridge"; Filename: "{app}\installer\windows\launchers\Setup Bridge.cmd"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\installer\windows\launchers\Setup Bridge.cmd"; Description: "Run guided Secrets Manager setup (requires SDK)"; Flags: nowait postinstall skipifsilent unchecked shellexec

[UninstallRun]
Filename: "node.exe"; Parameters: "scripts\installed-sdk.mjs --remove"; WorkingDir: "{app}"; RunOnceId: "ClearManagedSdk"; Flags: runhidden waituntilterminated
Filename: "node.exe"; Parameters: "scripts\uninstall-sm-machine.mjs --i-approve-sm-machine-uninstall"; WorkingDir: "{app}"; RunOnceId: "ClearSmLocalState"; Flags: runhidden waituntilterminated

[Code]
function InitializeSetup(): Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec('node.exe', '-e "process.exit(Number(process.versions.node.split(''.'')[0]) >= 20 && process.arch === ''x64'' ? 0 : 1)"',
    ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
  if not Result then
  begin
    SuppressibleMsgBox('Node.js 20+ (x64) is required. Install Node.js, then re-run this Setup.', mbError, MB_OK, IDOK);
  end;
end;
