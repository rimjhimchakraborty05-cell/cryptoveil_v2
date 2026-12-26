; CryptoVeil v2 Windows Installer Script (Inno Setup 6)
; Requires clean staged output in ..\build\staging\CryptoVeil created by packaging\build_release.ps1

#define AppName "CryptoVeil"
#define AppVersion "2.0.2"
#define AppPublisher "CryptoVeil Security"
#define ServiceName "CryptoVeilAgent"
#define DesktopExe "CryptoVeilDesktop.exe"
#define BrowserHostExe "CryptoVeilBrowserHost.exe"
#define AgentExe "agent\CryptoVeilAgent.exe"

[Setup]
AppId={{8F6C2B91-3A4D-49E1-B62F-2B07E20B1C22}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={commonpf}\CryptoVeil
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\build\release
OutputBaseFilename=CryptoVeilSetup
SetupIconFile=..\cryptoveil.ico
UninstallDisplayIcon={app}\{#DesktopExe}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostarttray"; Description: "Start CryptoVeil tray companion at Windows sign-in"; GroupDescription: "Startup Integration:"; Flags: checkedonce

[Files]
Source: "..\build\staging\CryptoVeil\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Dirs]
Name: "{commonappdata}\CryptoVeil"; Permissions: users-readexec admins-full system-full
Name: "{commonappdata}\CryptoVeil\db"; Permissions: admins-full system-full
Name: "{commonappdata}\CryptoVeil\audit"; Permissions: admins-full system-full
Name: "{commonappdata}\CryptoVeil\keys"; Permissions: admins-full system-full
Name: "{commonappdata}\CryptoVeil\daily_seals"; Permissions: admins-full system-full
Name: "{commonappdata}\CryptoVeil\reports"; Permissions: admins-full system-full
Name: "{commonappdata}\CryptoVeil\logs"; Permissions: admins-full system-full
Name: "{commonappdata}\CryptoVeil\offhost_evidence"; Permissions: admins-full system-full
Name: "{commonappdata}\CryptoVeil\watch"; Permissions: users-modify admins-full system-full

[Icons]
Name: "{group}\CryptoVeil"; Filename: "{app}\{#DesktopExe}"; IconFilename: "{app}\cryptoveil.ico"
Name: "{group}\Uninstall CryptoVeil"; Filename: "{uninstallexe}"
Name: "{commondesktop}\CryptoVeil"; Filename: "{app}\{#DesktopExe}"; IconFilename: "{app}\cryptoveil.ico"; Tasks: desktopicon

[Registry]
; Chrome & Edge Native Messaging host registrations (zero wildcards, fixed install path)
Root: HKLM; Subkey: "SOFTWARE\Google\Chrome\NativeMessagingHosts\com.cryptoveil.agent"; ValueType: string; ValueName: ""; ValueData: "{app}\manifests\com.cryptoveil.agent.chrome.json"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.cryptoveil.agent"; ValueType: string; ValueName: ""; ValueData: "{app}\manifests\com.cryptoveil.agent.edge.json"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\WOW6432Node\Google\Chrome\NativeMessagingHosts\com.cryptoveil.agent"; ValueType: string; ValueName: ""; ValueData: "{app}\manifests\com.cryptoveil.agent.chrome.json"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\WOW6432Node\Microsoft\Edge\NativeMessagingHosts\com.cryptoveil.agent"; ValueType: string; ValueName: ""; ValueData: "{app}\manifests\com.cryptoveil.agent.edge.json"; Flags: uninsdeletekey
; Tray companion auto-start at interactive user sign-in
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "CryptoVeilCompanion"; ValueData: """{app}\{#DesktopExe}"" --tray"; Flags: uninsdeletevalue; Tasks: autostarttray

[Run]
; Stop pre-existing service on upgrade cleanly, then register and configure SCM auto-start + bounded recovery
Filename: "sc.exe"; Parameters: "stop {#ServiceName}"; Flags: runhidden waituntilterminated; StatusMsg: "Updating CryptoVeil service..."
Filename: "sc.exe"; Parameters: "delete {#ServiceName}"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "create {#ServiceName} binPath= ""{app}\{#AgentExe}"" start= auto obj= LocalSystem DisplayName= ""CryptoVeil Security Monitoring Service"""; Flags: runhidden waituntilterminated; StatusMsg: "Registering CryptoVeil monitoring service..."
Filename: "sc.exe"; Parameters: "description {#ServiceName} ""Runs continuous browser-bridge IPC, Windows endpoint sensors, behavioral correlation, and verifiable forensic evidence logging independently of the desktop window."""; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "failure {#ServiceName} reset= 86400 actions= restart/5000/restart/15000/""""/0"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "start {#ServiceName}"; Flags: runhidden waituntilterminated; StatusMsg: "Starting CryptoVeil monitoring service..."
Filename: "{app}\{#DesktopExe}"; Parameters: "--tray"; Description: "Start CryptoVeil tray companion"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/IM CryptoVeilDesktop.exe /F"; Flags: runhidden waituntilterminated
Filename: "taskkill.exe"; Parameters: "/IM CryptoVeilBrowserHost.exe /F"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "stop {#ServiceName}"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "delete {#ServiceName}"; Flags: runhidden waituntilterminated

[Code]
function DotNet48Installed(): Boolean;
var
  rel: Cardinal;
begin
  Result := RegQueryDWordValue(HKLM, 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full', 'Release', rel) and (rel >= 528040);
end;

function WebView2Installed(): Boolean;
var
  pv: string;
begin
  Result :=
    (RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', pv) and (pv <> '') and (pv <> '0.0.0.0')) or
    (RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', pv) and (pv <> '') and (pv <> '0.0.0.0')) or
    (RegQueryStringValue(HKLM, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', pv) and (pv <> '') and (pv <> '0.0.0.0'));
end;

procedure PatchNativeHostManifestPath(const JsonPath, HostExePath: string);
var
  Raw: AnsiString;
  EscapedHost: string;
  Updated: string;
begin
  if FileExists(JsonPath) and LoadStringFromFile(JsonPath, Raw) then
  begin
    EscapedHost := HostExePath;
    StringChangeEx(EscapedHost, '\', '\\', True);
    Updated := String(Raw);
    StringChangeEx(Updated, 'C:\\Program Files\\CryptoVeil\\CryptoVeilBrowserHost.exe', EscapedHost, True);
    StringChangeEx(Updated, '__INSTALL_BROWSER_HOST__', EscapedHost, True);
    SaveStringToFile(JsonPath, AnsiString(Updated), False);
  end;
end;

function InitializeSetup(): Boolean;
var
  InstallerPath: string;
  ResultCode: Integer;
begin
  Result := True;
  if not DotNet48Installed() then
  begin
    MsgBox('.NET Framework 4.8 or later is required for CryptoVeil Desktop and Browser Host. Install .NET Framework 4.8 offline package before installing CryptoVeil.', mbError, MB_OK);
    Result := False;
    exit;
  end;
  if not WebView2Installed() then
  begin
    InstallerPath := ExpandConstant('{src}\MicrosoftEdgeWebView2RuntimeInstallerX64.exe');
    if not FileExists(InstallerPath) then
      InstallerPath := ExpandConstant('{src}\prereqs\MicrosoftEdgeWebView2RuntimeInstallerX64.exe');
    if FileExists(InstallerPath) then
    begin
      if not Exec(InstallerPath, '/silent /install', '', SW_SHOW, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      begin
        MsgBox('Offline WebView2 Standalone x64 installation returned code ' + IntToStr(ResultCode) + '. CryptoVeil Desktop requires Microsoft Edge WebView2 Runtime.', mbError, MB_OK);
        Result := False;
      end;
    end
    else
    begin
      MsgBox('Microsoft Edge WebView2 Runtime was not detected, and the offline standalone installer MicrosoftEdgeWebView2RuntimeInstallerX64.exe was not provided alongside CryptoVeilSetup.exe. The WebView2 small online bootstrapper is not bundled for offline install. Install the Microsoft WebView2 Evergreen Standalone x64 Installer before launching CryptoVeil Desktop.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  HostPath: string;
begin
  if CurStep = ssPostInstall then
  begin
    HostPath := ExpandConstant('{app}\{#BrowserHostExe}');
    PatchNativeHostManifestPath(ExpandConstant('{app}\manifests\com.cryptoveil.agent.chrome.json'), HostPath);
    PatchNativeHostManifestPath(ExpandConstant('{app}\manifests\com.cryptoveil.agent.edge.json'), HostPath);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: string;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{commonappdata}\CryptoVeil');
    if DirExists(DataDir) then
    begin
      if MsgBox(
        'Do you want to DELETE retained CryptoVeil audit logs, databases, daily seals, and verification keys in:' + #13#10 +
        DataDir + #13#10#13#10 +
        'Click NO (recommended) to preserve forensic evidence and keys for later audits or upgrades.' + #13#10 +
        'To remove the browser extension, manage extensions inside Chrome/Edge directly.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(DataDir, True, True, True);
      end;
    end;
  end;
end;
