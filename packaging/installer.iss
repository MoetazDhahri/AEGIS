; Inno Setup script for the AEGIS Studio Windows installer. Compiled by packaging/build_desktop.ps1 with
; /DAppVersion=<version>. Per-user install: no administrator rights needed. Not run unless asked (D-015).
; User data lives in %LOCALAPPDATA%\AEGIS and is kept on uninstall.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{93EA5162-6D11-4548-8EC8-BF54447BDCD6}
AppName=AEGIS Studio
AppVersion={#AppVersion}
AppVerName=AEGIS Studio {#AppVersion}
AppPublisher=AEGIS
DefaultDirName={localappdata}\Programs\AEGIS Studio
DefaultGroupName=AEGIS
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist\installer
OutputBaseFilename=AEGIS-Studio-Setup-{#AppVersion}
SetupIconFile=aegis.ico
UninstallDisplayIcon={app}\AEGIS Studio.exe
UninstallDisplayName=AEGIS Studio
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
VersionInfoVersion={#AppVersion}
VersionInfoProductName=AEGIS Studio

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"

[Files]
Source: "..\dist\desktop\AEGIS Studio\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\dist\exe\aegis-{#AppVersion}-windows-x64.exe"; DestDir: "{app}\cli"; DestName: "aegis.exe"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\AEGIS Studio"; Filename: "{app}\AEGIS Studio.exe"; WorkingDir: "{app}"
Name: "{autodesktop}\AEGIS Studio"; Filename: "{app}\AEGIS Studio.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\AEGIS Studio.exe"; Description: "Launch AEGIS Studio"; Flags: nowait postinstall skipifsilent
