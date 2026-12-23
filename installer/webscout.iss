; Compiled by installer/build.py, which passes Version.
#ifndef Version
  #error Run "python installer/build.py" instead of compiling this file directly
#endif

[Setup]
; Never change AppId: it is how an update finds the installed copy
AppId={{CD0A2E03-9A9D-4A57-A5DE-DC64BB78AE91}
AppName=WebScout
AppVersion={#Version}
AppPublisher=Yashvardhan0505
AppPublisherURL=https://github.com/Yashvardhan0505/webscout-agent
; set by desktop.py while the app is open: setup and uninstall ask to close it first
AppMutex=WebScout
; installs for this Windows account only, so no administrator prompt
PrivilegesRequired=lowest
DefaultDirName={autopf}\WebScout
DisableDirPage=yes
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
WizardStyle=modern
SetupIconFile=..\build\windows\app\webscout.ico
UninstallDisplayName=WebScout
UninstallDisplayIcon={app}\webscout.ico
OutputDir=..\build\windows
OutputBaseFilename=WebScout-Setup
Compression=lzma2
SolidCompression=yes
LZMAUseSeparateProcess=yes
LZMANumBlockThreads=6

[InstallDelete]
; an update must not leave files from the old version behind
Type: filesandordirs; Name: "{app}\python"
; the browser profile and port file of versions before 0.2, whose window was a browser
Type: filesandordirs; Name: "{localappdata}\WebScout\window"
Type: files; Name: "{localappdata}\WebScout\port"

[Files]
Source: "..\build\windows\app\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{autoprograms}\WebScout"; Filename: "{app}\python\pythonw.exe"; Parameters: "-m webscout.desktop"; WorkingDir: "{app}"; IconFilename: "{app}\webscout.ico"; AppUserModelID: "Yashvardhan0505.WebScout"

[Run]
Filename: "{app}\python\pythonw.exe"; Parameters: "-m webscout.desktop"; WorkingDir: "{app}"; Description: "Open WebScout"; Flags: postinstall nowait skipifsilent

[UninstallDelete]
; the scan log in {localappdata}\WebScout\scans is the user's, so it stays
Type: filesandordirs; Name: "{app}\python"
Type: filesandordirs; Name: "{localappdata}\WebScout\window"
Type: files; Name: "{localappdata}\WebScout\port"
Type: files; Name: "{localappdata}\WebScout\webscout.log"
Type: dirifempty; Name: "{localappdata}\WebScout"
