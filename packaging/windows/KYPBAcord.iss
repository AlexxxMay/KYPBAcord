; KYPBAcord — Inno Setup script (Windows 64-bit)
; Сборка в CI:  ISCC.exe /DSourceExe=<path to kypbacord.exe> packaging\windows\KYPBAcord.iss

#ifndef SourceExe
  #define SourceExe "..\..\target\release\kypbacord.exe"
#endif
#ifndef AppVersion
  #define AppVersion "0.0.1"
#endif

[Setup]
AppId={{8E4A7C10-4777-4A1B-9C2D-000000000001}
AppName=KYPBAcord
AppVersion={#AppVersion}
AppPublisher=AlexxxMay
AppPublisherURL=https://github.com/AlexxxMay/KYPBAcord
DefaultDirName={autopf}\KYPBAcord
DefaultGroupName=KYPBAcord
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist
OutputBaseFilename=KYPBAcord-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\kypbacord.exe

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; GroupDescription: "Дополнительно:"

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "kypbacord.exe"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\..\docs\QUICKSTART.ru.md"; DestDir: "{app}"; DestName: "README.txt"; Flags: ignoreversion

[Icons]
Name: "{group}\KYPBAcord"; Filename: "{app}\kypbacord.exe"; Comment: "KYPBAcord — приватные звонки и чат"
Name: "{group}\Удалить KYPBAcord"; Filename: "{uninstallexe}"
Name: "{autodesktop}\KYPBAcord"; Filename: "{app}\kypbacord.exe"; Tasks: desktopicon; Comment: "KYPBAcord"

[Run]
Filename: "{app}\kypbacord.exe"; Description: "Запустить KYPBAcord"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Настройки и (для хоста) данные НЕ удаляем автоматически: их можно удалить вручную в %APPDATA%\KYPBAcord
