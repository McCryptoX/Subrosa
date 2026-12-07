[Setup]
AppId={{B1A53224-C08D-4D4C-A886-7026342A3DDC}
AppName=Subrosa
AppVersion={#ReleaseVersion}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DefaultDirName={localappdata}\Programs\Subrosa
PrivilegesRequired=lowest
OutputBaseFilename=Subrosa-Setup-windows-x64
SetupIconFile=..\app\windows\runner\resources\app_icon.ico
UninstallDisplayIcon={app}\subrosa_app.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "de"; MessagesFile: "compiler:Languages\German.isl"

[Files]
Source: "{#BundleDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{userprograms}\Subrosa"; Filename: "{app}\subrosa_app.exe"; WorkingDir: "{app}"
