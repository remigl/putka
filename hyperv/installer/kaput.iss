; Kaput — installateur Windows (Inno Setup 6).
; Construit en CI : ISCC.exe /DAppVersion=1.0.0 hyperv\installer\kaput.iss

#ifndef AppVersion
  #define AppVersion "0.0.0-dev"
#endif

[Setup]
AppId={{6F1E2B6C-7A1D-4C8B-9B2F-4B6A1E0C9D51}
AppName=Kaput
AppVersion={#AppVersion}
AppVerName=Kaput {#AppVersion}
AppPublisher=Kaput (projet libre, GPL-3.0)
AppPublisherURL=https://github.com/remigl/putka
AppSupportURL=https://github.com/remigl/putka/issues
DefaultDirName={autopf}\Kaput
DisableDirPage=yes
DefaultGroupName=Kaput
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19045
LicenseFile=..\..\LICENSE
SetupIconFile=..\assets\kaput.ico
UninstallDisplayIcon={app}\assets\kaput.ico
UninstallDisplayName=Kaput
OutputDir=..\..\out
OutputBaseFilename=Kaput-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=no

[Languages]
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"

[Messages]
fr.WelcomeLabel2=Kaput crée une machine virtuelle Linux jetable, isolée de Windows, pour naviguer et regarder du streaming en sécurité.%n%nL'installation active Hyper-V si nécessaire (un redémarrage peut être demandé), puis prépare l'image du navigateur : comptez 10 à 30 minutes et une connexion Internet.%n%nEnsuite, tout est automatique : le navigateur se met à jour seul chaque semaine, en arrière-plan.

[Files]
Source: "..\*"; DestDir: "{app}"; Excludes: "installer\*,tests\*"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{autodesktop}\Kaput"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\Start-Kaput.ps1"""; WorkingDir: "{app}"; IconFilename: "{app}\assets\kaput.ico"; Comment: "Naviguer en sécurité"
Name: "{group}\Kaput"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\Start-Kaput.ps1"""; WorkingDir: "{app}"; IconFilename: "{app}\assets\kaput.ico"; Comment: "Naviguer en sécurité"
Name: "{group}\Kaput - forcer la mise à jour maintenant (facultatif)"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \""{app}\Build-KaputBase.ps1\""'"""; WorkingDir: "{app}"; IconFilename: "{app}\assets\kaput.ico"
Name: "{group}\Vérifier l'isolation Kaput"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \""{app}\Test-KaputIsolation.ps1\""'"""; WorkingDir: "{app}"; IconFilename: "{app}\assets\kaput.ico"
Name: "{group}\Désinstaller Kaput"; Filename: "{uninstallexe}"

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\Uninstall-Kaput.ps1"""; Flags: runhidden waituntilterminated; RunOnceId: "KaputUninstall"

[UninstallDelete]
Type: filesandordirs; Name: "{app}"

[Code]
var
  NeedReboot: Boolean;

function PowerShellExe(): String;
begin
  Result := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
end;

function SetupCommand(): String;
begin
  Result := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\Install-Kaput.ps1') + '" -FromInstaller';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    WizardForm.StatusLabel.Caption := 'Configuration de Hyper-V et préparation de l''image du navigateur (10 à 30 minutes)…';
    if not Exec(PowerShellExe(), SetupCommand(), ExpandConstant('{app}'), SW_SHOW, ewWaitUntilTerminated, ResultCode) then
      ResultCode := -1;
    if ResultCode = 3010 then
    begin
      NeedReboot := True;
      RegWriteStringValue(HKLM, 'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'KaputSetup',
        '"' + PowerShellExe() + '" ' + SetupCommand());
      MsgBox('Hyper-V vient d''être activé : Windows doit redémarrer.' + #13#10 + #13#10 +
             'Après le redémarrage, reconnectez-vous : l''installation de Kaput reprendra automatiquement.',
             mbInformation, MB_OK);
    end
    else if ResultCode <> 0 then
      MsgBox('La configuration de Kaput a échoué (code ' + IntToStr(ResultCode) + ').' + #13#10 +
             'Le message d''erreur était affiché dans la fenêtre bleue. Causes fréquentes : Windows Famille ' +
             '(Hyper-V absent), virtualisation désactivée dans le BIOS, pas de connexion Internet.' + #13#10 + #13#10 +
             'Vous pouvez relancer l''installateur une fois le problème corrigé.', mbError, MB_OK);
  end;
end;

function NeedRestart(): Boolean;
begin
  Result := NeedReboot;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    RegDeleteValue(HKLM, 'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'KaputSetup');
end;
