; NetzMonitor – Installationsprogramm (Inno Setup 6)
; Gebaut von werkzeuge\installer_bauen.py, das Version und Quellordner übergibt:
;   ISCC.exe /DAppVersion=1.0 /DQuelle=<Bauordner> /DAusgabe=<Zielordner> NetzMonitor.iss
;
; Stille Installation (Test, Verteilung):
;   NetzMonitor-Setup-1.0.exe /VERYSILENT /UPLOAD=40 /DOWNLOAD=100 /TASKS="autostart,sandbox,desktopicon"
; Stille Deinstallation: unins000.exe /VERYSILENT [/AUFRAEUMEN=nein] [/DATEN=loeschen]

#ifndef AppVersion
  #define AppVersion "1.0"
#endif
#ifndef Quelle
  #define Quelle "..\build\NetzMonitor"
#endif
#ifndef Ausgabe
  #define Ausgabe "..\dist"
#endif

[Setup]
AppId={{1CEF9CF9-3A1C-4750-B84B-C6529066F7A1}
AppName=NetzMonitor
AppVersion={#AppVersion}
AppVerName=NetzMonitor {#AppVersion}
AppPublisher=NetzMonitor
DefaultDirName={autopf}\NetzMonitor
DefaultGroupName=NetzMonitor
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir={#Ausgabe}
OutputBaseFilename=NetzMonitor-Setup-{#AppVersion}
SetupIconFile={#Quelle}\NetzMonitor.ico
UninstallDisplayIcon={app}\NetzMonitor.ico
UninstallDisplayName=NetzMonitor {#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=no

[Languages]
Name: "de"; MessagesFile: "compiler:Languages\German.isl"

[Tasks]
Name: "autostart"; Description: "NetzMonitor bei der Anmeldung automatisch starten (mit Adminrechten, ohne Rückfrage)"; Flags: unchecked
Name: "sandbox"; Description: "Windows Sandbox einschalten (für „Beobachten“ in abgeschotteter Umgebung; danach ist ein Neustart des PCs nötig)"; Flags: unchecked; Check: SandboxEinschaltbar
Name: "desktopicon"; Description: "Verknüpfung auf dem Desktop"; Flags: unchecked

[Files]
Source: "{#Quelle}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\NetzMonitor"; Filename: "{app}\python\pythonw.exe"; Parameters: """{app}\main.py"" --hintergrund"; WorkingDir: "{app}"; IconFilename: "{app}\NetzMonitor.ico"; Comment: "Netzwerkverkehr je Programm"
Name: "{autodesktop}\NetzMonitor"; Filename: "{app}\python\pythonw.exe"; Parameters: """{app}\main.py"" --hintergrund"; WorkingDir: "{app}"; IconFilename: "{app}\NetzMonitor.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\python\python.exe"; Parameters: "{code:EinrichtenParameter}"; WorkingDir: "{app}"; Flags: runhidden waituntilterminated; StatusMsg: "NetzMonitor wird eingerichtet …"
Filename: "{app}\python\pythonw.exe"; Parameters: """{app}\main.py"" --hintergrund"; WorkingDir: "{app}"; Description: "NetzMonitor jetzt starten"; Flags: postinstall nowait skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\__pycache__"
Type: filesandordirs; Name: "{app}\netzmonitor"
Type: filesandordirs; Name: "{app}\python"

[Code]
var
  BandbreitePage: TInputQueryWizardPage;
  SandboxGeprueft, SandboxMoeglich: Boolean;
  Aufraeumen, DatenLoeschen: Boolean;

{ Windows Sandbox: nur anbieten, wenn das Feature vorhanden und noch ausgeschaltet ist (Pro/Enterprise). }
function SandboxEinschaltbar: Boolean;
var
  Code: Integer;
begin
  if not SandboxGeprueft then
  begin
    SandboxGeprueft := True;
    SandboxMoeglich := Exec('powershell.exe',
      '-NoProfile -NonInteractive -Command "$f = Get-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -ErrorAction SilentlyContinue; if ($f -and [string]$f.State -eq ''Disabled'') { exit 10 } else { exit 0 }"',
      '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 10);
  end;
  Result := SandboxMoeglich;
end;

function ZahlOk(const S: String): Boolean;
var
  N: Integer;
begin
  N := StrToIntDef(Trim(S), -1);
  Result := (N >= 1) and (N <= 10000);
end;

procedure InitializeWizard;
begin
  BandbreitePage := CreateInputQueryPage(wpSelectTasks,
    'Bandbreite deiner Internetleitung',
    'Wie schnell ist deine Leitung?',
    'NetzMonitor nutzt den Upload als Obergrenze für die Drossel-Pfeile auf der Seite „Programme“ ' +
    '(1 Mbit/s bis zu diesem Wert). Steht im Vertrag oder im Router, z. B. bei der Fritzbox unter „Internet → Online-Monitor“. ' +
    'Später jederzeit unter Einstellungen (Zahnrad) änderbar.');
  BandbreitePage.Add('Upload in Mbit/s:', False);
  BandbreitePage.Add('Download in Mbit/s:', False);
  BandbreitePage.Values[0] := ExpandConstant('{param:UPLOAD|40}');
  BandbreitePage.Values[1] := ExpandConstant('{param:DOWNLOAD|100}');
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (BandbreitePage <> nil) and (CurPageID = BandbreitePage.ID) then
    if not (ZahlOk(BandbreitePage.Values[0]) and ZahlOk(BandbreitePage.Values[1])) then
    begin
      MsgBox('Bitte für Upload und Download jeweils eine ganze Zahl zwischen 1 und 10000 eingeben.', mbError, MB_OK);
      Result := False;
    end;
end;

{ Seite „Bereit zur Installation“: Bandbreite mit anzeigen. }
function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo,
  MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
begin
  Result := MemoDirInfo + NewLine + NewLine +
    'Internetleitung:' + NewLine +
    Space + 'Upload ' + Trim(BandbreitePage.Values[0]) + ' Mbit/s, Download ' + Trim(BandbreitePage.Values[1]) + ' Mbit/s';
  if MemoTasksInfo <> '' then
    Result := Result + NewLine + NewLine + MemoTasksInfo;
end;

function EinrichtenParameter(Param: String): String;
var
  Up, Down: String;
begin
  Up := Trim(BandbreitePage.Values[0]);
  Down := Trim(BandbreitePage.Values[1]);
  if not ZahlOk(Up) then Up := '40';
  if not ZahlOk(Down) then Down := '100';
  Result := '"' + ExpandConstant('{app}\main.py') + '" --einrichten --upload ' + Up + ' --download ' + Down;
  if WizardIsTaskSelected('autostart') then
    Result := Result + ' --autostart ja'
  else
    Result := Result + ' --autostart nein';
  if WizardIsTaskSelected('sandbox') then
    Result := Result + ' --sandbox';
end;

{ Laufendes NetzMonitor aus diesem Ordner beenden (Update/Deinstallation). }
procedure NetzMonitorBeenden(const Ordner: String);
var
  Code: Integer;
begin
  Exec('powershell.exe',
    '-NoProfile -NonInteractive -Command "$o = ''' + Ordner + '\python\''; Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($o, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"',
    '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  NetzMonitorBeenden(ExpandConstant('{app}'));
  Result := '';
end;

function NeedRestart: Boolean;
begin
  Result := WizardIsTaskSelected('sandbox');
end;

{ ---------------- Deinstallation ---------------- }
function InitializeUninstall: Boolean;
begin
  Result := True;
  Aufraeumen := CompareText(ExpandConstant('{param:AUFRAEUMEN|ja}'), 'nein') <> 0;
  DatenLoeschen := CompareText(ExpandConstant('{param:DATEN|behalten}'), 'loeschen') = 0;
  if not UninstallSilent then
  begin
    Aufraeumen := MsgBox('Alles entfernen, was NetzMonitor in Windows angelegt hat?' + #13#10#13#10 +
      'Firewall-Sperren und Sperrlisten-Regeln, Upload-Drosselungen, geplante Aufgaben, Autostart; ' +
      'eine aktive Notfall-Sperre wird aufgehoben.' + #13#10#13#10 +
      'Empfohlen: Ja. Bei „Nein“ bleiben die Sperren in der Windows-Firewall bestehen.',
      mbConfirmation, MB_YESNO) = IDYES;
    DatenLoeschen := MsgBox('Auch deine Daten löschen (aufgezeichneter Verlauf, Einstellungen, Sperrlisten)?' + #13#10#13#10 +
      'Bei „Nein“ bleiben sie in ' + ExpandConstant('{commonappdata}\NetzMonitor') + ' und werden bei einer neuen Installation wieder verwendet.',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
  end;
  NetzMonitorBeenden(ExpandConstant('{app}'));
end;

{ Aufräumen hier im Code: Bedingungen in [UninstallRun] wertet Inno schon bei der Installation aus. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if (CurUninstallStep = usUninstall) and Aufraeumen then
  begin
    UninstallProgressForm.StatusLabel.Caption := 'Firewall-Regeln, Drosselungen und Aufgaben werden entfernt …';
    Exec(ExpandConstant('{app}\python\python.exe'), '"' + ExpandConstant('{app}\main.py') + '" --aufraeumen',
      ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, Code);
    Log('Aufräumen beendet, Code ' + IntToStr(Code));
  end;
  if (CurUninstallStep = usPostUninstall) and DatenLoeschen then
    DelTree(ExpandConstant('{commonappdata}\NetzMonitor'), True, True, True);
end;
