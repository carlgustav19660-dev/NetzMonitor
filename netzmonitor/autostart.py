"""Autostart über die Windows-Aufgabenplanung: startet NetzMonitor bei der Anmeldung
unsichtbar mit Administratorrechten (ohne UAC-Abfrage)."""
import ctypes
import os
import subprocess
import sys
import tempfile
from xml.sax.saxutils import escape

AUFGABE = "NetzMonitor"


def _schtasks(*args):
    erg = subprocess.run(["schtasks", *args], capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    return erg.returncode, (erg.stdout + erg.stderr).decode("cp850", "replace").strip()


def desktop_ordner():
    puffer = ctypes.create_unicode_buffer(260)
    ctypes.windll.shell32.SHGetFolderPathW(None, 0x10, None, 0, puffer)  # CSIDL_DESKTOPDIRECTORY
    return puffer.value


def aktiv():
    return _schtasks("/Query", "/TN", AUFGABE)[0] == 0


def einrichten(basis, port):
    pythonw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    if not os.path.exists(pythonw):
        pythonw = sys.executable
    benutzer = f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', '')}"
    argumente = f'"{os.path.join(basis, "main.py")}" --kein-browser --hintergrund --port {port}'
    xml = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>NetzMonitor: Netzwerkverkehr je Programm aufzeichnen</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>{escape(benutzer)}</UserId><Delay>PT20S</Delay></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>{escape(benutzer)}</UserId><LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>{escape(pythonw)}</Command><Arguments>{escape(argumente)}</Arguments>
      <WorkingDirectory>{escape(basis)}</WorkingDirectory></Exec>
  </Actions>
</Task>"""
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False, encoding="utf-16") as f:
        f.write(xml)
        datei = f.name
    try:
        code, text = _schtasks("/Create", "/TN", AUFGABE, "/XML", datei, "/F")
    finally:
        os.remove(datei)
    if code != 0:
        raise RuntimeError(text or "Aufgabe konnte nicht angelegt werden")
    # Verknüpfung zur Oberfläche auf dem Desktop
    try:
        with open(os.path.join(desktop_ordner(), "NetzMonitor.url"), "w", encoding="utf-8") as f:
            f.write(f"[InternetShortcut]\nURL=http://127.0.0.1:{port}/\n")
    except OSError:
        pass


def entfernen():
    code, text = _schtasks("/Delete", "/TN", AUFGABE, "/F")
    if code != 0 and aktiv():
        raise RuntimeError(text)
    try:
        os.remove(os.path.join(desktop_ordner(), "NetzMonitor.url"))
    except OSError:
        pass
