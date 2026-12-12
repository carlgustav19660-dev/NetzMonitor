"""Befristete Regeln: Zeitpunkt des Ablaufs und Aufräum-Aufgaben in der Windows-Aufgabenplanung.

Die Windows-Firewall kennt keine Ablaufzeit. Damit eine befristete Sperre auch dann endet, wenn
NetzMonitor gerade nicht läuft, legt NetzMonitor eine einmalige Aufgabe unter \\NetzMonitor\\ an
(läuft als SYSTEM, wird nachgeholt, falls der PC zur Ablaufzeit aus war). „Bis zum Neustart“
nutzt eine Aufgabe mit dem Auslöser „Beim Systemstart“. Läuft NetzMonitor, räumt es selbst auf.
"""
import ctypes
import math
import os
import subprocess
import time

ORDNER = "\\NetzMonitor\\"

SKRIPT = r"""
$ErrorActionPreference = 'Stop'
$a = New-ScheduledTaskAction -Execute $env:NM_PROG -Argument $env:NM_ARGS
if ($env:NM_SEK -eq 'start') { $t = New-ScheduledTaskTrigger -AtStartup }
else { $t = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddSeconds([int]$env:NM_SEK)) }
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
Register-ScheduledTask -TaskPath $env:NM_ORDNER -TaskName $env:NM_NAME -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null
"""


def startzeit():
    """Startzeit des PCs (Unixzeit, auf 10 s gerundet) – ändert sich nur durch einen Neustart."""
    kernel32 = ctypes.windll.kernel32
    kernel32.GetTickCount64.restype = ctypes.c_ulonglong
    return int(round((time.time() - kernel32.GetTickCount64() / 1000) / 10) * 10)


def neu_gestartet(gespeichert):
    return gespeichert is not None and abs(startzeit() - gespeichert) > 120


def dauer_auswerten(dauer):
    """'1h', '30m', '1d', 'neustart', None/'' → (bis, bis_neustart)."""
    if not dauer:
        return None, None
    if dauer == "neustart":
        return None, startzeit()
    einheit = {"m": 60, "h": 3600, "d": 86400}.get(str(dauer)[-1:])
    try:
        menge = int(str(dauer)[:-1])
    except ValueError:
        menge = 0
    if not einheit or menge <= 0 or menge > 1000:
        raise ValueError("Ungültige Dauer")
    return int(time.time()) + menge * einheit, None


def aufgabe_anlegen(name, programm, argumente, bis=None, bis_neustart=None):
    # 2 s Puffer, damit die Aufgabe nicht vor der gespeicherten Ablaufzeit läuft
    sek = "start" if bis_neustart else str(max(5, math.ceil(bis - time.time()) + 2))
    umgebung = dict(os.environ, NM_PROG=programm, NM_ARGS=argumente, NM_SEK=sek, NM_NAME=name, NM_ORDNER=ORDNER)
    erg = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", SKRIPT], env=umgebung,
                         capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW, timeout=60)
    if erg.returncode != 0:
        text = erg.stderr.decode("cp850", "replace").strip().splitlines()
        raise RuntimeError("Aufgabe für den Ablauf konnte nicht angelegt werden: " + (text[0] if text else "?"))


def aufgabe_loeschen(name):
    subprocess.run(["schtasks", "/delete", "/tn", ORDNER + name, "/f"], capture_output=True,
                   creationflags=subprocess.CREATE_NO_WINDOW)


def aufgaben():
    """Namen aller Aufgaben im NetzMonitor-Ordner."""
    erg = subprocess.run(["schtasks", "/query", "/fo", "csv", "/nh"], capture_output=True,
                         creationflags=subprocess.CREATE_NO_WINDOW)
    namen = set()
    for zeile in erg.stdout.decode("cp850", "replace").splitlines():
        feld = zeile.split('","')[0].strip('"')
        if feld.startswith(ORDNER):
            namen.add(feld[len(ORDNER):])
    return namen
