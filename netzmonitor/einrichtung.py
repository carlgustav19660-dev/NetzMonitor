"""Einrichtung und Aufräumen für den Installer (NetzMonitor-Setup).

einrichten(): nach der Installation – Bandbreite der Leitung speichern, Autostart an/aus, Windows Sandbox einschalten.
aufraeumen(): bei der Deinstallation – alles entfernen, was NetzMonitor in Windows angelegt hat:
  Notfall-Sperre (Standard „ausgehend erlauben“ wiederherstellen), Unterwegs-Profil, Blockier-Protokoll
  (alte Überwachungsrichtlinie), Firewall-Regeln „NetzMonitor …“, Upload-Drosselungen (QoS) und Aufgaben
  der Aufgabenplanung (Ordner \\NetzMonitor\\ und Autostart).
Jeder Schritt läuft für sich; ein Fehler hält die übrigen nicht auf. Ergebnis als Textzeilen (für die Logdatei).
"""
import subprocess

from . import autostart, datenbank
from .einstellungen import Einstellungen
from .notfall import powershell

SKRIPT_REGELN = r"""
$r = @(Get-NetFirewallRule -DisplayName 'NetzMonitor*' -ErrorAction SilentlyContinue)
$r | Remove-NetFirewallRule -ErrorAction SilentlyContinue
"$($r.Count)"
"""
SKRIPT_QOS = r"""
$q = @(Get-NetQosPolicy -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'NetzMonitor Drossel *' })
$q | ForEach-Object { Remove-NetQosPolicy -Name $_.Name -Confirm:$false -ErrorAction SilentlyContinue }
"$($q.Count)"
"""
SKRIPT_AUFGABEN = r"""
$a = @(Get-ScheduledTask -TaskPath '\NetzMonitor\' -ErrorAction SilentlyContinue)
$a | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
try { $s = New-Object -ComObject Schedule.Service; $s.Connect(); $s.GetFolder('\').DeleteFolder('NetzMonitor', 0) } catch {}
"$($a.Count)"
"""


def einrichten(db_pfad, upload=None, download=None, autostart_an=None, sandbox=False, basis=None, port=8777):
    zeilen = []
    datenbank.anlegen(db_pfad).close()
    e = Einstellungen(db_pfad)
    werte = {}
    for name, wert in (("up_mbit", upload), ("down_mbit", download)):
        if wert is not None:
            werte[name] = min(10000, max(1, int(wert)))
    if werte:
        e.mehrere_setzen("bandbreite", werte)
        zeilen.append(f"Bandbreite gespeichert: {werte}")
    if autostart_an is True:
        autostart.einrichten(basis, port)
        zeilen.append("Autostart eingerichtet")
    elif autostart_an is False and autostart.aktiv():
        autostart.entfernen()
        zeilen.append("Autostart entfernt")
    if sandbox:
        from . import sandbox as sandbox_modul
        z = sandbox_modul.zustand_ermitteln()
        if z["zustand"] == "aus":
            r = subprocess.run(["dism", "/online", "/enable-feature", f"/featurename:{sandbox_modul.FEATURE}", "/all",
                                "/norestart", "/english"], capture_output=True, text=True, timeout=900,
                               creationflags=0x08000000)
            zeilen.append(f"Windows Sandbox einschalten: Code {r.returncode}"
                          + (" (Neustart nötig)" if r.returncode in (0, 3010) else ""))
        else:
            zeilen.append(f"Windows Sandbox nicht eingeschaltet: Zustand {z['zustand']}")
    return zeilen


def _schritt(zeilen, name, funktion):
    try:
        erg = funktion()
        zeilen.append(f"{name}: {erg if erg is not None else 'erledigt'}")
    except Exception as fehler:  # noqa: BLE001
        zeilen.append(f"{name}: FEHLER {fehler}")


def aufraeumen(db_pfad, ps=powershell):
    zeilen = []
    e = Einstellungen(db_pfad) if db_pfad else None

    def notfall_aus():
        from .notfall import Notfall
        n = Notfall(e, ps=ps)
        if not n.status().get("aktiv"):
            return "war aus"
        n.ausschalten()
        return "aufgehoben"

    def unterwegs_aus():
        from .netzprofile import Netzprofile
        np = Netzprofile(db_pfad, e, None, ps=ps)
        if not (e.get("netzprofile") or {}).get("angewendet"):
            return "war aus"
        np._aufheben()
        return "aufgehoben"

    def blockprotokoll_aus():
        from .blockiert import richtlinie_setzen
        vorher = e.get("blockprotokoll", "vorher")
        if not e.get("blockprotokoll", "aktiv", False) or vorher is None:
            return "war aus"
        richtlinie_setzen(bool(vorher & 1), bool(vorher & 2))
        e.setzen("blockprotokoll", "aktiv", False)
        return "alte Überwachungsrichtlinie wiederhergestellt"

    if e:
        _schritt(zeilen, "Notfall-Sperre", notfall_aus)
        _schritt(zeilen, "Unterwegs-Profil", unterwegs_aus)
        _schritt(zeilen, "Blockier-Protokoll", blockprotokoll_aus)
    _schritt(zeilen, "Firewall-Regeln entfernt", lambda: (ps(SKRIPT_REGELN) or "").strip())
    _schritt(zeilen, "Upload-Drosselungen entfernt", lambda: (ps(SKRIPT_QOS) or "").strip())
    _schritt(zeilen, "Aufgaben entfernt", lambda: (ps(SKRIPT_AUFGABEN) or "").strip())
    _schritt(zeilen, "Autostart", lambda: (autostart.entfernen() or "entfernt") if autostart.aktiv() else "war aus")
    return zeilen
