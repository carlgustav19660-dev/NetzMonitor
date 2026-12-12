"""Beobachten in der Windows Sandbox (Host-Seite).

NetzMonitor sieht von außen nicht, welches Programm in der Sandbox welche Verbindung aufbaut – der
ganze Verkehr der Sandbox kommt beim PC als ein Block an. Deshalb läuft in der Sandbox ein kleiner
Wächter (sandbox_agent.py) mit derselben Technik wie „Beobachten“ auf dem PC. Er schreibt seinen Stand
laufend als JSON in einen freigegebenen Ergebnisordner, den NetzMonitor hier einliest.

Aufbau eines Laufs (Ordner daten/sandbox/<sitzung>/):
  nm/        Kopie des netzmonitor-Pakets + Startskript   → C:\\NM\\nm        (nur lesen)
  programm/  nur die Exe, falls ihr Ordner zu groß/zu privat ist → C:\\NM\\programm (nur lesen)
  ergebnis/  auftrag.json, stand.json, stopp.json, agent.log → C:\\NM\\ergebnis  (schreibbar)
  sitzung.wsb
Python wird aus der vorhandenen Installation nur lesend eingebunden (C:\\NM\\python).
"""
import json
import os
import shutil
import subprocess
import sys
import time
import winreg
from xml.sax.saxutils import escape

SB = "C:\\NM"
SB_PYTHON = SB + "\\python"
SB_NM = SB + "\\nm"
SB_PROGRAMM = SB + "\\programm"
SB_ERGEBNIS = SB + "\\ergebnis"

# Fenster einer offenen Sandbox (WindowsSandboxServer.exe läuft nach dem ersten Start dauerhaft weiter – nicht zählen)
SANDBOX_PROZESSE = {"windowssandbox.exe", "windowssandboxclient.exe", "windowssandboxremotesession.exe"}
MAX_DATEIEN = 400          # Programmordner wird nur bis zu dieser Größe ganz eingebunden
MAX_BYTES = 1500 * 1024 * 1024
START_WARTEN_S = 240       # so lange darf die Sandbox bis zur ersten Meldung des Wächters brauchen
HERZSCHLAG_S = 20          # meldet sich der Wächter so lange nicht, gilt die Sandbox als geschlossen


FEATURE = "Containers-DisposableClientVM"
HOME_EDITIONEN = {"core", "coren", "coresinglelanguage", "corecountryspecific"}

HINWEISE = {
    "aus": "Die Windows Sandbox ist auf diesem PC nicht eingeschaltet. Sie gehört zu Windows und lässt sich hier "
           "einschalten – danach ist ein Neustart nötig.",
    "neustart": "Die Windows Sandbox wurde eingeschaltet. Sie ist nach dem nächsten Neustart des PCs nutzbar.",
    "home": "Die Windows Sandbox gibt es nur in Windows Pro, Enterprise und Education – nicht in Windows Home. "
            "Beobachten auf diesem PC geht trotzdem.",
    "virt_aus": "Die Windows Sandbox ist eingeschaltet, aber die Virtualisierung des Prozessors ist im BIOS/UEFI "
                "ausgeschaltet (Intel VT-x bzw. AMD-V / SVM). Ohne sie startet die Sandbox nicht.",
    "fehlt": "Die Windows Sandbox ist in dieser Windows-Version nicht vorhanden.",
}
VIRT_HINWEIS = (" Außerdem ist die Virtualisierung des Prozessors im BIOS/UEFI ausgeschaltet (Intel VT-x bzw. AMD-V / SVM) "
                "– die musst du dort zusätzlich einschalten.")

_zustand_cache = {"zeit": 0, "wert": None}
_einschalten = {"laeuft": False, "ergebnis": None, "fehler": None}


def _sandbox_programm_da():
    system32 = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32")
    if os.path.isfile(os.path.join(system32, "WindowsSandbox.exe")) or shutil.which("wsb") \
            or shutil.which("WindowsSandbox"):
        return True
    # Neuere Windows-Versionen: Sandbox als App – dann ist .wsb mit einem Programm verknüpft
    try:
        with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, ".wsb") as k:
            progid = winreg.QueryValueEx(k, "")[0]
        with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, progid + r"\shell\open\command") as k:
            return bool(winreg.QueryValueEx(k, "")[0])
    except OSError:
        return False


def _edition():
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            return str(winreg.QueryValueEx(k, "EditionID")[0])
    except OSError:
        return ""


def _windows_abfragen():
    """Feature-Status (1 an, 2 aus, 3/None nicht vorhanden) und ob Virtualisierung nutzbar ist – per WMI."""
    befehl = (f"$f = Get-CimInstance Win32_OptionalFeature -Filter \"Name='{FEATURE}'\"; "
              "$c = Get-CimInstance Win32_ComputerSystem; $p = @(Get-CimInstance Win32_Processor)[0]; "
              "[pscustomobject]@{f = if ($f) { [int]$f.InstallState } else { $null }; "
              "h = [bool]$c.HypervisorPresent; v = [bool]$p.VirtualizationFirmwareEnabled} | ConvertTo-Json -Compress")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", befehl], capture_output=True,
                           text=True, timeout=30, creationflags=0x08000000)
        d = json.loads(r.stdout.strip() or "{}")
    except (OSError, ValueError, subprocess.SubprocessError):
        return "?", True
    return d.get("f"), bool(d.get("h") or d.get("v"))


def zustand_ermitteln(edition=None, programm_da=None, abfrage=None):
    """Zustand der Sandbox: an / aus / neustart / home / virt_aus / fehlt. Gibt dict mit Hinweis zurück."""
    if programm_da is None:
        programm_da = _sandbox_programm_da()
    edition = (_edition() if edition is None else edition).lower()
    if not programm_da and edition in HOME_EDITIONEN:
        return {"zustand": "home", "verfuegbar": False, "hinweis": HINWEISE["home"], "einschaltbar": False}
    feature, virt = (abfrage or _windows_abfragen)()
    if _einschalten.get("ergebnis") == "neustart" or (feature == 1 and not programm_da):
        z = "neustart"
    elif programm_da:
        z = "an" if virt else "virt_aus"
    elif feature == 3 or feature is None:
        z = "fehlt"
    else:
        z = "aus"                      # 2 = ausgeschaltet, "?" = Abfrage gescheitert
    if z == "an":
        return {"zustand": "an", "verfuegbar": True, "hinweis": None, "einschaltbar": False}
    hinweis = HINWEISE[z] + (VIRT_HINWEIS if z in ("aus", "neustart") and not virt else "")
    return {"zustand": z, "verfuegbar": False, "hinweis": hinweis, "einschaltbar": z == "aus"}


def zustand(neu=False):
    """Wie zustand_ermitteln, aber zwischengespeichert (die WMI-Abfrage dauert etwa eine Sekunde)."""
    if neu or not _zustand_cache["wert"] or time.time() - _zustand_cache["zeit"] > 300:
        _zustand_cache["wert"] = zustand_ermitteln()
        _zustand_cache["zeit"] = time.time()
    w = dict(_zustand_cache["wert"])
    w["einschalten"] = dict(_einschalten)
    return w


def verfuegbar():
    """(True, None) oder (False, Hinweistext)."""
    z = zustand()
    return z["verfuegbar"], z["hinweis"]


def einschalten():
    """Schaltet die Windows Sandbox ein (DISM, braucht Administratorrechte – NetzMonitor läuft im Live-Modus
    als Administrator). Läuft im Hintergrund, dauert meist 1–3 Minuten. Startet den PC NICHT neu."""
    import threading
    if _einschalten["laeuft"]:
        return
    _einschalten.update(laeuft=True, ergebnis=None, fehler=None)

    def lauf():
        try:
            r = subprocess.run(["dism", "/online", "/enable-feature", f"/featurename:{FEATURE}", "/all", "/norestart",
                                "/english"], capture_output=True, text=True, timeout=900, creationflags=0x08000000)
            if r.returncode in (0, 3010):
                _einschalten["ergebnis"] = "neustart"
            else:
                zeilen = [z.strip() for z in (r.stdout or "").splitlines() if z.strip()]
                _einschalten["ergebnis"] = "fehler"
                _einschalten["fehler"] = (f"Einschalten fehlgeschlagen (Code {r.returncode})"
                                          + (f": {zeilen[-1]}" if zeilen else "")
                                          + ". Du kannst es auch selbst tun: Windows-Suche → „Windows-Features "
                                          "aktivieren oder deaktivieren“ → „Windows-Sandbox“ anhaken.")
        except Exception as fehler:  # noqa: BLE001
            _einschalten["ergebnis"] = "fehler"
            _einschalten["fehler"] = f"Einschalten fehlgeschlagen: {fehler}"
        finally:
            _einschalten["laeuft"] = False
            _zustand_cache["wert"] = None

    threading.Thread(target=lauf, daemon=True, name="Sandbox einschalten").start()


def laeuft_schon(namen):
    """namen: Menge der Prozessnamen (klein). True, wenn schon eine Sandbox offen ist."""
    return bool(SANDBOX_PROZESSE & set(namen))


def _privater_ordner(ordner):
    o = os.path.normcase(os.path.normpath(ordner))
    home = os.path.expanduser("~")
    allgemein = {home, *(os.path.join(home, x) for x in ("Desktop", "Downloads", "Documents", "Dokumente",
                                                          "OneDrive", "Pictures", "Videos", "Music"))}
    if o in {os.path.normcase(os.path.normpath(x)) for x in allgemein}:
        return True
    return os.path.dirname(o) == o  # Laufwerkswurzel


def _ordner_klein(ordner):
    dateien = groesse = 0
    for wurzel, _, namen in os.walk(ordner):
        for n in namen:
            dateien += 1
            try:
                groesse += os.path.getsize(os.path.join(wurzel, n))
            except OSError:
                pass
            if dateien > MAX_DATEIEN or groesse > MAX_BYTES:
                return False
    return True


def programm_einbinden(pfad, lauf_ordner):
    """Entscheidet, wie das Programm in die Sandbox kommt.

    Gibt (host_ordner oder None, pfad_in_der_sandbox, ganzer_ordner) zurück. Programme aus dem
    Windows-Ordner gibt es in der Sandbox schon. Sonst wird der Programmordner nur lesend eingebunden –
    außer er ist ein allgemeiner Ordner (Downloads, Desktop …) oder sehr groß: Dann kommt nur die Exe
    mit, damit das Programm in der Sandbox nicht an deine übrigen Dateien kommt.
    """
    windir = os.path.normcase(os.environ.get("WINDIR", r"C:\Windows")) + os.sep
    if os.path.normcase(pfad).startswith(windir):
        return None, pfad, False
    ordner = os.path.dirname(pfad)
    if not _privater_ordner(ordner) and _ordner_klein(ordner):
        return ordner, SB_PROGRAMM + "\\" + os.path.basename(pfad), True
    ziel = os.path.join(lauf_ordner, "programm")
    os.makedirs(ziel, exist_ok=True)
    shutil.copy2(pfad, ziel)
    return ziel, SB_PROGRAMM + "\\" + os.path.basename(pfad), False


def paket_kopieren(ziel):
    """Kopiert das netzmonitor-Paket (nur .py) und ein Startskript für den Wächter."""
    quelle = os.path.dirname(os.path.abspath(__file__))
    paket = os.path.join(ziel, "netzmonitor")
    os.makedirs(paket, exist_ok=True)
    for n in os.listdir(quelle):
        if n.endswith(".py"):
            shutil.copy2(os.path.join(quelle, n), paket)
    with open(os.path.join(ziel, "start_agent.py"), "w", encoding="utf-8") as f:
        f.write("import os, sys\n"
                "sys.dont_write_bytecode = True\n"
                "sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\n"
                "from netzmonitor.sandbox_agent import main\n"
                "sys.exit(main(sys.argv[1]))\n")


def wsb_text(python_ordner, programm_ordner, nm_ordner, ergebnis_ordner, netz=True):
    ordner = [(python_ordner, SB_PYTHON, True), (nm_ordner, SB_NM, True), (ergebnis_ordner, SB_ERGEBNIS, False)]
    if programm_ordner:
        ordner.append((programm_ordner, SB_PROGRAMM, True))
    zuordnung = "".join(
        f"    <MappedFolder><HostFolder>{escape(h)}</HostFolder><SandboxFolder>{escape(s)}</SandboxFolder>"
        f"<ReadOnly>{'true' if ro else 'false'}</ReadOnly></MappedFolder>\n" for h, s, ro in ordner)
    befehl = f"{SB_PYTHON}\\pythonw.exe {SB_NM}\\start_agent.py {SB_ERGEBNIS}"
    return ("<Configuration>\n"
            f"  <Networking>{'Enable' if netz else 'Disable'}</Networking>\n"
            "  <ClipboardRedirection>Disable</ClipboardRedirection>\n"
            "  <PrinterRedirection>Disable</PrinterRedirection>\n"
            "  <AudioInput>Disable</AudioInput>\n"
            "  <VideoInput>Disable</VideoInput>\n"
            "  <MappedFolders>\n" + zuordnung + "  </MappedFolders>\n"
            f"  <LogonCommand><Command>{escape(befehl)}</Command></LogonCommand>\n"
            "</Configuration>\n")


def json_schreiben(pfad, daten):
    tmp = pfad + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(daten, f, ensure_ascii=False)
    # Über den freigegebenen Sandbox-Ordner schlägt das Ersetzen fehl, solange die andere Seite die Datei
    # gerade liest – kurz warten und erneut versuchen
    for versuch in range(40):
        try:
            os.replace(tmp, pfad)
            return
        except PermissionError:
            if versuch == 39:
                raise
            time.sleep(0.05)


def json_lesen(pfad):
    try:
        with open(pfad, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


class Lauf:
    """Ein Sandbox-Lauf für eine Sitzung (Host-Seite)."""

    def __init__(self, sitzung, basis_ordner):
        self.s = sitzung
        self.ordner = os.path.join(basis_ordner, str(sitzung.id))
        self.ergebnis = os.path.join(self.ordner, "ergebnis")
        self.gestartet = None
        self.letzter_stand = None

    def vorbereiten(self):
        if os.path.isdir(self.ordner):
            shutil.rmtree(self.ordner, ignore_errors=True)
        os.makedirs(self.ergebnis, exist_ok=True)
        nm = os.path.join(self.ordner, "nm")
        paket_kopieren(nm)
        host_programm, sb_pfad, ganz = programm_einbinden(self.s.pfad, self.ordner)
        python_ordner = os.path.dirname(sys.executable)
        if not os.path.isfile(os.path.join(python_ordner, "pythonw.exe")):
            python_ordner = sys.base_prefix
        json_schreiben(os.path.join(self.ergebnis, "auftrag.json"), {
            "sitzung": self.s.id, "pfad": sb_pfad, "argumente": self.s.argumente,
            "modus": self.s.modus, "kopieren": SB_PROGRAMM if host_programm else None,
        })
        self.wsb = os.path.join(self.ordner, "sitzung.wsb")
        with open(self.wsb, "w", encoding="utf-8") as f:
            f.write(wsb_text(python_ordner, host_programm, nm, self.ergebnis, netz=self.s.modus != "offline"))
        return {"ganzer_ordner": ganz, "programm_ordner": host_programm}

    def starten(self):
        self.gestartet = time.time()
        # NetzMonitor läuft erhöht – die Sandbox über den (normalen) Explorer öffnen
        subprocess.Popen(["explorer.exe", self.wsb], creationflags=subprocess.CREATE_NO_WINDOW)

    def stand(self):
        """Neuester Stand des Wächters oder None."""
        st = json_lesen(os.path.join(self.ergebnis, "stand.json"))
        if st:
            self.letzter_stand = st
        return st

    def herzschlag_alter(self):
        try:
            return time.time() - os.path.getmtime(os.path.join(self.ergebnis, "stand.json"))
        except OSError:
            return None

    def stopp_anfordern(self, beenden, schliessen=False):
        json_schreiben(os.path.join(self.ergebnis, "stopp.json"), {"beenden": bool(beenden), "schliessen": bool(schliessen)})

    def log_ende(self, zeilen=8):
        try:
            with open(os.path.join(self.ergebnis, "agent.log"), encoding="utf-8", errors="replace") as f:
                return "".join(f.readlines()[-zeilen:]).strip()
        except OSError:
            return ""


def alte_laeufe_entfernen(basis_ordner, behalten=()):
    """Löscht Arbeitsordner früherer Läufe (nur Unterordner mit Zahlennamen in daten/sandbox)."""
    if not os.path.isdir(basis_ordner):
        return
    for n in os.listdir(basis_ordner):
        if n.isdigit() and int(n) not in behalten:
            shutil.rmtree(os.path.join(basis_ordner, n), ignore_errors=True)
