"""Prüft die Teile, die Administratorrechte brauchen – und räumt danach alles wieder auf.

- Firewall-Regeln: ausgehend (Ziel+Port), eingehend (Port), Programm offline (beide Richtungen)
- Sperrliste als Firewall-Regel (Spamhaus DROP) an- und abschalten
- Offene Ports mit vollständiger Firewall-Auswertung
- Autostart-Aufgabe anlegen, prüfen, entfernen (nur wenn noch keine eingerichtet ist)

Aufruf (als Administrator):  python tests\\admintest.py   → Ergebnis in tests\\admintest.txt
Alle Testregeln betreffen nur notepad.exe bzw. die Test-Adresse 203.0.113.7 (TEST-NET-3).
"""
import json
import os
import subprocess
import sys
import tempfile
import traceback

BASIS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASIS)

from netzmonitor import autostart, datenbank  # noqa: E402
from netzmonitor.eingehend import OffenePorts  # noqa: E402
from netzmonitor.einstellungen import Einstellungen  # noqa: E402
from netzmonitor.firewall import Sperrverwaltung  # noqa: E402
from netzmonitor.sperrlisten import Listenverwaltung  # noqa: E402

NOTEPAD = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")
zeilen, fehler = [], []


def log(*teile):
    text = " ".join(str(t) for t in teile)
    print(text)
    zeilen.append(text)


def pruefe(bedingung, text):
    log(("  OK   " if bedingung else "  FEHLER ") + text)
    if not bedingung:
        fehler.append(text)


def regeln(name):
    """Firewall-Regeln mit diesem Anzeigenamen (sprachunabhängig über PowerShell)."""
    skript = (f"$r = @(Get-NetFirewallRule -DisplayName '{name}' -ErrorAction SilentlyContinue | ForEach-Object {{"
              "  $p = $_ | Get-NetFirewallPortFilter; $a = $_ | Get-NetFirewallAddressFilter;"
              "  [pscustomobject]@{d=[string]$_.Direction; a=[string]$_.Action; lp=[string]$p.LocalPort;"
              "  rp=[string]$p.RemotePort; ra=[string]($a.RemoteAddress -join ',')} }); ConvertTo-Json -InputObject $r -Compress")
    erg = subprocess.run(["powershell", "-NoProfile", "-Command", skript], capture_output=True, text=True)
    try:
        return json.loads(erg.stdout or "[]")
    except ValueError:
        return []


def test_einzelsperren(db):
    log("Einzelsperren (Firewall-Regeln 'NetzMonitor #…'):")
    # IDs weit oberhalb echter Sperren, damit keine vorhandene Regel "NetzMonitor #<id>" berührt wird
    conn = datenbank.verbinden(db)
    conn.execute("INSERT INTO sperren(id, programm, ziel, ips, erstellt) VALUES(990000, 'platzhalter', '-', '', 0)")
    conn.commit()
    conn.close()
    if any(regeln(f"NetzMonitor #{i}") for i in range(990001, 990004)):
        log("  übersprungen – Regeln mit den Test-Nummern existieren bereits")
        return
    sp = Sperrverwaltung(db)
    ids = []
    try:
        ids.append(sp.anlegen(NOTEPAD, "203.0.113.7", 443, "TCP", "aus"))
        r = regeln(f"NetzMonitor #{ids[-1]}")
        pruefe(len(r) == 1 and r[0]["d"] == "Outbound" and r[0]["a"] == "Block" and r[0]["rp"] == "443"
               and "203.0.113.7" in r[0]["ra"], f"ausgehend Ziel+Port: {r}")

        ids.append(sp.anlegen(NOTEPAD, "*", 5555, "TCP", "ein"))
        r = regeln(f"NetzMonitor #{ids[-1]}")
        pruefe(len(r) == 1 and r[0]["d"] == "Inbound" and r[0]["lp"] == "5555" and r[0]["ra"] in ("Any", "*"),
               f"eingehend Port: {r}")

        ids.append(sp.anlegen(NOTEPAD, "*", None, None, "beide"))
        r = regeln(f"NetzMonitor #{ids[-1]}")
        pruefe(sorted(x["d"] for x in r) == ["Inbound", "Outbound"] and all(x["ra"] in ("Any", "*") for x in r),
               f"Programm offline (beide Richtungen): {r}")
        pruefe(len(sp.liste()) == 4, "3 Sperren in der Datenbank (+ Platzhalter)")
    finally:
        for i in ids:
            sp.entfernen(i)
    pruefe(all(not regeln(f"NetzMonitor #{i}") for i in ids), "alle Testregeln wieder entfernt")


def test_sperrliste(db, ordner):
    log("Sperrliste als Firewall-Regel (Spamhaus DROP):")
    l = Listenverwaltung(ordner, Einstellungen(db), firewall_erlaubt=True)
    name = "NetzMonitor Liste spamhaus"
    if regeln(name):
        log("  übersprungen – die Spamhaus-Sperre ist bereits aktiv (wird nicht angetastet)")
        return
    try:
        l.herunterladen("spamhaus")
        l.optionen_setzen("spamhaus", True, True)
        r = regeln(name)
        pruefe(len(r) >= 2 and {x["d"] for x in r} == {"Inbound", "Outbound"} and all(x["a"] == "Block" for x in r),
               f"{len(r)} Regeln angelegt (ein+aus), {l.status['spamhaus'].get('anzahl')} Netze")
        pruefe(l.treffer("1.10.16.5") == ["spamhaus"], "Abgleich 1.10.16.5 → spamhaus")
    finally:
        l.optionen_setzen("spamhaus", True, False)
    pruefe(not regeln(name), "Listenregeln wieder entfernt")


def test_ports():
    log("Offene Ports:")
    erg = OffenePorts().liste()
    pruefe(erg["voll"], "Firewall vollständig ausgewertet (Port-/Adressfilter lesbar)")
    profile = [p["name"] for p in erg["profile"] if p.get("aktuell")]
    log(f"  aktive Profile: {profile}, Firewall aus: {erg['firewall_aus']}")
    for p in erg["ports"]:
        log(f"  {p['zustand']:10} {p['proto']}/{p['port']:<6} {p['schluessel'][:70]} – {p['firewall']}")
    pruefe(not any(p["zustand"] == "unbekannt" for p in erg["ports"]), "kein Port mit Zustand 'unbekannt'")


def test_autostart():
    log("Autostart:")
    if autostart.aktiv():
        log("  übersprungen – Autostart ist bereits eingerichtet (wird nicht angetastet)")
        return
    try:
        autostart.einrichten(BASIS, 8777)
        pruefe(autostart.aktiv(), "Aufgabe 'NetzMonitor' angelegt")
        xml = subprocess.run(["schtasks", "/Query", "/TN", autostart.AUFGABE, "/XML"], capture_output=True).stdout
        xml = xml.decode("utf-16", "replace") if xml[:2] in (b"\xff\xfe", b"\xfe\xff") else xml.decode("cp850", "replace")
        pruefe("HighestAvailable" in xml and "--hintergrund" in xml, "läuft mit höchsten Rechten im Hintergrund")
    finally:
        autostart.entfernen()
    pruefe(not autostart.aktiv(), "Aufgabe wieder entfernt")
    pruefe(not os.path.exists(os.path.join(autostart.desktop_ordner(), "NetzMonitor.url")), "Desktop-Verknüpfung entfernt")


def main():
    import ctypes
    for strom in (sys.stdout, sys.stderr):
        try:
            strom.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("Bitte als Administrator starten.")
        return 2
    with tempfile.TemporaryDirectory() as d:
        db = os.path.join(d, "test.db")
        datenbank.anlegen(db).close()
        for test in (lambda: test_einzelsperren(db), lambda: test_sperrliste(db, os.path.join(d, "listen")),
                     test_ports, test_autostart):
            try:
                test()
            except Exception:  # noqa: BLE001
                fehler.append("Ausnahme")
                log(traceback.format_exc())
    log("ERGEBNIS: " + ("ALLES OK" if not fehler else f"{len(fehler)} FEHLER"))
    with open(os.path.join(BASIS, "tests", "admintest.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(zeilen) + "\n")
    return 0 if not fehler else 1


if __name__ == "__main__":
    sys.exit(main())
