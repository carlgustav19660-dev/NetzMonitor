"""Wächter in der Windows Sandbox: startet das Programm, beobachtet es und meldet den Stand nach draußen.

Wird von der Sandbox beim Anmelden gestartet (LogonCommand, siehe sandbox.py):
    pythonw C:\\NM\\nm\\start_agent.py C:\\NM\\ergebnis
Liest auftrag.json, schreibt jede Sekunde stand.json (atomar) und reagiert auf stopp.json.
"""
import ctypes
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

from . import datenbank
from .sandbox import json_lesen, json_schreiben

KOPIE = "C:\\Programm"


def sandbox_dicht_machen():
    """Attrappe in der Sandbox: alles nach außen sperren, nur die Namensauflösung des DNS-Clients erlauben.

    Anders als Regeln je Programm greift das sofort für jeden Prozess – auch für Dienste, geplante
    Aufgaben oder Code, der in andere Prozesse eingeschleust wird. Die Sandbox wird ohnehin verworfen.
    """
    # Die Grundeinstellung „ausgehend blockieren“ allein wirkt in der Sandbox nicht (getestet) – daher
    # ausdrückliche Sperrregeln. Sie haben Vorrang vor allen Erlaubnisregeln. Frei bleiben nur Port 53 zum
    # DNS-Server der Sandbox und die eigene Maschine (Loopback).
    def netsh(*a):
        r = subprocess.run(["netsh", "advfirewall", *a], capture_output=True, text=True, creationflags=0x08000000)
        if r.returncode != 0:
            raise RuntimeError("netsh " + " ".join(a) + ": " + (r.stdout + r.stderr).strip())
    dns = dns_server()
    print(time.strftime("%H:%M:%S"), "DNS-Server der Sandbox:", ", ".join(map(str, dns)) or "keiner gefunden")
    netsh("set", "allprofiles", "state", "on")
    netsh("set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound")
    frei4 = [ipaddress.ip_network("127.0.0.0/8")] + [ipaddress.ip_network(d) for d in dns if d.version == 4]
    frei6 = [ipaddress.ip_network("::1/128")] + [ipaddress.ip_network(d) for d in dns if d.version == 6]
    netze = ausser(ipaddress.ip_network("0.0.0.0/0"), frei4) + ausser(ipaddress.ip_network("::/0"), frei6)
    for i in range(0, len(netze), 40):
        netsh("firewall", "add", "rule", f"name=NetzMonitor Attrappe {i // 40 + 1}", "dir=out", "action=block",
              "enable=yes", "remoteip=" + ",".join(map(str, netze[i:i + 40])))
    if dns:
        for proto in ("TCP", "UDP"):
            netsh("firewall", "add", "rule", f"name=NetzMonitor Attrappe DNS-Server {proto}", "dir=out",
                  "action=block", "enable=yes", f"protocol={proto}", "remoteport=1-52,54-65535",
                  "remoteip=" + ",".join(map(str, dns)))


def ausser(netz, ausnahmen):
    """Teilnetze von netz ohne die Ausnahmen (Liste von Netzen derselben Version)."""
    rest = [netz]
    for a in ausnahmen:
        neu = []
        for n in rest:
            if a.subnet_of(n):
                neu.extend(n.address_exclude(a))
            elif not n.subnet_of(a):
                neu.append(n)
        rest = neu
    return sorted(rest)


def dns_server():
    """DNS-Server aller Netzwerkschnittstellen (aus der Registry)."""
    import winreg
    gefunden = []
    for basis in (r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
                  r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces"):
        try:
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, basis)
        except OSError:
            continue
        with k:
            for i in range(winreg.QueryInfoKey(k)[0]):
                try:
                    with winreg.OpenKey(k, winreg.EnumKey(k, i)) as s:
                        for name in ("NameServer", "DhcpNameServer"):
                            try:
                                wert = winreg.QueryValueEx(s, name)[0]
                            except OSError:
                                continue
                            for teil in str(wert).replace(",", " ").split():
                                try:
                                    ip = ipaddress.ip_address(teil.split("%")[0])
                                except ValueError:
                                    continue
                                if ip not in gefunden and not ip.is_loopback:
                                    gefunden.append(ip)
                except OSError:
                    continue
    return gefunden


def main(ergebnis):
    log = open(os.path.join(ergebnis, "agent.log"), "a", encoding="utf-8", buffering=1)
    sys.stdout = sys.stderr = log
    print(time.strftime("%H:%M:%S"), "Wächter startet")
    stand_pfad = os.path.join(ergebnis, "stand.json")
    t0 = time.time()

    def melden(**daten):
        daten.setdefault("agent", {})
        daten["agent"].update(zeit=time.time(), seit=t0)
        for _ in range(3):
            try:
                json_schreiben(stand_pfad, daten)
                return
            except OSError as fehler:
                print(time.strftime("%H:%M:%S"), "Stand nicht geschrieben:", fehler)
                time.sleep(0.3)

    b = sammler = None
    schliessen = False
    try:
        auftrag = json_lesen(os.path.join(ergebnis, "auftrag.json"))
        if not auftrag:
            raise RuntimeError("auftrag.json fehlt oder ist unlesbar")
        melden(phase="vorbereiten", status="startet")
        if not ctypes.windll.shell32.IsUserAnAdmin():
            raise RuntimeError("Der Wächter hat in der Sandbox keine Adminrechte – Aufzeichnung nicht möglich.")

        pfad = auftrag["pfad"]
        if auftrag.get("kopieren"):
            # schreibbare Kopie, damit Programme auch in ihren eigenen Ordner schreiben können
            shutil.copytree(auftrag["kopieren"], KOPIE, dirs_exist_ok=True)
            pfad = os.path.join(KOPIE, os.path.relpath(pfad, auftrag["kopieren"]))

        arbeit = os.path.join(tempfile.gettempdir(), "nm")
        os.makedirs(arbeit, exist_ok=True)
        db = os.path.join(arbeit, "agent.db")
        datenbank.anlegen(db).close()

        from .beobachtung import Beobachtung
        from .sammler import Sammler
        sammler = Sammler(db)
        sammler.start()
        block = None
        modus = auftrag["modus"]
        if modus == "attrappe":
            from .blockiert import Blockprotokoll
            from .einstellungen import Einstellungen
            block = Blockprotokoll(db, Einstellungen(db), None)
        if modus == "attrappe":
            sandbox_dicht_machen()
            print(time.strftime("%H:%M:%S"), "Sandbox nach außen gesperrt (nur DNS offen)")
        b = Beobachtung(db, sammler, block, sicherheitsaufgabe=False, programm_sperren=False, alles=True)
        time.sleep(1)  # ETW-Sitzung anlaufen lassen
        b.starten(pfad, auftrag.get("argumente") or "", "online" if modus == "offline" else modus, admin=True)
        print(time.strftime("%H:%M:%S"), "Programm gestartet:", pfad)

        stopp_pfad = os.path.join(ergebnis, "stopp.json")
        schliessen = False
        while True:
            s = b.aktiv
            stopp = json_lesen(stopp_pfad)
            if stopp is not None:
                os.remove(stopp_pfad)
                schliessen = bool(stopp.get("schliessen"))
                if s.status in ("startet", "laeuft"):
                    b.stoppen(bool(stopp.get("beenden")))
            z = s.zusammenfassung()
            fertig = s.status not in ("startet", "laeuft")
            melden(phase="fertig" if fertig else "laeuft", status=s.status, fehler=s.fehler, alles=True,
                   prozesse=z["prozesse"], daten=z["daten"], aufrufe=z.get("aufrufe", []), fertig=fertig)
            if fertig:
                break
            time.sleep(1)
        print(time.strftime("%H:%M:%S"), "Beobachtung beendet:", s.status)
    except Exception as fehler:  # noqa: BLE001
        traceback.print_exc()
        s = b.aktiv if b else None
        z = s.zusammenfassung() if s else {"prozesse": [], "daten": [], "aufrufe": []}
        melden(phase="fertig", status="fehler", fehler=str(fehler), prozesse=z["prozesse"], daten=z["daten"], aufrufe=z.get("aufrufe", []),
               fertig=True)
        schliessen = False
    finally:
        if schliessen:
            # Vor dem Aufräumen: Das Beenden der ETW-Sitzungen kann hängen, und die Sandbox wird ohnehin verworfen.
            print(time.strftime("%H:%M:%S"), "Sandbox wird heruntergefahren")
            sys.stdout.flush()
            subprocess.run(["shutdown", "/s", "/f", "/t", "0"], check=False)
        if sammler:
            try:
                sammler.stop()
            except Exception:  # noqa: BLE001
                pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
