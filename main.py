"""NetzMonitor – zeigt, welche Programme wohin Daten senden, und erkennt regelmäßige Kontakte.

Aufruf:
    python main.py                 Aufzeichnung + Weboberfläche (als Administrator)
    python main.py --demo          Weboberfläche mit Demo-Daten (ohne Adminrechte)
    python main.py --nur-ansicht   nur Weboberfläche für vorhandene Daten
    python main.py --selbsttest    prüft die Aufzeichnung (als Administrator)
    python main.py --einrichten [--upload N] [--download N] [--autostart ja|nein] [--sandbox]
                                   nach der Installation (vom Setup aufgerufen)
    python main.py --aufraeumen    Firewall-Regeln, Drosselungen, Aufgaben usw. entfernen (Deinstallation)
"""
import argparse
import ctypes
import os
import sys
import threading
import time
import urllib.request
import webbrowser

BASIS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASIS)

from netzmonitor import datenbank, demo, webui  # noqa: E402


def daten_ordner():
    """Installiert (Datei „installiert.txt“ neben main.py): Ordner NetzMonitor in %ProgramData% – übersteht
    Updates. Sonst (Entwicklungsordner): Ordner „daten“ neben main.py."""
    if os.path.exists(os.path.join(BASIS, "installiert.txt")):
        return os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData", "NetzMonitor")
    return os.path.join(BASIS, "daten")


def ist_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def selbsttest(db_pfad):
    from netzmonitor.prozesse import ProzessAufloeser
    from netzmonitor.sammler import Sammler

    if os.path.exists(db_pfad):
        os.remove(db_pfad)
    s = Sammler(db_pfad)
    s.start()
    print("ETW-Sitzung läuft, rufe https://example.com dreimal ab …")
    time.sleep(2)
    for _ in range(3):
        try:
            urllib.request.urlopen("https://example.com", timeout=10).read()
        except OSError as fehler:
            print("  Abruf fehlgeschlagen:", fehler)
        time.sleep(1)
    time.sleep(3)
    s.jetzt_schreiben()
    status = s.status()
    s.stop()

    ich = ProzessAufloeser().programm(os.getpid())
    conn = datenbank.verbinden(db_pfad)
    zeilen = conn.execute("""
        SELECT v.ziel, v.port, v.proto, v.ip, SUM(v.raus), SUM(v.rein), SUM(v.verbindungen)
        FROM verkehr v JOIN programme p ON p.id = v.programm
        WHERE p.schluessel = ? GROUP BY v.ziel, v.port, v.proto""", (ich,)).fetchall()
    anzahl_prog = conn.execute("SELECT COUNT(*) FROM programme").fetchone()[0]
    conn.close()

    zeilen_text = [f"  {z[0]} {z[2]}/{z[1]} ip={z[3]} raus={z[4]} rein={z[5]} verb={z[6]}" for z in zeilen]
    treffer = [z for z in zeilen if "example.com" in z[0] and z[1] == 443 and z[4] > 0 and z[5] > 0]
    bericht = [
        "NetzMonitor Selbsttest",
        f"Status: {status}",
        f"Programme insgesamt erfasst: {anzahl_prog}",
        f"Eigener Prozess: {ich}",
        "Eigener Verkehr:", *zeilen_text,
        "ERGEBNIS: " + ("OK – example.com:443 mit Domainname, gesendet und empfangen erkannt"
                        if treffer else "FEHLER – example.com:443 nicht wie erwartet erkannt"),
    ]
    text = "\n".join(bericht)
    print(text)
    with open(os.path.join(BASIS, "selbsttest.txt"), "w", encoding="utf-8") as f:
        f.write(text + "\n")
    return 0 if treffer else 1


def modi_starten(db, einstellungen, sperren, melder, sammler, stop):
    """Notfall-Sperre, Netzprofile, Datenkontingent, Frage-Modus und Drosselung (nur im Live-Modus)."""
    from netzmonitor import kontingent as kontingent_modul
    from netzmonitor.drossel import Drosselung
    from netzmonitor.fragemodus import Fragemodus
    from netzmonitor.kontingent import Kontingent
    from netzmonitor.netzprofile import Netzprofile
    from netzmonitor.notfall import Notfall
    from netzmonitor.sammler import eigene_adressen

    notfall = Notfall(einstellungen)
    netzprofile = Netzprofile(db, einstellungen, sperren, adressen=lambda: frozenset(eigene_adressen()))
    netzprofile.hintergrund_starten(stop)
    kontingent = Kontingent(db, einstellungen, melder, sperren, notfall, netzprofile.netznamen)
    melder.nach_pruefen.append(lambda conn, zeilen: kontingent_modul.buchen(conn, zeilen, netzprofile.netznamen()))
    kontingent.hintergrund_starten(stop)
    fragemodus = Fragemodus(db, einstellungen, sperren, melder)
    sammler.bei_prozessstart = fragemodus.prozess_gestartet

    def notfall_schleife():
        while True:
            try:
                notfall.abgleichen()
            except Exception as fehler:  # noqa: BLE001
                print("Notfall-Sperre:", fehler)
            if stop.wait(30):
                return
    threading.Thread(target=notfall_schleife, name="notfall", daemon=True).start()
    return {"notfall": notfall, "netzprofile": netzprofile, "kontingent": kontingent,
            "fragemodus": fragemodus, "drossel": Drosselung(db)}


def main():
    ap = argparse.ArgumentParser(description="NetzMonitor")
    ap.add_argument("--port", type=int, default=8777)
    ap.add_argument("--db", default=os.path.join(daten_ordner(), "netzmonitor.db"))
    ap.add_argument("--tage", type=int, default=30, help="Aufbewahrung in Tagen")
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("--nur-ansicht", action="store_true")
    ap.add_argument("--selbsttest", action="store_true")
    ap.add_argument("--kein-browser", action="store_true")
    ap.add_argument("--hintergrund", action="store_true", help="ohne Konsole, Ausgaben in Logdatei")
    ap.add_argument("--kein-tray", action="store_true", help="ohne Symbol im Infobereich")
    ap.add_argument("--einrichten", action="store_true", help="Einstellungen aus dem Setup übernehmen")
    ap.add_argument("--upload", type=int, help="Upload der Leitung in Mbit/s (mit --einrichten)")
    ap.add_argument("--download", type=int, help="Download der Leitung in Mbit/s (mit --einrichten)")
    ap.add_argument("--autostart", choices=["ja", "nein"], help="Autostart an/aus (mit --einrichten)")
    ap.add_argument("--sandbox", action="store_true", help="Windows Sandbox einschalten (mit --einrichten)")
    ap.add_argument("--aufraeumen", action="store_true", help="alles entfernen, was NetzMonitor in Windows anlegt")
    args = ap.parse_args()
    daten = os.path.dirname(args.db)
    os.makedirs(daten, exist_ok=True)
    url = f"http://127.0.0.1:{args.port}/"

    if args.hintergrund or sys.stdout is None:
        log = open(os.path.join(daten, "netzmonitor.log"), "a", encoding="utf-8", buffering=1)
        sys.stdout = sys.stderr = log
        print(time.strftime("\n%Y-%m-%d %H:%M:%S"), "Start im Hintergrund")

    if args.einrichten or args.aufraeumen:
        from netzmonitor import einrichtung
        with open(os.path.join(daten, "einrichtung.log"), "a", encoding="utf-8") as log:
            log.write(time.strftime("\n%Y-%m-%d %H:%M:%S ") + ("Einrichten" if args.einrichten else "Aufräumen") + "\n")
            try:
                if args.einrichten:
                    zeilen = einrichtung.einrichten(args.db, args.upload, args.download,
                                                    {"ja": True, "nein": False}.get(args.autostart), args.sandbox,
                                                    BASIS, args.port)
                else:
                    zeilen = einrichtung.aufraeumen(args.db if os.path.exists(args.db) else None)
            except Exception as fehler:  # noqa: BLE001
                log.write(f"FEHLER: {fehler}\n")
                return 1
            log.write("".join(f"  {z}\n" for z in zeilen))
        return 0

    if args.selbsttest:
        if not ist_admin():
            print("Der Selbsttest braucht Administratorrechte.")
            return 2
        return selbsttest(os.path.join(daten, "selbsttest.db"))

    # Läuft schon eine Instanz (z. B. per Autostart)? Dann nur die Oberfläche öffnen.
    if not args.demo:
        try:
            urllib.request.urlopen(url + "api/status", timeout=2).read()
            print("NetzMonitor läuft bereits – öffne die Oberfläche.")
            if not args.kein_browser:
                from netzmonitor.tray import fenster_oeffnen
                fenster_oeffnen(url, os.path.join(os.environ.get("LOCALAPPDATA") or daten, "NetzMonitor", "fenster"))
            return 0
        except OSError:
            pass

    # Installierte Fassung, über die Verknüpfung ohne Adminrechte gestartet: mit Adminrechten neu starten (UAC).
    # Lehnt der Nutzer ab, läuft NetzMonitor als reine Ansicht weiter.
    if (os.path.exists(os.path.join(BASIS, "installiert.txt")) and not args.demo and not args.nur_ansicht
            and not ist_admin()):
        import subprocess
        parameter = subprocess.list2cmdline([os.path.join(BASIS, "main.py"), *sys.argv[1:]])
        if ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, parameter, BASIS, 1) > 32:
            return 0
        print("Adminrechte abgelehnt – nur Ansicht.")
        args.nur_ansicht = True

    from netzmonitor.einstellungen import Einstellungen
    from netzmonitor.eingehend import OffenePorts
    from netzmonitor.geo import GeoDB
    from netzmonitor.signaturen import Signaturpruefer
    from netzmonitor.sperrlisten import Listenverwaltung

    stop = threading.Event()
    live = not args.demo and not args.nur_ansicht and ist_admin()
    if args.demo:
        args.db = os.path.join(daten, "demo.db")
        demo.erzeugen(args.db)
        print("Demo-Daten erzeugt:", args.db)
    else:
        if not live and not args.nur_ansicht:
            print("Hinweis: ohne Administratorrechte – nur Ansicht, keine Aufzeichnung.")
        datenbank.anlegen(args.db).close()

    geo = GeoDB(os.path.join(daten, "geo.db"))
    einstellungen = Einstellungen(args.db)
    from netzmonitor import i18n
    i18n.einstellen(einstellungen.get("allgemein", "sprache", "auto"))
    listen = Listenverwaltung(os.path.join(daten, "listen"), einstellungen, geo, firewall_erlaubt=live)
    sammler = sperren = integritaet = waechter = block = beobachtung = None
    modi = {}
    if live:
        from netzmonitor.firewall import Sperrverwaltung
        from netzmonitor.meldungen import Melder
        from netzmonitor.sammler import Sammler
        sperren = Sperrverwaltung(args.db)
        melder = Melder(einstellungen, listen, url)
        sammler = Sammler(args.db, aufbewahrung_tage=args.tage, bei_dns=sperren.dns_aktualisiert, melder=melder)
        sammler.start()
        listen.hintergrund_starten(stop)
        from netzmonitor.integritaet import Integritaetspruefer
        integritaet = Integritaetspruefer(args.db, einstellungen, melder)
        integritaet.hintergrund_starten(stop)
        from netzmonitor.regelwaechter import Regelwaechter
        from netzmonitor.blockiert import Blockprotokoll
        waechter = Regelwaechter(args.db, einstellungen, melder)
        waechter.hintergrund_starten(stop)
        sperren.hintergrund_starten(stop, waechter)
        block = Blockprotokoll(args.db, einstellungen, melder)
        block.starten(stop)
        from netzmonitor.beobachtung import Beobachtung
        beobachtung = Beobachtung(args.db, sammler, block, listen, geo, waechter)
        modi = modi_starten(args.db, einstellungen, sperren, melder, sammler, stop)
        print("Aufzeichnung läuft.")
    elif args.demo:
        listen.hintergrund_starten(stop)  # Listen auch in der Demo laden (Anzeige/Abgleich)
        demo.modi_daten(args.db)
        modi = demo.modi(args.db, einstellungen)

    tray = None
    if not args.demo and not args.kein_tray:
        from netzmonitor.tray import Tray
        try:
            tray = Tray(url, daten, args.db, stop, sammler)
        except Exception as fehler:  # noqa: BLE001
            print("Tray-Symbol nicht möglich:", fehler)
    api = webui.Api(args.db, sammler, sperren, geo, einstellungen, listen, Signaturpruefer(args.db),
                    OffenePorts(), stop, BASIS, args.port, integritaet=integritaet, tray=tray,
                    waechter=waechter, block=block, beobachtung=beobachtung, **modi)
    try:
        server = webui.starten(api, args.port)
    except SystemExit as fehler:
        print(fehler)
        if sammler:
            sammler.stop()
        return 1
    print(f"Oberfläche: {url}   (Beenden mit Strg+C oder über das Tray-Symbol)")
    if not args.kein_browser:
        if tray:
            tray.oeffnen()
        else:
            webbrowser.open(url)
    try:
        while not stop.wait(0.5):
            pass
        print("Über die Oberfläche beendet.")
    except KeyboardInterrupt:
        print("Beende …")
    finally:
        stop.set()
        if tray:
            tray.beenden()
        server.shutdown()
        if sammler:
            sammler.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
