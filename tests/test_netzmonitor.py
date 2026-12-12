import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from netzmonitor import datenbank, demo, muster, webui  # noqa: E402
from netzmonitor.sammler import _lies_wstr, dns_ergebnisse  # noqa: E402
from netzmonitor.prozesse import anzeigename  # noqa: E402


class MusterTest(unittest.TestCase):
    def test_regelmaessig_15_min(self):
        minuten = [1000 + i * 15 for i in range(20)]
        a = muster.analysiere(minuten)
        self.assertEqual(a["art"], "regelmaessig")
        self.assertAlmostEqual(a["intervall_min"], 15, delta=0.5)

    def test_regelmaessig_mit_jitter_und_luecken(self):
        starts = [0, 61, 120, 181, 300, 359, 420, 482, 540]  # einmal ausgelassen
        minuten = sorted(set(m for s in starts for m in (s, s + 1)))
        a = muster.analysiere(minuten)
        self.assertEqual(a["art"], "regelmaessig")
        self.assertAlmostEqual(a["intervall_min"], 60, delta=2)

    def test_zufall_ist_nicht_regelmaessig(self):
        import random
        rnd = random.Random(1)
        minuten = sorted(set(rnd.randint(0, 1440) for _ in range(30)))
        self.assertNotEqual(muster.analysiere(minuten)["art"], "regelmaessig")

    def test_dauerhaft(self):
        self.assertEqual(muster.analysiere(list(range(100, 200)))["art"], "dauerhaft")

    def test_zu_wenige_kontakte(self):
        self.assertEqual(muster.analysiere([0, 10, 20])["art"], "gelegentlich")
        self.assertEqual(muster.analysiere([5])["art"], "einmalig")


class DnsTest(unittest.TestCase):
    def test_ergebnisse(self):
        text = "type:  5 example.edgekey.net;::ffff:93.184.216.34;2606:2800:220:1::248;"
        self.assertEqual(dns_ergebnisse(text), ["93.184.216.34", "2606:2800:220:1::248"])

    def test_wstr(self):
        daten = "abc".encode("utf-16-le") + b"\0\0" + b"\x01\x00"
        self.assertEqual(_lies_wstr(daten, 0), ("abc", 8))


class SystemBereichTest(unittest.TestCase):
    def test_bereiche(self):
        from netzmonitor.prozesse import system_bereich
        self.assertEqual(system_bereich(445, 51000, {}), "Dateifreigabe (SMB)")       # eingehend
        self.assertEqual(system_bereich(51000, 445, {}), "Dateifreigabe (SMB)")       # ausgehend
        self.assertEqual(system_bereich(10243, 50000, {10243: "WMPNetworkSvc"}), "HTTP.sys: WMPNetworkSvc")
        self.assertEqual(system_bereich(8080, 50000, {}), "Dienst auf Port 8080")
        self.assertEqual(system_bereich(50000, 51000, {}), "Sonstiges")


class AnzeigeTest(unittest.TestCase):
    def test_dienst(self):
        self.assertEqual(anzeigename(r"C:\Windows\System32\svchost.exe|DiagTrack"), "svchost.exe (DiagTrack)")
        self.assertEqual(anzeigename(r"C:\x\chrome.exe"), "chrome.exe")


class DemoApiTest(unittest.TestCase):
    def test_demo_muster(self):
        with tempfile.TemporaryDirectory() as tmp:
            pfad = os.path.join(tmp, "demo.db")
            demo.erzeugen(pfad)
            api = webui.Api(pfad)
            m = api.muster({"stunden": ["24"], "lokal": ["0"]})
            gefunden = {(e["name"], e["ziel"]): e["muster"] for e in m}
            diag = gefunden[("svchost.exe (DiagTrack)", "v10.events.data.microsoft.com")]
            self.assertEqual(diag["art"], "regelmaessig")
            self.assertAlmostEqual(diag["intervall_min"], 15, delta=1)
            self.assertIn(("werkzeug.exe", "telemetry.werkzeug-hersteller.de"), gefunden)
            # LAN ausgeblendet
            self.assertFalse(any(z.startswith("192.168.") for _n, z in gefunden))
            progs = api.programme({"stunden": ["24"], "lokal": ["1"]})
            self.assertTrue(any(p["name"] == "spoolsv.exe" for p in progs))
            conn = datenbank.verbinden(pfad)
            datenbank.aufraeumen(conn, tage=30, verdichten_ab_tagen=1)
            conn.close()


class GeoTest(unittest.TestCase):
    def test_import_und_suche(self):
        import sqlite3
        from netzmonitor import geo
        with tempfile.TemporaryDirectory() as tmp:
            stadt_gz = os.path.join(tmp, "stadt.csv.gz")
            asn_gz = os.path.join(tmp, "asn.csv.gz")
            geo.csv_gz_erzeugen(stadt_gz, [
                ["1.0.0.0", "1.0.0.255", "OC", "AU", "Queensland", "South Brisbane", "-27.4748", "153.017"],
                ["8.8.8.0", "8.8.8.255", "NA", "US", "California", "Mountain View", "37.4", "-122.08"],
                ["2a00:1450::", "2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff", "EU", "IE", "Leinster", "Dublin", "53.34", "-6.26"],
            ])
            geo.csv_gz_erzeugen(asn_gz, [["8.8.8.0", "8.8.8.255", "15169", "Google LLC"]])
            pfad = os.path.join(tmp, "geo.db")
            db = geo.GeoDB(pfad)
            conn = sqlite3.connect(pfad)
            db.tabellen_anlegen(conn)
            db.importieren(conn, "stadt", stadt_gz)
            db.importieren(conn, "asn", asn_gz)
            conn.commit()
            conn.close()
            g = db.suche("8.8.8.8")
            self.assertEqual((g["stadt"], g["land"], g["asn"], g["org"]), ("Mountain View", "US", 15169, "Google LLC"))
            self.assertEqual(db.suche("2a00:1450:4001::5")["stadt"], "Dublin")
            self.assertIsNone(db.suche("9.9.9.9"))           # Lücke zwischen Bereichen
            self.assertEqual(db.suche("192.168.1.1"), {"lokal": True})


if __name__ == "__main__":
    unittest.main()


class SperrlistenTest(unittest.TestCase):
    def test_eintraege_lesen_formate_und_schutz(self):
        from netzmonitor.sperrlisten import eintraege_lesen
        text = "\n".join([
            "# Kommentar", "; auch Kommentar",
            '{"cidr":"1.10.16.0/20","sblid":"SBL1","rir":"apnic"}',
            '{"type":"metadata","timestamp":1,"size":2}',        # Spamhaus-Metadaten: ohne cidr
            "5.6.7.8 ; SBL123", "5.6.7.9", "2001:db8::/32",
            "10.0.0.0/8", "192.168.1.1", "0.0.0.0/8", "224.0.0.1",  # geschützte Bereiche
            "kein netz"])
        netze = [str(n) for n in eintraege_lesen(text)]
        self.assertIn("1.10.16.0/20", netze)
        self.assertIn("5.6.7.8/31", netze)  # 5.6.7.8 + 5.6.7.9 zusammengefasst
        self.assertFalse(any(n.startswith(("10.", "192.168.", "0.", "224.")) for n in netze))

    def test_bereiche_abgleich(self):
        import ipaddress
        from netzmonitor.sperrlisten import Bereiche
        netze = [ipaddress.ip_network(n) for n in ("1.10.16.0/20", "8.8.8.8/32", "2a00::/16")]
        b = Bereiche([(n.version, int(n.network_address), int(n.broadcast_address)) for n in netze])
        for ip, erwartet in (("1.10.31.255", True), ("1.10.32.0", False), ("8.8.8.8", True),
                             ("8.8.8.9", False), ("2a00:1::1", True), ("2a01::1", False)):
            self.assertEqual(b.enthaelt(ipaddress.ip_address(ip)), erwartet, ip)

    def test_firewall_bloecke_begrenzt(self):
        from netzmonitor.sperrlisten import MAX_ZEICHEN, _firewall_texte
        eintraege = [f"1.2.{i // 256}.{i % 256}/32" for i in range(3000)]
        bloecke = _firewall_texte(eintraege)
        self.assertTrue(all(len(b) <= MAX_ZEICHEN for b in bloecke))
        self.assertEqual(sum(len(b.split(",")) for b in bloecke), 3000)


class EingehendTest(unittest.TestCase):
    PFAD = r"C:\Programme\x\x.exe"

    def test_erlaubt_und_block(self):
        from netzmonitor.eingehend import bewerten
        erlauben = {"n": "X erlauben", "a": "Allow", "app": self.PFAD, "p": "TCP", "lp": "8080", "ra": "LocalSubnet", "prof": 7}
        self.assertEqual(bewerten([erlauben], 2, self.PFAD, None, "tcp", 8080), (True, "X erlauben", "LocalSubnet"))
        self.assertEqual(bewerten([erlauben], 2, self.PFAD, None, "tcp", 9090)[0], False)
        block = {"n": "NetzMonitor #1", "a": "Block", "app": self.PFAD, "p": "TCP", "lp": "8000-8100", "ra": "Any", "prof": 7}
        self.assertEqual(bewerten([erlauben, block], 2, self.PFAD, None, "tcp", 8080), (False, "NetzMonitor #1", None))

    def test_store_app_und_teilblock_zaehlen_nicht(self):
        from netzmonitor.eingehend import bewerten
        store = {"n": "Store", "a": "Allow", "app": "Any", "p": "Any", "ra": "Any", "pkg": "S-1-15-2-1", "prof": 7}
        teil = {"n": "Teil", "a": "Block", "app": self.PFAD, "p": "Any", "ra": "1.2.3.4", "prof": 7}
        self.assertEqual(bewerten([store, teil], 2, self.PFAD, None, "tcp", 80), (False, None, None))


class StatistikTest(unittest.TestCase):
    def test_tage_und_programme(self):
        with tempfile.TemporaryDirectory() as d:
            pfad = os.path.join(d, "t.db")
            conn = datenbank.anlegen(pfad)
            s = datenbank.Schreiber(conn)
            p = s.programm_id("a.exe", "a.exe")
            import time as _t
            m = int(_t.mktime((2026, 3, 10, 12, 0, 0, 0, 0, -1))) // 60
            s.verkehr([(m, p, "x.de", 443, "tcp", "1.2.3.4", 0, 100, 200, 1),
                       (m + 1, p, "lan", 445, "tcp", "192.168.1.2", 1, 5, 7, 1)])
            s.commit()
            st = datenbank.statistik(conn, "2026-03", 0)
            self.assertEqual(st["tage"], [["2026-03-10", 100, 200]])
            self.assertEqual(datenbank.statistik(conn, "2026-03", 1)["programme"][0]["rein"], 207)
            self.assertEqual(datenbank.monate(conn), ["2026-03"])
            conn.close()


class IntegritaetTest(unittest.TestCase):
    def test_bewertung(self):
        from netzmonitor.integritaet import bewerten
        self.assertEqual(bewerten({"cymru": {"treffer": True, "erkennung": 80}}, "Valid", "X")[0], "schaedlich")
        self.assertEqual(bewerten({"circl": {"bekannt": True, "boesartig": "malshare.com"}}, "Valid", "X")[0], "schaedlich")
        self.assertEqual(bewerten({"vt": {"bekannt": True, "boesartig": 1, "verdaechtig": 0, "gesamt": 70}}, "Valid", "X")[0], "verdaechtig")
        self.assertEqual(bewerten({"cymru": {"treffer": False}, "circl": {"bekannt": True}}, "Valid", "X")[0], "bekannt")
        self.assertEqual(bewerten({"cymru": {"treffer": False}, "circl": {"bekannt": False}}, "Valid", "X")[0], "unauffaellig")
        self.assertEqual(bewerten({"cymru": None, "circl": None}, "Valid", "X")[0], "unbekannt")
        self.assertEqual(bewerten({}, "HashMismatch", "")[0], "verdaechtig")

    def test_aenderung_signatur(self):
        from netzmonitor.integritaet import bewerten
        vorher = {"signatur": "Valid", "signierer": "Google LLC"}
        ok = {"cymru": {"treffer": False}, "circl": {"bekannt": False}}
        self.assertEqual(bewerten(ok, "Valid", "Google LLC", vorher)[0], "unauffaellig")   # normales Update
        self.assertEqual(bewerten(ok, "NotSigned", "", vorher)[0], "verdaechtig")         # Signatur verloren
        urteil, gruende = bewerten(ok, "Valid", "Fremde GmbH", vorher)                    # Signierer gewechselt
        self.assertEqual(urteil, "verdaechtig")
        self.assertIn("Signierer gewechselt", gruende[0])


class TrayTest(unittest.TestCase):
    def test_symbol_datei(self):
        import struct
        from netzmonitor.tray import FARBEN, ico_erzeugen
        with tempfile.TemporaryDirectory() as d:
            pfad = os.path.join(d, "s.ico")
            ico_erzeugen(pfad, FARBEN["alarm"])
            daten = open(pfad, "rb").read()
            reserviert, typ, anzahl = struct.unpack_from("<HHH", daten)
            self.assertEqual((reserviert, typ, anzahl), (0, 1, 1))
            groesse, versatz = struct.unpack_from("<II", daten, 14)
            self.assertEqual(versatz + groesse, len(daten))


class HostsTest(unittest.TestCase):
    ORIGINAL = "# Kommentar\r\n#\t127.0.0.1       localhost\r\n127.0.0.1 eigener.test # von Hand\r\n"

    def setUp(self):
        self.ordner = tempfile.mkdtemp()
        self.pfad = os.path.join(self.ordner, "hosts")
        with open(self.pfad, "w", encoding="utf-8", newline="") as f:
            f.write(self.ORIGINAL)

    def test_lesen_ignoriert_kommentare(self):
        from netzmonitor import hosts
        e = hosts.eintraege(self.pfad)
        self.assertEqual([(x["ip"], x["namen"], x["von_netzmonitor"]) for x in e], [("127.0.0.1", ["eigener.test"], False)])

    def test_hinzufuegen_umschalten_entfernen(self):
        from netzmonitor import hosts
        self.assertEqual(hosts.hinzufuegen(["Ads.Example.org", "ads.example.org"], pfad=self.pfad), ["ads.example.org"])
        self.assertIn("ads.example.org", hosts.gesperrte_domains(self.pfad))
        e = [x for x in hosts.eintraege(self.pfad) if x["von_netzmonitor"]][0]
        hosts.umschalten(e["id"], False, pfad=self.pfad)
        self.assertNotIn("ads.example.org", hosts.gesperrte_domains(self.pfad))
        self.assertEqual(hosts.hinzufuegen(["ads.example.org"], pfad=self.pfad), ["ads.example.org"])  # schaltet wieder ein
        e = [x for x in hosts.eintraege(self.pfad) if x["von_netzmonitor"]][0]
        hosts.entfernen(e["id"], pfad=self.pfad)
        with open(self.pfad, encoding="utf-8", newline="") as f:
            self.assertEqual(f.read(), self.ORIGINAL)  # Rest der Datei unverändert, CRLF erhalten

    def test_veraltete_id_und_ungueltige_eingaben(self):
        from netzmonitor import hosts
        e = hosts.eintraege(self.pfad)[0]
        hosts.hinzufuegen(["a.test"], pfad=self.pfad)
        with open(self.pfad, "a", encoding="utf-8") as f:
            pass
        with self.assertRaises(ValueError):
            hosts.umschalten(e["id"].split(":")[0] + ":0000000000", False, pfad=self.pfad)
        for falsch in (["x y"], ["1.2.3.4"], ["-a.de"]):
            with self.assertRaises(ValueError):
                hosts.hinzufuegen(falsch, pfad=self.pfad)
        with self.assertRaises(ValueError):
            hosts.hinzufuegen(["ok.test"], ip="kein-ip", pfad=self.pfad)


def test_fremdregel_lesen():
    from netzmonitor import fremdregeln
    r = fremdregeln.regel_lesen("{ABC}", "v2.33|Action=Block|Active=TRUE|Dir=Out|Protocol=6|RPort=443|RA4=1.2.3.4|"
                                         "Profile=Public|Name=Blockiere Test|")
    assert (r["aktion"], r["richtung"], r["protokoll"], r["ports"], r["adressen"]) == ("sperren", "aus", "TCP", ["443"], ["1.2.3.4"])
    assert r["aktiv"] and not r["windows"] and not r["rueckfrage"] and r["profile"] == ["Öffentlich"]
    q = fremdregeln.regel_lesen("UDP Query User{X}C:\a.exe", "v2.10|Action=Allow|Active=FALSE|Dir=In|App=C:\a.exe|Name=A|")
    assert q["rueckfrage"] and not q["aktiv"] and q["aktion"] == "erlauben" and q["richtung"] == "ein"
    w = fremdregeln.regel_lesen("X", "v2.33|Action=Allow|Dir=In|Name=@FirewallAPI.dll,-1|EmbedCtxt=@FirewallAPI.dll,-2|")
    assert w["windows"]


def _db():
    pfad = os.path.join(tempfile.mkdtemp(), "t.db")
    datenbank.anlegen(pfad).close()
    return pfad


class _Melder:
    def __init__(self):
        self.liste = []

    def melden(self, conn, art, titel, text, programm=None, ziel=None, toast_art=None, daten=None):
        self.liste.append((art, titel, text, toast_art, daten))
        datenbank.meldung(conn, art, titel, text, programm, ziel, daten)


def test_regelwaechter(monkeypatch=None):
    from netzmonitor import fremdregeln, regelwaechter
    from netzmonitor.einstellungen import Einstellungen
    pfad = _db()
    stand = {"{A}": "v2.33|Action=Block|Active=TRUE|Dir=Out|RA4=1.2.3.4|Name=Sperre A|",
             "{B}": "v2.33|Action=Allow|Active=TRUE|Dir=In|App=C:\\x.exe|Name=Freigabe B|"}
    alt = fremdregeln.alle_werte
    fremdregeln.alle_werte = lambda: dict(stand)
    try:
        m = _Melder()
        w = regelwaechter.Regelwaechter(pfad, Einstellungen(pfad), m)
        assert w.pruefen() == 0                                   # erster Lauf merkt nur
        stand["{A}"] = stand["{A}"].replace("Active=TRUE", "Active=FALSE")   # Sperre ausgeschaltet → lockerer
        stand["{C}"] = "v2.33|Action=Allow|Active=TRUE|Dir=In|Name=Neue Freigabe|"
        stand["{N}"] = "v2.33|Action=Block|Active=TRUE|Dir=Out|Name=NetzMonitor #5|"   # eigene → ignoriert
        del stand["{B}"]                                           # Freigabe gelöscht → strenger
        assert w.pruefen() == 3
        aend = {a["regel_id"]: a for a in w.liste()}
        assert aend["{A}"]["bewertung"] == "lockerer" and aend["{C}"]["bewertung"] == "lockerer"
        assert aend["{B}"]["bewertung"] == "strenger" and "{N}" not in aend
        assert sum(1 for x in m.liste if x[3] == "regeln") == 2   # nur Lockerungen als Toast
        w.ignorieren("{C}")
        stand["{C}"] = stand["{C}"].replace("Dir=In", "Dir=Out")
        assert w.pruefen() == 0
        assert w.pruefen() == 0                                   # keine Änderung
    finally:
        fremdregeln.alle_werte = alt


def test_regel_wiederherstellen_parameter():
    from netzmonitor import fremdregeln
    p = fremdregeln.parameter_aus_wert("{X}", "v2.33|Action=Block|Active=TRUE|Dir=Out|Protocol=6|RPort=443|"
                                              "RA4=1.2.3.4|RA4=5.6.7.0/24|Profile=Public|Name=Test|Desc=d|")
    assert p == {"Name": "{X}", "Enabled": "True", "Profile": ["Public"], "Action": "Block", "Direction": "Outbound",
                 "Protocol": "6", "RemotePort": ["443"], "RemoteAddress": ["1.2.3.4", "5.6.7.0/24"],
                 "DisplayName": "Test", "Description": "d"}
    try:
        fremdregeln.parameter_aus_wert("{Y}", "v2.33|Action=Block|Dir=Out|Unbekannt=1|Name=T|")
        assert False
    except ValueError:
        pass


def test_dauer():
    from netzmonitor import ablauf
    import time as t
    bis, neu = ablauf.dauer_auswerten("1h")
    assert neu is None and abs(bis - t.time() - 3600) < 5
    assert ablauf.dauer_auswerten(None) == (None, None)
    bis, neu = ablauf.dauer_auswerten("neustart")
    assert bis is None and not ablauf.neu_gestartet(neu) and ablauf.neu_gestartet(neu - 3600)
    for falsch in ("0h", "5x", "abc"):
        try:
            ablauf.dauer_auswerten(falsch)
            assert False
        except ValueError:
            pass


def test_blockiert_auswerten_und_zaehlen():
    from netzmonitor import blockiert, fremdregeln
    from netzmonitor.einstellungen import Einstellungen

    class FN:
        def name(self, i):
            return {7: "Blockiere SeaTable", 8: "NetzMonitor #3", 9: "Default Inbound"}.get(i, "?")
    xml = ("<Event><EventData><Data Name='ProcessID'>4</Data><Data Name='Application'>\\device\\harddiskvolume3\\prog\\a.exe</Data>"
           "<Data Name='Direction'>%%14593</Data><Data Name='SourceAddress'>192.168.1.2</Data><Data Name='SourcePort'>50000</Data>"
           "<Data Name='DestAddress'>1.2.3.4</Data><Data Name='DestPort'>443</Data><Data Name='Protocol'>6</Data>"
           "<Data Name='FilterRTID'>{id}</Data></EventData></Event>")
    zu = {"\\device\\harddiskvolume3": "C:"}
    e = blockiert.ereignis_auswerten(xml.format(id=7), FN(), zu)
    assert e == {"programm": "C:\\prog\\a.exe", "richtung": "aus", "ip": "1.2.3.4", "port": 443, "proto": "TCP",
                 "regel": "Blockiere SeaTable", "pid": 4}
    ein = blockiert.ereignis_auswerten(xml.format(id=9).replace("%%14593", "%%14592"), FN(), zu)
    assert ein["richtung"] == "ein" and ein["port"] == 50000

    pfad = _db()
    alt = fremdregeln.alle_werte
    fremdregeln.alle_werte = lambda: {"{S}": "v2.33|Action=Block|Active=TRUE|Dir=Out|Name=Blockiere SeaTable|"}
    try:
        m = _Melder()
        b = blockiert.Blockprotokoll(pfad, Einstellungen(pfad), m)
        for _ in range(3):
            b._verbuchen(dict(e))
        b._verbuchen(blockiert.ereignis_auswerten(xml.format(id=8), FN(), zu))
        b._verbuchen(dict(ein))
        b.schreiben()
        t = b.treffer()
        assert t["Blockiere SeaTable"]["anzahl"] == 3 and t["NetzMonitor #3"]["anzahl"] == 1
        arten = {x["regel"]: x["art"] for x in b.letzte()}
        assert arten == {"Blockiere SeaTable": "regel", "NetzMonitor #3": "netzmonitor", "Default Inbound": "standard"}
        assert len(m.liste) == 2      # SeaTable einmal (nicht dreimal), eingehend ohne Freigabe einmal, NetzMonitor nie
        b.ignorieren("C:\\prog\\a.exe", "Default Inbound")
        b._gemeldet.clear()
        b._verbuchen(dict(ein))
        assert len(m.liste) == 2
    finally:
        fremdregeln.alle_werte = alt


def test_beobachtung_sitzung_und_bericht():
    from netzmonitor import beobachtung
    pfad = _db()
    s = beobachtung.Sitzung(7, "C:/x/app.exe", "", "attrappe", False)
    s.prozesse[100] = {"pfad": "C:/x/app.exe", "eltern": None, "start": 1, "ende": None}
    s.pids.add(100)
    s.dns(100, "tracker.example", ["1.2.3.4"], 0)
    s.versuch({"pid": 100, "ip": "1.2.3.4", "port": 443, "proto": "TCP"})
    s.versuch({"pid": 100, "ip": "1.2.3.4", "port": 443, "proto": "TCP"})
    s.verkehr(100, "192.168.1.5", "192.168.1.5", 80, "tcp", "raus", 500, True)
    z = s.zusammenfassung()
    versuch = [d for d in z["daten"] if d["art"] == "versuch"][0]
    assert versuch["ziel"] == "tracker.example" and versuch["anzahl"] == 2   # Name aus der DNS-Auflösung
    assert z["summe"]["ziele"] == 1 and z["summe"]["versuche"] == 2 and z["summe"]["raus"] == 500
    # Speichern und als alter Bericht wieder lesen
    conn = datenbank.verbinden(pfad)
    conn.execute("INSERT INTO sitzungen(id, start, pfad, modus, status) VALUES(7, 1, 'C:/x/app.exe', 'attrappe', 'laeuft')")
    conn.commit()
    conn.close()
    b = beobachtung.Beobachtung.__new__(beobachtung.Beobachtung)
    b.db_pfad, b.aktiv, b.listen, b.geo = pfad, None, None, None
    s.status, s.ende = "beendet", 5
    b._speichern(s)
    alt = b.bericht(7)
    assert alt["status"] == "beendet" and alt["summe"]["versuche"] == 2 and len(alt["prozesse"]) == 1
    assert b.liste()[0]["versuche"] == 2


def test_sandbox_vorbereiten_und_uebernehmen(tmp_path, monkeypatch):
    import json as _json
    import time
    import pytest
    from netzmonitor import beobachtung, sandbox
    # Programm in einem eigenen kleinen Ordner → ganzer Ordner wird (nur lesend) eingebunden
    prog = tmp_path / "Werkzeug"
    prog.mkdir()
    (prog / "app.exe").write_bytes(b"MZ")
    (prog / "hilfe.dll").write_bytes(b"x")
    host, sb_pfad, ganz = sandbox.programm_einbinden(str(prog / "app.exe"), str(tmp_path / "lauf"))
    assert host == str(prog) and ganz and sb_pfad == sandbox.SB_PROGRAMM + r"\app.exe"
    # Exe direkt in Downloads → nur die Exe wird kopiert
    monkeypatch.setattr(sandbox, "_privater_ordner", lambda o: True)
    host, _, ganz = sandbox.programm_einbinden(str(prog / "app.exe"), str(tmp_path / "lauf"))
    assert not ganz and os.listdir(host) == ["app.exe"]
    # Windows-Programme gibt es in der Sandbox schon
    curl = os.path.join(os.environ["WINDIR"], "System32", "curl.exe")
    assert sandbox.programm_einbinden(curl, str(tmp_path / "lauf"))[:2] == (None, curl)
    assert sandbox.laeuft_schon({"explorer.exe", "windowssandboxclient.exe"})

    wsb = sandbox.wsb_text(r"C:\Py", None, r"C:\nm", r"C:\erg & co", netz=False)
    assert "<Networking>Disable</Networking>" in wsb and r"C:\erg &amp; co" in wsb and "start_agent.py" in wsb

    # Ablauf einer Sandbox-Sitzung mit simuliertem Wächter
    db = _db()
    monkeypatch.setattr(sandbox, "verfuegbar", lambda: (True, None))
    monkeypatch.setattr(beobachtung, "prozessnamen", lambda: set())
    monkeypatch.setattr(sandbox.Lauf, "starten", lambda self: setattr(self, "gestartet", time.time()))
    b = beobachtung.Beobachtung(db, None, None, daten_ordner=str(tmp_path / "daten"))
    sid = b.starten(str(prog / "app.exe"), "-x", "offline", sandbox=True)
    lauf = b.aktiv.lauf
    auftrag = _json.load(open(os.path.join(lauf.ergebnis, "auftrag.json"), encoding="utf-8"))
    assert auftrag["modus"] == "offline" and auftrag["argumente"] == "-x"
    assert os.path.isfile(os.path.join(lauf.ordner, "nm", "netzmonitor", "sandbox_agent.py"))
    assert "<Networking>Disable</Networking>" in open(lauf.wsb, encoding="utf-8").read()
    sandbox.json_schreiben(os.path.join(lauf.ergebnis, "stand.json"), {
        "phase": "fertig", "status": "beendet", "fertig": True,
        "prozesse": [{"pid": 5, "pfad": r"C:\Programm\app.exe", "eltern": None, "start": 1, "ende": 2}],
        "daten": [{"art": "dns", "prozess": r"C:\Programm\app.exe", "ziel": "tracker.example", "ip": "",
                   "port": 0, "proto": "DNS-Fehler 9002", "raus": 0, "rein": 0, "anzahl": 1, "erstes": 1,
                   "letztes": 2, "lokal": 0}]})
    for _ in range(50):
        if b.aktiv.status == "beendet":
            break
        time.sleep(0.1)
    r = b.bericht(sid)
    assert r["status"] == "beendet" and r["ort"] == "sandbox" and r["summe"]["dns"] == 1
    assert b.liste()[0]["ort"] == "sandbox"
    with pytest.raises(ValueError):
        b.starten(str(prog / "app.exe"), "", "offline")   # offline nur in der Sandbox


def test_beobachtung_prozessstarts_per_etw(monkeypatch):
    import struct
    import time
    import types
    from netzmonitor import beobachtung, sammler as sm
    pfade = {10: "C:/x/app.exe", 11: "C:/x/zwischen.exe", 12: "C:/temp/entpackt.exe", 99: "C:/win/svchost.exe"}
    monkeypatch.setattr(beobachtung, "prozess_pfad", lambda pid: pfade.get(pid))
    monkeypatch.setattr(beobachtung, "startzeit", lambda pid: None)
    s = beobachtung.Sitzung(1, "C:/x/app.exe", "", "attrappe", False)
    # Wurzel wird an Pfad erkannt, auch wenn sie sich sofort wieder beendet
    s.prozess_gestartet(10, 5)
    assert s.wurzel == 10 and s.neu.get_nowait() == 10
    s.prozesse[10]["ende"] = time.time()          # Wurzel schon beendet …
    s.prozess_gestartet(11, 10)                   # … ihr Kind zählt trotzdem
    s.prozesse[11]["ende"] = time.time()
    s.prozess_gestartet(12, 11)                   # Enkel, dessen Eltern schon weg sind
    assert {10, 11, 12} <= set(s.prozesse) and s.prozesse[12]["eltern"] == 11
    s.prozess_gestartet(99, 1)                    # fremder Prozess: ohne „alles“ ignoriert
    assert 99 not in s.prozesse and not s.fremde and not s.gehoert(99)
    # Sandbox: alles mitschreiben, fremder Verkehr getrennt
    s.alles = True
    s.prozess_gestartet(99, 1)
    assert 99 in s.fremde and s.gehoert(99)
    s.verkehr(12, "1.2.3.4", "boese.example", 443, "tcp", "raus", 100, False)
    s.verkehr(99, "5.6.7.8", "update.example", 443, "tcp", "raus", 900, False)
    z = s.zusammenfassung()
    assert z["summe"]["raus"] == 100 and z["summe"]["ziele"] == 1 and z["summe"]["nebenbei"] == 1
    neben = [d for d in z["daten"] if d["art"] == "neben_verbindung"][0]
    assert neben["prozess"] == "C:/win/svchost.exe"
    assert [p["pid"] for p in z["prozesse"] if p.get("fremd")] == [99]
    baum, fremde, _ = beobachtung._prozesse_aufteilen(z["prozesse"])
    assert set(baum) == {10, 11, 12} and set(fremde) == {99}

    # Sammler: Prozessstart-Ereignis (Layout Version 3 und älter) wird weitergereicht
    gemeldet = []
    obj = sm.Sammler.__new__(sm.Sammler)
    obj.beobachter = types.SimpleNamespace(prozess_gestartet=lambda p, e, bild=None: gemeldet.append((p, e)))
    obj.etw = types.SimpleNamespace(version=3)
    starts = []
    obj.bei_prozessstart = lambda pid, pfad: starts.append(pid)   # Frage-Modus
    obj._ereignis(sm.KP_DATA1, 1, 0, struct.pack("<IQQIQ", 500, 1, 2, 400, 3) + b"\0" * 16)
    obj.etw.version = 2
    obj._ereignis(sm.KP_DATA1, 1, 0, struct.pack("<IQII", 501, 2, 401, 1) + b"\0" * 16)
    assert gemeldet == [(500, 400), (501, 401)]
    assert starts == [500, 501]
    # Programmpfad aus dem Ereignis (Gerätepfad hinter einer SID variabler Länge)
    obj._laufwerke = {r"\device\harddiskvolume3": "C:"}
    sid = bytes([1, 2, 0, 0, 0, 0, 0, 16]) + b"\0" * 8
    roh = struct.pack("<IQQIQIIII", 502, 1, 2, 402, 3, 1, 0, 1, 0) + sid + \
        "\\Device\\HarddiskVolume3\\Temp\\entpackt.exe\0".encode("utf-16-le")
    assert obj._bildpfad(roh) == r"C:\Temp\entpackt.exe"
    assert obj._bildpfad(b"\0" * 60) is None


def test_beobachtung_andere_programme(monkeypatch):
    import struct
    import time
    import uuid as _uuid
    from netzmonitor import beobachtung, rpcwatch
    pfade = {10: "C:/x/app.exe", 50: "C:/Programme/Office/OUTLOOK.EXE", 60: "C:/Windows/System32/svchost.exe",
             61: "C:/Windows/System32/services.exe", 70: "C:/x/dienst.exe", 80: "C:/Windows/System32/cmd.exe"}
    monkeypatch.setattr(beobachtung, "prozess_pfad", lambda pid: pfade.get(pid))
    monkeypatch.setattr(rpcwatch, "prozess_pfad", lambda pid: pfade.get(pid))
    monkeypatch.setattr(beobachtung, "startzeit", lambda pid: None)
    monkeypatch.setenv("WINDIR", "C:/Windows")
    s = beobachtung.Sitzung(1, "C:/x/app.exe", "", "online", False)
    s.prozess_gestartet(10, 5)
    s.prozess_gestartet(80, 10)                         # cmd als Kind → Werkzeug
    rpc = rpcwatch.RpcBeobachter(s)
    s.rpc = rpc

    def ereignis(u, opnum, ep):
        return _uuid.UUID(u).bytes_le + struct.pack("<II", opnum, 3) + "NULL\0".encode("utf-16-le") + \
            (ep + "\0").encode("utf-16-le") + b"\0" * 16
    # Programm steuert Outlook per COM (Client-Ereignis 5), Outlook bekommt den Aufruf (Server-Ereignis 6)
    for _ in range(3):
        rpc._ereignis(0, 5, 10, ereignis("00020400-0000-0000-c000-000000000046", 6, "OLEABC"))
    rpc._ereignis(0, 6, 50, ereignis("00020400-0000-0000-c000-000000000046", 6, "OLEABC"))
    rpc._ereignis(0, 5, 999, ereignis("00020400-0000-0000-c000-000000000046", 6, "OLEXYZ"))   # fremder Aufrufer
    # Programm legt einen Dienst an; danach startet services.exe einen neuen Prozess
    rpc._ereignis(0, 5, 10, ereignis(rpcwatch.SVCCTL, 12, "ntsvcs"))
    rpc._ereignis(0, 6, 61, ereignis(rpcwatch.SVCCTL, 12, "ntsvcs"))
    s.prozess_gestartet(70, 61)
    s.verkehr(50, "9.9.9.9", "smtp.example", 587, "tcp", "raus", 300, False)
    z = s.zusammenfassung()
    a = {(os.path.basename(x["pfad"]), x["art"]): x for x in z["aufrufe"]}
    assert a[("OUTLOOK.EXE", "com")]["anzahl"] == 3 and a[("OUTLOOK.EXE", "com")]["mail"]
    assert a[("services.exe", "dienst")]["text"] == "Dienst angelegt"
    assert not any(x["pid"] == 999 for x in z["aufrufe"])
    angest = {os.path.basename(p["pfad"]): p["angestossen"] for p in z["prozesse"] if p.get("angestossen")}
    assert angest == {"OUTLOOK.EXE": "per COM ferngesteuert", "dienst.exe": "als Dienst gestartet"}
    ueber = [d for d in z["daten"] if d["art"] == "ueber_verbindung"][0]
    assert ueber["mail"] and z["summe"]["mail"] and z["summe"]["raus"] == 0 and z["summe"]["ueber_ziele"] == 1
    assert z["summe"]["werkzeuge"] == ["cmd.exe"] and z["summe"]["angestossen"] >= 2
    baum, fremde, angestossen = beobachtung._prozesse_aufteilen(z["prozesse"])
    assert set(baum) == {10, 80} and set(angestossen) == {50, 70} and angestossen[70]["wie"] == "als Dienst gestartet"
    # ohne frischen Anstoß zählt ein Dienststart nicht
    s._anstoss_server[61] = ("dienst", time.time() - 60)
    s.prozess_gestartet(71, 61)
    assert 71 not in s.angestossen


def test_sandbox_zustand_faelle(monkeypatch):
    from netzmonitor import sandbox
    monkeypatch.setitem(sandbox._einschalten, "ergebnis", None)
    z = lambda ed, da, f, v=True: sandbox.zustand_ermitteln(ed, da, lambda: (f, v))  # noqa: E731
    assert z("Professional", True, 1)["zustand"] == "an"
    assert z("Professional", True, 1)["verfuegbar"] is True
    assert z("Professional", True, 1, False)["zustand"] == "virt_aus"
    aus = z("Professional", False, 2)
    assert aus["zustand"] == "aus" and aus["einschaltbar"] and not aus["verfuegbar"]
    assert "BIOS" in z("Professional", False, 2, False)["hinweis"]
    assert z("Professional", False, 1)["zustand"] == "neustart"
    assert z("Professional", False, "?")["einschaltbar"]
    assert z("Core", False, None)["zustand"] == "home"
    assert not z("Core", False, None)["einschaltbar"]
    assert z("Professional", False, 3)["zustand"] == "fehlt"
    monkeypatch.setitem(sandbox._einschalten, "ergebnis", "neustart")
    assert z("Professional", False, 2)["zustand"] == "neustart"


def test_live_puffer_verlauf_und_rate():
    from netzmonitor.live import LivePuffer, rate_text
    uhr = [1000.2]
    lp = LivePuffer(uhr=lambda: uhr[0])
    lp.buchen(r"C:\a.exe", "raus", 1000, False)
    lp.buchen(r"C:\a.exe", "rein", 500, False)
    lp.buchen(r"C:\b.exe", "raus", 300, True)        # lokal
    lp.buchen(r"C:\b.exe", "verb", 1, False)         # Verbindungsaufbau zählt nicht
    uhr[0] = 1001.5
    lp.buchen(r"C:\a.exe", "raus", 2000, False)
    uhr[0] = 1003.0
    v = lp.verlauf(10)
    assert len(v["punkte"]) == 10 and v["jetzt"] == 1002
    nach = {p[0]: p for p in v["punkte"]}
    assert nach[1000][1:3] == [1000, 500] and nach[1001][1] == 2000 and nach[1002][1] == 0
    assert nach[1000][3][0][0] == "a.exe"
    assert v["programme"][0]["raus"] == 3000
    assert lp.verlauf(10, lokal=True)["punkte"][-3][1] == 1300
    assert lp.rate(3) == (1000.0, 500 / 3)
    assert rate_text(1536) == "1,5 KB/s" and rate_text(12) == "12 B/s"


def test_dienste_und_verdacht():
    from netzmonitor import dienste
    assert dienste.name(443) == "HTTPS" and dienste.name(443, "udp") == "QUIC (HTTP/3)"
    assert dienste.verdacht(4444)[0] == "krit" and dienste.verdacht(443) is None
    t = dienste.tabelle()
    assert t["namen"]["tcp/993"].startswith("IMAP") and t["verdacht"]["31337"][0] == "krit"


def test_melder_eigene_alarme(tmp_path):
    from netzmonitor import meldungen
    from netzmonitor.einstellungen import Einstellungen
    pfad = str(tmp_path / "t.db")
    datenbank.anlegen(pfad).close()
    e = Einstellungen(pfad)
    conn = datenbank.verbinden(pfad)
    s = datenbank.Schreiber(conn)
    a = s.programm_id(r"C:\x\tool.exe", "tool.exe")
    o = s.programm_id(r"C:\Program Files\Microsoft Office\outlook.exe", "outlook.exe")
    conn.commit()
    m = meldungen.Melder(e, None, "http://x", toasts=False)
    pruefe = lambda *a: (m.pruefen(conn, *a), conn.commit())  # noqa: E731
    import time as _t
    mi = int(_t.time() // 60)
    zeile = lambda prog, ziel, port, raus=0, lokal=0: (mi, prog, ziel, port, "tcp", "1.2.3.4", lokal, raus, 0, 0)  # noqa: E731
    # verdächtiger Port: einmal melden, nicht doppelt; lokal und Outlook auf SMTP nicht
    pruefe([zeile(a, "pool.example", 3333), zeile(a, "pool.example", 3333), zeile(a, "nas", 4444, lokal=1),
                     zeile(o, "smtp.example", 25)], [], {a: "tool.exe", o: "outlook.exe"})
    arten = [r[0] for r in conn.execute("SELECT art FROM meldungen")]
    assert arten == ["port"]
    # Datenmenge: Grenze 1 MB in 5 Minuten
    e.setzen("alarme", "menge_aktiv", True)
    e.setzen("alarme", "menge_mb", 1)
    e.setzen("alarme", "menge_min", 5)
    pruefe([zeile(a, "cloud.example", 443, raus=600_000)], [], {a: "tool.exe"})
    assert conn.execute("SELECT COUNT(*) FROM meldungen WHERE art='menge'").fetchone()[0] == 0
    pruefe([zeile(a, "cloud.example", 443, raus=600_000)], [], {a: "tool.exe"})
    assert conn.execute("SELECT COUNT(*) FROM meldungen WHERE art='menge'").fetchone()[0] == 1
    pruefe([zeile(a, "cloud.example", 443, raus=5_000_000)], [], {a: "tool.exe"})   # nur einmal pro Stunde
    assert conn.execute("SELECT COUNT(*) FROM meldungen WHERE art='menge'").fetchone()[0] == 1
    # Ausnahme
    e.setzen("alarme", "menge_ausnahmen", [r"C:\x\tool.exe"])
    m._gemeldet.clear()
    pruefe([zeile(a, "cloud.example", 443, raus=5_000_000)], [], {a: "tool.exe"})
    assert conn.execute("SELECT COUNT(*) FROM meldungen WHERE art='menge'").fetchone()[0] == 1
    # gemerkte Ziele (auch Subdomains) und Programme
    e.setzen("alarme", "gemerkt", [{"art": "ziel", "wert": "tracker.example", "name": "t"},
                                   {"art": "programm", "wert": r"C:\Program Files\Microsoft Office\outlook.exe", "name": "o"}])
    pruefe([zeile(a, "eu.tracker.example", 443), zeile(a, "other.example", 443), zeile(o, "mail.example", 993)],
              [], {a: "tool.exe", o: "outlook.exe"})
    texte = [r[0] for r in conn.execute("SELECT titel FROM meldungen WHERE art='gemerkt' ORDER BY id")]
    assert sorted(texte) == ["Gemerktes Programm aktiv", "Gemerktes Ziel kontaktiert"]
    conn.close()


def test_suche_und_verbindung(tmp_path):
    from netzmonitor import suche
    import time as _t
    pfad = str(tmp_path / "s.db")
    conn = datenbank.anlegen(pfad)
    s = datenbank.Schreiber(conn)
    a = s.programm_id(r"C:\a\chrome.exe", "chrome.exe")
    b = s.programm_id(r"C:\b\tool.exe", "tool.exe")
    mi = int(_t.time() // 60)
    s.verkehr([(mi - 5, a, "www.google.com", 443, "tcp", "142.250.1.1", 0, 100, 200, 1),
               (mi - 1, a, "www.google.com", 443, "tcp", "142.250.1.2", 0, 50, 70, 1),
               (mi - 2, b, "www.google.com", 443, "tcp", "142.250.1.2", 0, 5, 7, 1),
               (mi - 2, b, "192.168.1.5", 445, "tcp", "192.168.1.5", 1, 5, 7, 1),
               (mi - 3000, a, "alt.example", 80, "tcp", "1.1.1.1", 0, 1, 1, 1)])
    conn.commit()
    treffer, gesamt = suche.suchen(conn, "google", 24)
    assert gesamt == 2 and treffer[0]["zuletzt"] == mi - 1
    assert suche.suchen(conn, "chrome", 24)[1] == 1                 # Programmname
    assert suche.suchen(conn, "", 24, lokal=2)[0][0]["ziel"] == "192.168.1.5"
    assert suche.suchen(conn, "", 24, port=445)[1] == 0              # lokal ausgeblendet
    assert suche.suchen(conn, "%", 24)[1] == 0                       # Platzhalter werden nicht ausgewertet
    assert suche.suchen(conn, "", 24 * 3)[1] == 3
    v = suche.verbindung(conn, a, "www.google.com", 443, "tcp")
    assert len(v["minuten"]) == 2 and {i["ip"] for i in v["ips"]} == {"142.250.1.1", "142.250.1.2"}
    assert v["andere_programme"][0]["name"] == "tool.exe"
    conn.close()


def test_heimnetz_hilfen(tmp_path):
    from netzmonitor import heimnetz
    assert heimnetz.mac_zufaellig("DA-A1-19-00-00-01") and not heimnetz.mac_zufaellig("00-1A-2B-00-00-01")
    # DNS-Name mit Kompression lesen
    daten = b"\x00" * 12 + b"\x03abc\x05local\x00" + b"\xc0\x0c"
    assert heimnetz._dns_name_lesen(daten, 12) == ("abc.local", 23)
    assert heimnetz._dns_name_lesen(daten, 23)[0] == "abc.local"
    h = heimnetz.Hersteller(str(tmp_path / "oui.txt"))
    (tmp_path / "oui.txt").write_text("001A2B\tBeispiel GmbH\n", encoding="utf-8")
    assert h.name("00-1A-2B-11-22-33") == "Beispiel GmbH"
    assert "zufällig" in h.name("DA-A1-19-00-00-01")
    # UPnP-Beschreibung lesen und Namen bilden
    xml = "<root><device><deviceType>urn:x</deviceType><friendlyName>[TV] Wohnzimmer &amp; Co</friendlyName><modelName>QE55</modelName></device></root>"
    assert heimnetz._xml_feld(xml, "friendlyName") == "[TV] Wohnzimmer & Co"
    assert heimnetz._upnp_name([("urn:x", "[TV] Wohnzimmer", "QE55")]) == "[TV] Wohnzimmer – QE55"
    assert heimnetz._upnp_name([("urn:x", "SoundTouch 10", "SoundTouch 10")]) == "SoundTouch 10"
    assert heimnetz._upnp_name([("urn:x", "AVM FRITZ!Mediaserver", "FRITZ!Box 6670")], router=True) == "FRITZ!Box 6670"
    assert heimnetz._upnp_name([("urn:MediaServer", "Medien", "M1"),
                                ("urn:schemas-upnp-org:device:InternetGatewayDevice:2", "Box", "Box 7590")]) == "Box 7590"
    assert heimnetz._upnp_name([]) is None
    assert heimnetz.upnp_geraete(warten=0.1, quellen=[]) == {}


def test_windows_dienste_erkennen_und_live_filter():
    from netzmonitor.prozesse import ist_windows, WINDIR
    from netzmonitor.live import LivePuffer
    assert ist_windows("System") and ist_windows("System|Dateifreigabe (SMB)")
    assert ist_windows(WINDIR + "System32\\svchost.exe|DiagTrack")
    assert not ist_windows(r"C:\Program Files\Mozilla Firefox\firefox.exe") and not ist_windows("Unbekannt") and not ist_windows(None)
    t = [1000.5]
    p = LivePuffer(uhr=lambda: t[0])
    svc = WINDIR + "System32\\svchost.exe|wuauserv"
    p.buchen(svc, "raus", 500, False)
    p.buchen("C:\\Apps\\a.exe", "raus", 100, False)
    t[0] = 1001.5
    alle = p.verlauf(10)
    ohne = p.verlauf(10, ohne_windows=True)
    assert alle["punkte"][-1][1] == 600 and ohne["punkte"][-1][1] == 100
    assert [g["schluessel"] for g in ohne["programme"]] == ["C:\\Apps\\a.exe"]
    assert [x[0] for x in ohne["punkte"][-1][3]] == ["a.exe"]


def test_i18n_muster_und_ausweichregeln():
    from netzmonitor import i18n
    u = i18n.Uebersetzer("de")
    assert u.tr("Programme") == "Programme"                       # Deutsch bleibt unverändert
    u.woerter = {"Programme": "Programs", "Ziel": "Target", "Port": "Port", "neues Programm": "new program",
                 "{0} Alarme": "{0} alarms", "alle ~{0} Std.": "every ~{0} hrs", "{0} Std. {1} Min.": "{0} hrs {1} min",
                 "alle ~{0} Std. {1} Min.": "every ~{0} hrs {1} min", "Sperren": "Block"}
    u.muster = i18n.muster_bauen(u.woerter)
    assert u.tr("  Programme ") == "  Programs "                  # Leerraum bleibt erhalten
    assert u.tr("3 Alarme") == "3 alarms"
    assert u.tr("alle ~3 Std. 9 Min.") == "every ~3 hrs 9 min"     # spezifischeres Muster gewinnt
    assert u.tr("alle ~3 Std.") == "every ~3 hrs"
    assert u.tr("⟳ alle ~3 Std. 9 Min.") == "⟳ every ~3 hrs 9 min"  # Symbol vorn vor allgemeinem Muster
    assert u.tr("Programme · Ziel") == "Programs · Target"         # Trenner
    assert u.tr("Ziel – unbekannt") == "Target – unbekannt"
    assert u.tr("Programme, Ziel") == "Programs, Target"           # Aufzählung, alle bekannt
    assert u.tr("Programme, Banane") == "Programme, Banane"        # sonst unverändert
    assert u.tr("⚠ neues Programm") == "⚠ new program"             # führende Symbole
    assert u.tr("⛔ Sperren") == "⛔ Block"
    assert u.tr("ganz unbekannt") == "ganz unbekannt"
    assert i18n.code_pruefen("auto") == "auto" and i18n.code_pruefen("pl") == "pl"
    try:
        i18n.code_pruefen("xx")
        assert False
    except ValueError:
        pass


def test_i18n_sprachdateien_vollstaendig():
    import json
    import re
    from netzmonitor import i18n
    with open(os.path.join(i18n.ORDNER, "_schluessel.json"), encoding="utf-8") as f:
        schluessel = json.load(f)
    for code in i18n.SPRACHEN:
        if code == "de":
            continue
        woerter = i18n.laden(code)
        fehlt = [k for k in schluessel if k not in woerter]
        assert not fehlt, f"{code}: {len(fehlt)} fehlen, z. B. {fehlt[:3]}"
        for k, v in woerter.items():
            assert sorted(re.findall(r"\{\d\}", k)) == sorted(re.findall(r"\{\d\}", v)), f"{code}: {k} → {v}"
        u = i18n.Uebersetzer(code)
        assert u.tr("Programme") != "Programme"  # Stichprobe
        assert u.tr("Sprache") == woerter["Sprache"]


def test_fenstergroesse_passt_auf_bildschirm():
    from netzmonitor import tray
    b, h = tray.fenster_groesse((99999, 99999))
    assert 300 < b < 99999 and 200 < h < 99999      # auf die Arbeitsfläche begrenzt
    assert tray.fenster_groesse((400, 300)) == (400, 300)
