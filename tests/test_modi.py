"""Tests der Modi (Notfall-Sperre, Kontingent, Netzprofile, Frage-Modus, Drosselung).
PowerShell, netsh und die Aufgabenplanung werden durch Attrappen ersetzt – am System ändert sich nichts."""
import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from netzmonitor import datenbank, drossel, fragemodus, kontingent, netzprofile, notfall  # noqa: E402
from netzmonitor.einstellungen import Einstellungen  # noqa: E402


class FakePS:
    def __init__(self, antworten=None, fehler_bei=None):
        self.aufrufe = []
        self.antworten = antworten or {}
        self.fehler_bei = fehler_bei

    def __call__(self, skript, umgebung=None, timeout=None):
        self.aufrufe.append((skript, dict(umgebung or {})))
        if self.fehler_bei and self.fehler_bei in skript:
            raise RuntimeError("Fehler im Test")
        for teil, antwort in self.antworten.items():
            if teil in skript:
                return antwort
        return ""


class FakeAufgaben:
    def __init__(self):
        self.angelegt, self.geloescht = [], []

    def aufgabe_anlegen(self, name, programm, argumente, bis=None, bis_neustart=None):
        self.angelegt.append((name, programm, argumente, bis, bis_neustart))

    def aufgabe_loeschen(self, name):
        self.geloescht.append(name)


class FakeSperren:
    def __init__(self):
        self.angelegt, self.entfernt, self.geschaltet = [], [], []
        self.unterwegs = lambda: False

    def anlegen(self, programm, ziel, port=None, proto=None, richtung="aus", aktion="block", dauer=None,
                nur_unterwegs=False, herkunft=None):
        self.angelegt.append(dict(programm=programm, ziel=ziel, richtung=richtung, dauer=dauer, herkunft=herkunft))
        return 100 + len(self.angelegt)

    def entfernen(self, sperr_id):
        self.entfernt.append(sperr_id)

    def umschalten(self, sperr_id, an):
        self.geschaltet.append((sperr_id, an))


class FakeMelder:
    def __init__(self):
        self.meldungen = []

    def melden(self, conn, art, titel, text, programm=None, ziel=None, toast_art=None, daten=None):
        self.meldungen.append((art, titel, text, daten))


@pytest.fixture
def db(tmp_path):
    pfad = str(tmp_path / "t.db")
    datenbank.anlegen(pfad).close()
    return pfad


STAND = '{"Domain":"NotConfigured","Private":"Allow","Public":"Block"}'


# ------------------------------------------------------------ Notfall-Sperre

def test_notfall_ein_und_aus(db):
    e = Einstellungen(db)
    ps, aufg = FakePS({"DefaultOutboundAction }": STAND}), FakeAufgaben()
    n = notfall.Notfall(e, ps=ps, aufgaben=aufg)
    st = n.einschalten("1h")
    assert st["aktiv"] and st["bis"] > time.time() + 3500
    # Aufheben-Aufgabe zuerst angelegt, mit den alten Werten (Block → NotConfigured, sonst bliebe alles zu)
    name, prog, args, bis, _ = aufg.angelegt[0]
    assert name == notfall.AUFGABE and prog == "powershell.exe" and bis == st["bis"]
    assert "-Name Private -DefaultOutboundAction Allow" in args and "-Name Public -DefaultOutboundAction NotConfigured" in args
    ein = [u for u in ps.aufrufe if "DefaultOutboundAction Block" in u[0]][0][1]
    regeln = json.loads(ein["NM_REGELN"])
    assert regeln[0]["text"] == "Heimnetz" and "192.168.0.0/16" in regeln[0]["adressen"]
    assert any(r.get("ports") == ["53"] for r in regeln)
    with pytest.raises(ValueError):
        n.einschalten("1h")              # schon an
    # Einstellungen überleben einen Neustart von NetzMonitor
    assert Einstellungen(db).get("notfall", "aktiv") is True
    n.ausschalten()
    aus = ps.aufrufe[-1][1]
    assert json.loads(aus["NM_VORHER"])["Private"] == "Allow"
    assert notfall.AUFGABE in aufg.geloescht and not n.status()["aktiv"]


def test_notfall_fehler_setzt_zurueck(db):
    e = Einstellungen(db)
    ps, aufg = FakePS({"DefaultOutboundAction }": STAND}, fehler_bei="DefaultOutboundAction Block"), FakeAufgaben()
    n = notfall.Notfall(e, ps=ps, aufgaben=aufg)
    with pytest.raises(RuntimeError):
        n.einschalten("15m")
    assert "Remove-NetFirewallRule" in ps.aufrufe[-1][0]     # aufgeräumt
    assert notfall.AUFGABE in aufg.geloescht and not n.status()["aktiv"]


def test_notfall_ablauf_und_ausnahmen(db):
    e = Einstellungen(db)
    n = notfall.Notfall(e, ps=FakePS({"DefaultOutboundAction }": STAND}), aufgaben=FakeAufgaben())
    with pytest.raises(ValueError):
        n.ausnahmen_setzen(["kein pfad"])
    n.ausnahmen_setzen([r"C:\Tools\fern.exe", ""])
    assert n.status()["ausnahmen"] == [r"C:\Tools\fern.exe"]
    assert any(r.get("programm") == r"C:\Tools\fern.exe" for r in n.vorschau())
    n.einschalten(bis=int(time.time()) - 1)
    n.abgleichen()                                           # abgelaufen → aufgehoben
    assert not n.status()["aktiv"]


def test_fernzugriff_erkennen():
    assert notfall.ist_fernzugriff(r"C:\Program Files\AnyDesk\AnyDesk.exe")
    assert notfall.ist_fernzugriff(r"C:\x\Claude.exe")
    assert not notfall.ist_fernzugriff(r"C:\x\chrome.exe")
    regeln = notfall.ausnahme_regeln([], laufend={r"Z:\gibtsnicht\TeamViewer.exe", r"Z:\x\chrome.exe"})
    progs = [r.get("programm") for r in regeln]
    assert r"Z:\gibtsnicht\TeamViewer.exe" in progs and r"Z:\x\chrome.exe" not in progs


# ------------------------------------------------------------ Datenkontingent

def _programm(db, schluessel):
    conn = datenbank.verbinden(db)
    s = datenbank.Schreiber(conn)
    pid = s.programm_id(schluessel, os.path.basename(schluessel))
    conn.commit()
    conn.close()
    return pid


def _buchen(db, pid, mb, netze=(), lokal=0):
    conn = datenbank.verbinden(db)
    kontingent.buchen(conn, [(0, pid, "x", 443, "tcp", "1.2.3.4", lokal, mb * kontingent.MB // 2, mb * kontingent.MB // 2, 1)],
                      list(netze))
    conn.commit()
    conn.close()


def test_kontingent_warnen_und_sperren(db, monkeypatch):
    e = Einstellungen(db)
    chrome = _programm(db, r"C:\p\chrome.exe")
    melder, sperren, aufg = FakeMelder(), FakeSperren(), FakeAufgaben()
    nf = notfall.Notfall(e, ps=FakePS({"DefaultOutboundAction }": STAND}), aufgaben=aufg)
    k = kontingent.Kontingent(db, e, melder, sperren, nf, netze=lambda: ["Hotspot"])
    k.setzen({"aktiv": True, "gesamt_mb": 1000, "aktion": "sperren",
              "programme": [{"schluessel": r"C:\p\chrome.exe", "name": "chrome.exe", "mb": 100, "aktion": "sperren"}]})
    _buchen(db, chrome, 50, lokal=1)                      # Heimnetz zählt nicht
    k.pruefen()
    assert not melder.meldungen
    _buchen(db, chrome, 85, ["Hotspot"])
    k.pruefen()
    assert [m[1] for m in melder.meldungen] == ["Datenkontingent fast aufgebraucht"]
    _buchen(db, chrome, 20, ["Hotspot"])
    k.pruefen()
    assert sperren.angelegt and sperren.angelegt[0]["ziel"] == "@internet" and sperren.angelegt[0]["herkunft"] == "kontingent"
    k.pruefen()                                           # nicht doppelt melden/sperren
    assert len(sperren.angelegt) == 1 and len(melder.meldungen) == 2
    st = k.status()
    assert st["eintraege"][1]["gesperrt"] and st["eintraege"][1]["prozent"] > 100
    _buchen(db, chrome, 1000, ["Hotspot"])
    k.pruefen()
    assert nf.status()["aktiv"] and nf.status()["art"] == "kontingent"
    # Neuer Monat: alles wieder frei, Zähler beginnt bei 0
    monkeypatch.setattr(kontingent, "monat", lambda zeit=None: "2099-01")
    k.pruefen()
    assert sperren.entfernt == [101] and not nf.status()["aktiv"]


def test_kontingent_nur_in_einem_netz(db):
    e = Einstellungen(db)
    pid = _programm(db, r"C:\p\a.exe")
    netze = ["Heim"]
    sperren = FakeSperren()
    k = kontingent.Kontingent(db, e, FakeMelder(), sperren, None, netze=lambda: netze)
    k.setzen({"aktiv": True, "netz": "Hotspot",
              "programme": [{"schluessel": r"C:\p\a.exe", "mb": 10, "aktion": "sperren"}]})
    _buchen(db, pid, 50, ["Heim"])                        # im Heimnetz verbraucht → zählt nicht
    k.pruefen()
    assert not sperren.angelegt
    netze[:] = ["Hotspot"]
    _buchen(db, pid, 11, ["Hotspot"])
    k.pruefen()
    assert len(sperren.angelegt) == 1
    netze[:] = ["Heim"]                                    # zurück zu Hause: Sperre aufheben
    k.pruefen()
    assert sperren.entfernt == [101]


def test_monatsende():
    import datetime
    t = datetime.datetime(2026, 12, 6, 13, 0).timestamp()
    assert datetime.datetime.fromtimestamp(kontingent.monatsende(t)) == datetime.datetime(2027, 1, 1)


# ------------------------------------------------------------ Netzprofile

NETZE = '[{"name":"Heim","adapter":"WLAN","kategorie":"Public"},{"name":"Surf","adapter":"WireGuard","kategorie":"Public"}]'


def test_netzprofile_umschalten(db):
    e = Einstellungen(db)
    conn = datenbank.verbinden(db)
    conn.execute("INSERT INTO sperren(id, programm, ziel, ips, erstellt, aktiv, nur_unterwegs) VALUES(7, 'p', '*', '', 0, 0, 1)")
    conn.commit()
    conn.close()
    ps = FakePS({"Get-NetConnectionProfile": NETZE, "AllowInboundRules }": '{"Public":"True","Private":"NotConfigured"}'})
    sperren = FakeSperren()
    np = netzprofile.Netzprofile(db, e, sperren, ps=ps)
    assert sperren.unterwegs is not None
    np.abgleichen()
    assert not np.unterwegs()                              # aus → nie unterwegs
    np.setzen({"aktiv": True, "vertraut": ["heim"]})       # Surf nicht vertraut → unterwegs
    assert np.unterwegs() and e.get("netzprofile", "angewendet")
    ein = [u for u in ps.aufrufe if "AllowInboundRules False" in u[0]][-1][1]
    assert {r["ports"][0] for r in json.loads(ein["NM_REGELN"])} == {"445", "137", "5353"}
    assert sperren.geschaltet == [(7, True)]
    np.setzen({"vertraut": ["Heim", "Surf"]})
    assert not np.unterwegs() and not e.get("netzprofile", "angewendet")
    aus = ps.aufrufe[-1][1]
    assert json.loads(aus["NM_VORHER"]) == {"Public": "True", "Private": "NotConfigured"}
    assert netzprofile.ist_unterwegs([], []) is False


# ------------------------------------------------------------ Frage-Modus

def test_fragemodus(db):
    e = Einstellungen(db)
    _programm(db, r"C:\Users\x\AppData\Local\Discord\app-1.0.9\Discord.exe")
    sperren, melder = FakeSperren(), FakeMelder()
    f = fragemodus.Fragemodus(db, e, sperren, melder)
    f.prozess_gestartet(1, r"C:\Tools\neu.exe")
    time.sleep(0.2)
    assert not sperren.angelegt                            # Modus aus
    f.setzen(True)
    for pfad in (r"C:\Users\x\AppData\Local\Discord\app-1.0.10\Discord.exe",   # Update eines bekannten Programms
                 r"C:\Windows\System32\notepad.exe", r"C:\Program Files\AnyDesk\AnyDesk.exe",
                 "relativ.exe", r"C:\Tools\neu.exe", r"C:\Tools\neu.exe"):
        f.prozess_gestartet(1, pfad)
    for _ in range(50):
        if f.status()["offen"]:
            break
        time.sleep(0.05)
    assert [s["programm"] for s in sperren.angelegt] == [r"C:\Tools\neu.exe"]
    assert sperren.angelegt[0]["herkunft"] == "frage"
    assert melder.meldungen[0][3] == {"frage": {"pfad": r"C:\Tools\neu.exe", "name": "neu.exe"}}
    st = f.antworten(r"C:\Tools\neu.exe", True)
    assert sperren.entfernt == [101] and not st["offen"] and st["beantwortet"][0]["status"] == "erlaubt"
    with pytest.raises(ValueError):
        f.antworten(r"C:\gibts\nicht.exe", True)


# ------------------------------------------------------------ Drosselung

def test_drosselung(db):
    ps = FakePS()
    d = drossel.Drosselung(db, ps=ps)
    with pytest.raises(ValueError):
        d.anlegen(r"C:\Windows\System32\svchost.exe|wuauserv", 1000)
    with pytest.raises(ValueError):
        d.anlegen("System|Dateifreigabe (SMB)", 1000)
    with pytest.raises(ValueError):
        d.anlegen(r"C:\p\OneDrive.exe", 10)
    i = d.anlegen(r"C:\p\OneDrive.exe", 2000)
    assert ps.aufrufe[-1][1] == {"NM_NAME": f"NetzMonitor Drossel {i}", "NM_DATEI": "OneDrive.exe", "NM_BITS": "2000000"}
    assert d.anlegen(r"C:\q\onedrive.exe", 500) == i       # gleicher Dateiname → ändern
    assert d.liste()[0]["kbit"] == 500
    d.entfernen(i)
    assert not d.liste() and "Remove-NetQosPolicy" in ps.aufrufe[-1][0]


# ------------------------------------------------------------ Firewall: nur unterwegs

def test_sperre_nur_unterwegs_startet_ausgeschaltet(db, monkeypatch):
    from netzmonitor import firewall
    befehle = []
    monkeypatch.setattr(firewall, "netsh", lambda *a: befehle.append(a) or "")
    s = firewall.Sperrverwaltung(db)
    sid = s.anlegen(r"C:\p\a.exe", "*", nur_unterwegs=True, herkunft="frage")
    assert "enable=no" in befehle[-1]
    zeile = s.liste()[0]
    assert zeile["aktiv"] == 0 and zeile["nur_unterwegs"] == 1 and zeile["herkunft"] == "frage" and zeile["id"] == sid
    s.unterwegs = lambda: True
    s.anlegen(r"C:\p\a.exe", "*", nur_unterwegs=True)
    assert "enable=yes" in befehle[-1]


# ------------------------------------------------------------ Oberfläche / API

def test_api_modi_ohne_live(db):
    from netzmonitor import webui
    api = webui.Api(db, einstellungen=Einstellungen(db))
    d = api.modi({})
    assert d["live"] is False and "ansicht" not in d and d["notfall"] is None
    st = api.status({})
    assert st["fragen_offen"] == 0 and "notfall" not in st


def test_demo_modi_aendern_nichts(tmp_path):
    from netzmonitor import demo
    pfad = str(tmp_path / "demo.db")
    demo.erzeugen(pfad)
    demo.modi_daten(pfad)
    e = Einstellungen(pfad)
    m = demo.modi(pfad, e)
    assert isinstance(m["notfall"]._ps, demo._DemoPowerShell)
    m["notfall"].einschalten("15m")
    assert m["notfall"].status()["aktiv"]
    m["notfall"].ausschalten()
    assert m["netzprofile"].netznamen() == ["Heimnetz", "VPN-Tunnel"]
    assert m["fragemodus"].status()["offen"][0]["name"] == "setup_tool.exe"


def test_drossel_mbit_und_live(db):
    from netzmonitor import webui
    ps = FakePS()
    d = drossel.Drosselung(db, ps=ps)
    assert d.setzen_mbit(r"C:\p\OneDrive.exe", 0) is None and not d.liste()   # ∞ ohne Drossel: nichts tun
    i = d.setzen_mbit(r"C:\p\OneDrive.exe", 3)
    assert d.grenzen() == {"onedrive.exe": 3000}
    assert d.setzen_mbit(r"C:\p\OneDrive.exe", 7) == i and d.grenzen()["onedrive.exe"] == 7000
    d.setzen_mbit(r"C:\p\OneDrive.exe", 0)
    assert not d.liste()
    with pytest.raises(ValueError):
        d.setzen_mbit(r"C:\p\OneDrive.exe", -1)
    # Live-Daten tragen Grenze und „drosselbar“
    from netzmonitor.live import LivePuffer
    uhr = [1000.0]
    puffer = LivePuffer(uhr=lambda: uhr[0])
    puffer.buchen(r"C:\p\OneDrive.exe", "raus", 1000, False)
    puffer.buchen(r"C:\Windows\System32\svchost.exe|wuauserv", "rein", 1000, False)
    uhr[0] = 1001.0      # Sekunde abgeschlossen
    d.setzen_mbit(r"C:\p\OneDrive.exe", 2)
    e = Einstellungen(db)
    api = webui.Api(db, einstellungen=e, drossel=d, live_puffer=puffer)
    live = {p["name"]: p for p in api.live({"sekunden": ["60"]})["programme"]}
    assert live["OneDrive.exe"]["upload_kbit"] == 2000 and live["OneDrive.exe"]["drosselbar"]
    assert not live["svchost.exe (wuauserv)"]["drosselbar"]
    assert api.live({})["bandbreite"] == {"down_mbit": 100, "up_mbit": 40}


def test_einrichtung_und_aufraeumen(db, monkeypatch):
    from netzmonitor import autostart, einrichtung
    monkeypatch.setattr(autostart, "aktiv", lambda: False)      # echte Aufgabenplanung nicht anfassen
    zeilen = einrichtung.einrichten(db, upload=25, download=250, autostart_an=None)
    assert Einstellungen(db).get("bandbreite") == {"down_mbit": 250, "up_mbit": 25}
    assert any("Bandbreite" in z for z in zeilen)
    einrichtung.einrichten(db, upload=0)                          # Grenzen: mindestens 1 Mbit/s
    assert Einstellungen(db).get("bandbreite")["up_mbit"] == 1
    ps = FakePS({"Get-NetFirewallRule": "3", "Get-NetQosPolicy": "1", "Get-ScheduledTask": "2"})
    zeilen = einrichtung.aufraeumen(db, ps=ps)
    text = "\n".join(zeilen)
    assert "Notfall-Sperre: war aus" in text and "Firewall-Regeln entfernt: 3" in text
    assert "Upload-Drosselungen entfernt: 1" in text and "Aufgaben entfernt: 2" in text
    assert "FEHLER" not in text
    # ein Fehler in einem Schritt hält die übrigen nicht auf
    zeilen = einrichtung.aufraeumen(db, ps=FakePS(fehler_bei="Get-NetQosPolicy"))
    assert any("Upload-Drosselungen" in z and "FEHLER" in z for z in zeilen)
    assert any(z.startswith("Aufgaben entfernt") and "FEHLER" not in z for z in zeilen)
