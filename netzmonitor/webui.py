"""Lokale Weboberfläche (nur 127.0.0.1) mit JSON-API."""
import hashlib
import ipaddress
import json
import os
import subprocess
import time
import re
import socket
import threading
from concurrent.futures import ThreadPoolExecutor, wait
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import datenbank, muster
from .sperrlisten import LISTEN

STATISCH = os.path.join(os.path.dirname(__file__), "static")
ERLAUBTE_HOSTS = re.compile(r"^(127\.0\.0\.1|localhost)(:\d+)?$")


def _zahl(qs, name, standard, typ=float):
    try:
        return typ(qs.get(name, [standard])[0])
    except (TypeError, ValueError):
        return standard


def _ptr_mehrere(ips, max_warten=3.0):
    """Reverse-DNS für mehrere IPs parallel; nicht rechtzeitig fertige bleiben None."""
    def suche(ip):
        try:
            return socket.gethostbyaddr(ip)[0]
        except OSError:
            return None
    ips = list(ips)
    if not ips:
        return {}
    pool = ThreadPoolExecutor(max_workers=min(16, len(ips)))
    futures = {pool.submit(suche, ip): ip for ip in ips}
    fertig, _ = wait(futures, timeout=max_warten)
    pool.shutdown(wait=False)
    return {futures[f]: f.result() for f in fertig}


class Api:
    def __init__(self, db_pfad, sammler=None, sperren=None, geo=None, einstellungen=None, listen=None,
                 signaturen=None, ports=None, beenden=None, basis=None, port=8777, integritaet=None, tray=None,
                 waechter=None, block=None, beobachtung=None, notfall=None, netzprofile=None, kontingent=None,
                 fragemodus=None, drossel=None, live_puffer=None):
        self.db_pfad = db_pfad
        self.sammler = sammler
        self.sperren = sperren
        self.geo = geo
        self.einstellungen = einstellungen
        self.listen = listen
        self.signaturen = signaturen
        self.ports = ports
        self.beenden = beenden      # threading.Event zum Beenden
        self.basis = basis
        self.port = port
        self.integritaet = integritaet
        self.tray = tray            # Tray-Symbol (Pause-Zustand), optional
        self.waechter = waechter    # Regelwächter (Änderungen an Firewall-Regeln)
        self.block = block          # Protokoll blockierter Verbindungen
        self.beobachtung = beobachtung  # beobachtet gestartete Programme
        self.notfall = notfall          # Notfall-Sperre
        self.netzprofile = netzprofile  # Profile je Netzwerk
        self.kontingent = kontingent    # Datenkontingent
        self.fragemodus = fragemodus    # Frage-Modus
        self.drossel = drossel          # Upload-Drosselung (QoS)
        self.live_puffer = sammler.live if sammler else live_puffer   # Live-Verkehr (in der Demo: Beispieldaten)
        self._heimnetz = None

    # ------------------------------------------------------------ Live, Dienste, Suche, Heimnetz

    def live(self, qs):
        if not self.live_puffer:
            return {"verfuegbar": False, "punkte": []}
        d = self.live_puffer.verlauf(_zahl(qs, "sekunden", 300, int), bool(_zahl(qs, "lokal", 0, int)),
                                     bool(_zahl(qs, "ohne_windows", 0, int)))
        d["verfuegbar"] = True
        d["pausiert"] = bool(self.sammler and self.sammler.pausiert)
        self._drossel_info(d.get("programme", []))
        d["bandbreite"] = self.einstellungen.get("bandbreite") if self.einstellungen else {"down_mbit": 100, "up_mbit": 40}
        return d

    def _drossel_info(self, progs):
        """Drosselung je Programm (Upload per Windows-QoS, erkannt am Dateinamen): drosselbar, upload_kbit."""
        from .drossel import datei_name
        grenzen = self.drossel.grenzen() if self.drossel else {}
        for p in progs:
            try:
                datei = datei_name(p["schluessel"]).lower()
            except ValueError:
                datei = None
            p["drosselbar"] = bool(datei and self.drossel)
            p["upload_kbit"] = grenzen.get(datei) if datei else None

    def dienste(self, qs):
        from . import dienste
        return dienste.tabelle()

    def suche(self, qs):
        from . import dienste, suche
        text = qs.get("q", [""])[0][:200]
        stunden = max(1, min(_zahl(qs, "stunden", 24), 24 * 31))
        land = qs.get("land", [""])[0].upper()[:2]
        nur_verdacht = bool(_zahl(qs, "verdacht", 0, int))
        conn = self._conn()
        try:
            treffer, gesamt = suche.suchen(conn, text, stunden, _zahl(qs, "programm", 0, int),
                                           _zahl(qs, "port", 0, int), _zahl(qs, "lokal", 0, int))
        finally:
            conn.close()
        self._anreichern(treffer)
        if land:
            treffer = [t for t in treffer if t.get("land") == land]
        for t in treffer:
            t["dienst"] = dienste.name(t["port"], t["proto"])
            t["verdacht"] = dienste.verdacht(t["port"]) if not t["lokal"] else None
        if nur_verdacht:
            treffer = [t for t in treffer if t["listen"] or (t["verdacht"] and t["verdacht"][0] != "info")]
        return {"treffer": treffer, "gesamt": gesamt, "max": suche.MAX_TREFFER}

    def verbindung(self, qs):
        from . import dienste, suche
        prog = _zahl(qs, "programm", 0, int)
        ziel = qs.get("ziel", [""])[0]
        if not prog or not ziel:
            raise ValueError("programm und ziel fehlen")
        port = _zahl(qs, "port", 0, int) or None
        proto = qs.get("proto", [None])[0]
        conn = self._conn()
        try:
            d = suche.verbindung(conn, prog, ziel, port, proto, max(1, min(_zahl(qs, "stunden", 168), 24 * 31)))
            ptr = datenbank.ptr_namen(conn, {i["ip"] for i in d["ips"]})
        finally:
            conn.close()
        for i in d["ips"]:
            i["ptr"] = ptr.get(i["ip"]) or None
            g = self.geo.suche(i["ip"]) if (self.geo and i["ip"]) else None
            i["geo"] = g if g and not g.get("lokal") else None
        self._anreichern(d["ips"])
        for p in d["ports"]:
            p["dienst"] = dienste.name(p["port"], p["proto"])
            p["verdacht"] = dienste.verdacht(p["port"])
        gemerkt = (self.einstellungen.get("alarme", "gemerkt", []) if self.einstellungen else []) or []
        d["gemerkt"] = any(g.get("art") == "ziel" and g.get("wert", "").lower() == ziel.lower() for g in gemerkt)
        return d

    def heimnetz(self, qs):
        from .heimnetz import Heimnetz
        from .sammler import eigene_adressen
        if self._heimnetz is None:
            self._heimnetz = Heimnetz(self.db_pfad, os.path.join(os.path.dirname(self.db_pfad), "oui.txt"))
        eigene = set()
        for roh in eigene_adressen():
            try:
                eigene.add(socket.inet_ntop(socket.AF_INET6 if len(roh) == 16 else socket.AF_INET, roh))
            except (OSError, ValueError):
                pass
        return self._heimnetz.uebersicht(max(1, min(_zahl(qs, "stunden", 24), 24 * 31)), eigene)

    def merken(self, d):
        """Programm oder Ziel merken/vergessen: Meldung, sobald es aktiv wird."""
        art, wert = d.get("art"), str(d.get("wert") or "").strip()
        if art not in ("programm", "ziel") or not wert or len(wert) > 500:
            raise ValueError("art (programm/ziel) und wert angeben")
        liste = [g for g in (self.einstellungen.get("alarme", "gemerkt", []) or [])
                 if not (g.get("art") == art and g.get("wert", "").lower() == wert.lower())]
        if d.get("an", True):
            liste.append({"art": art, "wert": wert, "name": str(d.get("name") or wert)[:200]})
        self.einstellungen.setzen("alarme", "gemerkt", liste)
        return {"gemerkt": liste}

    def alarme_setzen(self, d):
        a = self.einstellungen.get("alarme") or {}
        if "menge_aktiv" in d:
            self.einstellungen.setzen("alarme", "menge_aktiv", bool(d["menge_aktiv"]))
        if "menge_mb" in d:
            mb = float(d["menge_mb"])
            if not 1 <= mb <= 100000:
                raise ValueError("Datenmenge zwischen 1 und 100000 MB")
            self.einstellungen.setzen("alarme", "menge_mb", mb)
        if "menge_min" in d:
            mi = int(d["menge_min"])
            if not 1 <= mi <= 1440:
                raise ValueError("Zeitfenster zwischen 1 und 1440 Minuten")
            self.einstellungen.setzen("alarme", "menge_min", mi)
        if "ausnahme" in d:
            s = str(d["ausnahme"])
            liste = [x for x in (a.get("menge_ausnahmen") or []) if x != s]
            if d.get("an", True):
                liste.append(s)
            self.einstellungen.setzen("alarme", "menge_ausnahmen", liste)
        return self.einstellungen.get("alarme")

    # ------------------------------------------------------------ Anreicherung

    def _anreichern(self, zeilen):
        """Land und Sperrlisten-Treffer je Zeile (Feld 'ip') ergänzen."""
        from . import hosts
        ips = {z["ip"] for z in zeilen if z.get("ip")}
        laender = self.geo.laender(ips) if self.geo else {}
        hosts_gesperrt = hosts.gesperrte_domains()
        for z in zeilen:
            ip = z.get("ip")
            z["land"] = laender.get(ip)
            treffer = self.listen.treffer(ip) if (self.listen and ip) else []
            z["listen"] = [self.listen.name(t) for t in treffer]
            z["hosts_gesperrt"] = (z.get("ziel") or "").lower() in hosts_gesperrt
        return zeilen

    def _signaturen(self, progs):
        if not self.signaturen:
            return
        from .signaturen import datei_pfad
        erg = self.signaturen.ergebnisse([p["schluessel"] for p in progs])
        urteile = self.integritaet.urteile({datei_pfad(p["schluessel"]) for p in progs}) if self.integritaet else {}
        for p in progs:
            p["signatur"] = erg.get(p["schluessel"])
            p["urteil"] = urteile.get(datei_pfad(p["schluessel"]))

    def _ip_param(self, qs):
        ip = qs.get("ip", [""])[0]
        ipaddress.ip_address(ip)  # ValueError bei ungültiger Eingabe
        return ip

    def geo_status(self, qs):
        if not self.geo:
            return {"phase": "fehlt"}
        return {**self.geo.fortschritt, "stand": self.geo.stand() if self.geo.vorhanden() else None}

    def geo_info(self, qs):
        ip = self._ip_param(qs)
        info = self.geo.suche(ip) if self.geo else None
        return {"ip": ip, "geo": info, "ptr": _ptr_mehrere([ip], 2.0).get(ip),
                "geo_vorhanden": bool(self.geo and self.geo.vorhanden())}

    def trace(self, qs):
        from . import trace as tr
        ip = self._ip_param(qs)
        erg = tr.trace(ip)
        namen = _ptr_mehrere({h["ip"] for h in erg["hops"] if h["ip"]})
        for h in erg["hops"]:
            if h["ip"]:
                h["ptr"] = namen.get(h["ip"])
                h["geo"] = self.geo.suche(h["ip"]) if self.geo else None
        erg["geo_vorhanden"] = bool(self.geo and self.geo.vorhanden())
        return erg

    def _conn(self):
        return datenbank.verbinden(self.db_pfad)

    def status(self, qs):
        from . import __version__
        erg = {"modus": "live" if self.sammler else "nur Ansicht", "version": __version__,
               "jetzt_minute": datenbank.jetzt_minute()}
        if self.sammler:
            erg.update(self.sammler.status())
            erg["pausiert"] = self.sammler.pausiert
        conn = self._conn()
        try:
            erg["ungelesen"] = conn.execute("SELECT COUNT(*) FROM meldungen WHERE gelesen = 0").fetchone()[0]
            erg["fragen_offen"] = conn.execute("SELECT COUNT(*) FROM fragen WHERE status = 'offen'").fetchone()[0]
        finally:
            conn.close()
        if self.notfall:
            erg["notfall"] = self.notfall.status()
        if self.netzprofile:
            erg["unterwegs"] = self.netzprofile.unterwegs()
        return erg

    # ------------------------------------------------------------ Modi

    def modi(self, qs):
        """Zustand aller Modi für die Seite „Modi“."""
        return {"live": bool(self.notfall),
                "notfall": self.notfall.status() if self.notfall else None,
                "netzprofile": self.netzprofile.status() if self.netzprofile else None,
                "kontingent": self.kontingent.status() if self.kontingent else None,
                "fragemodus": self.fragemodus.status() if self.fragemodus else None,
                "drosseln": self.drossel.liste() if self.drossel else []}

    def notfall_vorschau(self, qs):
        if not self.notfall:
            raise ValueError(Handler.NUR_LIVE)
        return {"offen": self.notfall.vorschau()}

    def drossel_info(self, qs):
        prog = _zahl(qs, "programm", 0, int)
        schluessel = self.programm_schluessel(prog)
        from .drossel import datei_name
        try:
            datei = datei_name(schluessel)
        except ValueError:
            datei = None
        return {"datei": datei, "drossel": self.drossel.fuer_programm(schluessel) if self.drossel and datei else None,
                "live": bool(self.drossel)}

    def _paare(self, conn, stunden, lokal, programm_id=None):
        """Musteranalyse für alle (Programm, Ziel)-Paare im Zeitfenster."""
        minuten = datenbank.aktive_minuten(conn, stunden, lokal, programm_id)
        return {paar: (m, muster.analysiere(m)) for paar, m in minuten.items()}

    def programme(self, qs):
        stunden = _zahl(qs, "stunden", 24)
        lokal = _zahl(qs, "lokal", 0, int)
        conn = self._conn()
        try:
            progs = datenbank.programme(conn, stunden, lokal)
            paare = self._paare(conn, min(stunden, 72), lokal)
        finally:
            conn.close()
        regel = {}
        for (prog, _ziel), (_m, a) in paare.items():
            if a["art"] == "regelmaessig":
                regel[prog] = regel.get(prog, 0) + 1
        for p in progs:
            p["regelmaessig"] = regel.get(p["id"], 0)
        self._signaturen(progs)
        self._drossel_info(progs)
        return progs

    def ziele(self, qs):
        prog = _zahl(qs, "programm", 0, int)
        stunden = _zahl(qs, "stunden", 24)
        lokal = _zahl(qs, "lokal", 0, int)
        conn = self._conn()
        try:
            zeilen = datenbank.ziele(conn, prog, stunden, lokal)
            paare = self._paare(conn, min(stunden, 72), lokal, prog)
            ptr = datenbank.ptr_namen(conn, {z["ziel"] for z in zeilen})
        finally:
            conn.close()
        for z in zeilen:
            m, a = paare.get((prog, z["ziel"]), ([], muster.analysiere([])))
            z["muster"] = a
            z["minuten"] = m
            z["ptr"] = ptr.get(z["ziel"]) or None
        return self._anreichern(zeilen)

    def muster(self, qs):
        stunden = min(_zahl(qs, "stunden", 24), 72)
        lokal = _zahl(qs, "lokal", 0, int)
        conn = self._conn()
        try:
            paare = self._paare(conn, stunden, lokal)
            summen = datenbank.summen_je_paar(conn, stunden, lokal)
            namen = {r[0]: (r[1], r[2]) for r in conn.execute(
                "SELECT id, name, schluessel FROM programme")}
            kandidaten = {paar: v for paar, v in paare.items()
                          if v[1]["art"] in ("regelmaessig", "dauerhaft")}
            ptr = datenbank.ptr_namen(conn, {z for _p, z in kandidaten})
        finally:
            conn.close()
        erg = []
        for (prog, ziel), (m, a) in kandidaten.items():
            s = summen.get((prog, ziel))
            name, schluessel = namen.get(prog, ("?", ""))
            erg.append({"programm": prog, "name": name, "schluessel": schluessel,
                        "ziel": ziel, "ptr": ptr.get(ziel) or None, "muster": a,
                        "minuten": m, "raus": s[2] if s else 0, "rein": s[3] if s else 0,
                        "zuletzt": s[4] if s else None, "ports": s[5] if s else "",
                        "ip": s[6] if s else ""})
        erg.sort(key=lambda e: (e["muster"]["art"] != "regelmaessig", -e["muster"]["kontakte"]))
        self._signaturen(erg)
        return self._anreichern(erg)

    # ------------------------------------------------------------ Statistik, Meldungen, Ports

    def statistik(self, qs):
        conn = self._conn()
        try:
            monate = datenbank.monate(conn)
            monat = qs.get("monat", [None])[0] or (monate[0] if monate else time.strftime("%Y-%m"))
            erg = datenbank.statistik(conn, monat, _zahl(qs, "lokal", 0, int))
        finally:
            conn.close()
        erg["monate"] = monate
        return erg

    def meldungen(self, qs):
        conn = self._conn()
        try:
            return {"meldungen": datenbank.meldungen(conn),
                    "ungelesen": conn.execute("SELECT COUNT(*) FROM meldungen WHERE gelesen = 0").fetchone()[0]}
        finally:
            conn.close()

    def meldungen_gelesen(self):
        conn = self._conn()
        try:
            conn.execute("UPDATE meldungen SET gelesen = 1 WHERE gelesen = 0")
            conn.commit()
        finally:
            conn.close()

    def offene_ports(self, qs):
        if not self.ports:
            return {"ports": [], "profile": []}
        erg = self.ports.liste(alle=bool(_zahl(qs, "alle", 0, int)))
        from .prozesse import anzeigename
        conn = self._conn()
        try:
            ids = dict(conn.execute("SELECT schluessel, id FROM programme"))
        finally:
            conn.close()
        for g in erg["ports"]:
            g["name"] = anzeigename(g["schluessel"])
            g["programm"] = ids.get(g["schluessel"])
        self._signaturen(erg["ports"])
        return erg

    # ------------------------------------------------------------ Sperrlisten, Länder, Einstellungen

    def listen_uebersicht(self, qs):
        if not self.listen:
            return {"listen": [], "laender_verfuegbar": []}
        conn = self._conn()
        try:
            treffer = dict(conn.execute("""SELECT text, COUNT(*) FROM meldungen WHERE art = 'sperrliste'
                                           AND zeit > ? GROUP BY text""", (int(time.time()) - 30 * 86400,)))
        finally:
            conn.close()
        listen = self.listen.uebersicht()
        for l in listen:
            l["treffer"] = sum(n for text, n in treffer.items() if text.endswith(l["name"]))
        return {"listen": listen, "firewall": self.listen.firewall_erlaubt,
                "laender_verfuegbar": self.geo.alle_laender() if self.geo else []}

    def sprache(self, qs):
        from . import i18n
        einstellung = self.einstellungen.get("allgemein", "sprache", "auto") if self.einstellungen else "auto"
        return {"einstellung": einstellung, "code": i18n.aktuell.code, "gebiet": i18n.GEBIET.get(i18n.aktuell.code, "de-DE"),
                "windows": i18n.windows_sprache(), "sprachen": i18n.SPRACHEN, "woerter": i18n.aktuell.woerter}

    def sprache_setzen(self, d):
        from . import i18n
        code = i18n.code_pruefen(d.get("code"))
        if self.einstellungen:
            self.einstellungen.setzen("allgemein", "sprache", code)
        i18n.einstellen(code)
        if self.tray and hasattr(self.tray, "sprache_geaendert"):
            self.tray.sprache_geaendert()
        return {"ok": True, "code": i18n.aktuell.code}

    def einstellungen_lesen(self, qs):
        from . import autostart
        pruefen = self.einstellungen.get("pruefen") if self.einstellungen else {}
        vt = pruefen.get("vt_schluessel") or ""
        return {"melden": self.einstellungen.get("melden") if self.einstellungen else {},
                "alarme": self.einstellungen.get("alarme") if self.einstellungen else {},
                "pruefen": {"aktiv": pruefen.get("aktiv", True), "vt_gesetzt": bool(vt),
                            "vt_anzeige": (vt[:4] + "…" + vt[-4:]) if len(vt) > 8 else ""},
                "pruefstatus": self.integritaet.status if self.integritaet else None,
                "autostart": autostart.aktiv(), "live": bool(self.sammler),
                "bandbreite": self.einstellungen.get("bandbreite") if self.einstellungen else {},
                "geo": self.geo_status({}), "db": self.db_pfad}

    def verlauf(self, qs):
        prog = _zahl(qs, "programm", 0, int)
        ziel = qs.get("ziel", [None])[0]
        stunden = _zahl(qs, "stunden", 24)
        conn = self._conn()
        try:
            return datenbank.verlauf(conn, prog, ziel, stunden)
        finally:
            conn.close()

    # ------------------------------------------------------------ Programmdatei

    def programm_schluessel(self, prog_id):
        conn = self._conn()
        try:
            r = conn.execute("SELECT schluessel FROM programme WHERE id = ?", (prog_id,)).fetchone()
        finally:
            conn.close()
        return r[0] if r else None

    def programm_pfad(self, prog_id):
        """Pfad der Exe zu einer Programm-ID (nur aus der Datenbank, nie vom Browser)."""
        schluessel = self.programm_schluessel(prog_id)
        if not schluessel:
            return None
        pfad = schluessel.split("|")[0]
        if pfad == "System":  # Windows-Kern
            pfad = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "ntoskrnl.exe")
        return pfad if os.path.isabs(pfad) else None

    _hash_cache = {}

    def datei(self, qs):
        prog_id = _zahl(qs, "programm", 0, int)
        pfad = self.programm_pfad(prog_id)
        if not pfad or not os.path.isfile(pfad):
            return {"pfad": pfad, "existiert": False}
        signatur = None
        if self.signaturen:
            schluessel = self.programm_schluessel(prog_id)
            signatur = self.signaturen.ergebnisse([schluessel]).get(schluessel)
        st = os.stat(pfad)
        schluessel = (pfad, st.st_size, st.st_mtime)
        sha = self._hash_cache.get(schluessel)
        if sha is None:
            h = hashlib.sha256()
            with open(pfad, "rb") as f:
                for block in iter(lambda: f.read(1 << 20), b""):
                    h.update(block)
            sha = self._hash_cache[schluessel] = h.hexdigest()
        return {"pfad": pfad, "existiert": True, "groesse": st.st_size, "sha256": sha, "signatur": signatur,
                "live": bool(self.sperren), "integritaet": bool(self.integritaet),
                "pruefung": self.integritaet.info(pfad) if self.integritaet else None}

    def ordner_oeffnen(self, prog_id):
        pfad = self.programm_pfad(prog_id)
        if not pfad or not os.path.exists(pfad):
            raise ValueError("Datei nicht gefunden")
        subprocess.Popen(f'explorer.exe /select,"{pfad}"')

    def hosts_liste(self, qs):
        from . import hosts
        return {"eintraege": hosts.eintraege(), "schreibbar": bool(self.sperren), "pfad": hosts.PFAD,
                "sicherung": os.path.exists(os.path.join(os.path.dirname(self.db_pfad), "hosts.sicherung"))}

    def fremdregeln_liste(self, qs):
        from . import fremdregeln
        conn = self._conn()
        try:
            befristet = {r["regel_id"]: dict(r) for r in conn.execute("SELECT * FROM befristet_aus")}
        finally:
            conn.close()
        regeln = fremdregeln.liste()
        for r in regeln:
            b = befristet.get(r["id"])
            r["aus_bis"] = b and (b["bis"] or "neustart")
        return {"regeln": regeln, "schreibbar": bool(self.sperren)}

    def beobachtung_info(self, qs):
        b = self.beobachtung
        if not b:
            return {"verfuegbar": False, "aktiv": None, "liste": [], "block_aktiv": False,
                    "sandbox": {"verfuegbar": False, "hinweis": None}}
        from . import sandbox
        aktiv = b.aktiv
        return {"verfuegbar": True, "aktiv": b.bericht() if aktiv else None, "liste": b.liste(),
                "block_aktiv": bool(self.block and self.block.aktiv()),
                "sandbox": sandbox.zustand()}

    def beobachtung_bericht(self, qs):
        if not self.beobachtung:
            raise ValueError("Nur im Live-Modus")
        return self.beobachtung.bericht(int(qs["id"][0]))

    def regelwaechter_liste(self, qs):
        return {"aktiv": bool(self.waechter), "aenderungen": self.waechter.liste() if self.waechter else []}

    def blockiert_info(self, qs):
        if not self.block:
            return {"verfuegbar": False, "status": {"aktiv": False}, "treffer": {}, "letzte": []}
        stunden = int((qs.get("stunden") or ["24"])[0])
        return {"verfuegbar": True, "status": self.block.status(), "treffer": self.block.treffer(),
                "letzte": self.block.letzte(stunden)}

    def sperren_liste(self, qs):
        if not self.sperren:
            return []
        return self.sperren.liste()


class Handler(BaseHTTPRequestHandler):
    api: Api = None
    server_version = "NetzMonitor"

    def log_message(self, *args):  # kein Konsolenrauschen
        pass

    def _antwort(self, code, daten, typ="application/json; charset=utf-8"):
        if not isinstance(daten, bytes):
            daten = json.dumps(daten, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", typ)
        self.send_header("Content-Length", str(len(daten)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(daten)

    def _host_ok(self):
        return bool(ERLAUBTE_HOSTS.match(self.headers.get("Host", "")))

    def _schreibzugriff_ok(self):
        # Schutz gegen Anfragen fremder Webseiten (CSRF / DNS-Rebinding)
        return self._host_ok() and self.headers.get("X-NetzMonitor") == "1"

    def do_GET(self):
        if not self._host_ok():
            return self._antwort(403, {"fehler": "Host nicht erlaubt"})
        url = urlparse(self.path)
        qs = parse_qs(url.query)
        if url.path in ("/", "/index.html"):
            with open(os.path.join(STATISCH, "index.html"), "rb") as f:
                return self._antwort(200, f.read(), "text/html; charset=utf-8")
        routen = {"/api/status": self.api.status, "/api/programme": self.api.programme,
                  "/api/ziele": self.api.ziele, "/api/muster": self.api.muster,
                  "/api/verlauf": self.api.verlauf, "/api/sperren": self.api.sperren_liste,
                  "/api/geo": self.api.geo_info, "/api/geo/status": self.api.geo_status,
                  "/api/trace": self.api.trace, "/api/datei": self.api.datei,
                  "/api/statistik": self.api.statistik, "/api/meldungen": self.api.meldungen,
                  "/api/ports": self.api.offene_ports, "/api/listen": self.api.listen_uebersicht,
                  "/api/einstellungen": self.api.einstellungen_lesen, "/api/hosts": self.api.hosts_liste,
                  "/api/fremdregeln": self.api.fremdregeln_liste,
                  "/api/regelwaechter": self.api.regelwaechter_liste, "/api/blockiert": self.api.blockiert_info,
                  "/api/beobachtung": self.api.beobachtung_info, "/api/beobachtung/bericht": self.api.beobachtung_bericht,
                  "/api/live": self.api.live, "/api/dienste": self.api.dienste, "/api/suche": self.api.suche,
                  "/api/verbindung": self.api.verbindung, "/api/heimnetz": self.api.heimnetz,
                  "/api/sprache": self.api.sprache, "/api/modi": self.api.modi,
                  "/api/notfall/vorschau": self.api.notfall_vorschau, "/api/drossel": self.api.drossel_info}
        funktion = routen.get(url.path)
        if not funktion:
            return self._antwort(404, {"fehler": "nicht gefunden"})
        try:
            self._antwort(200, funktion(qs))
        except ValueError as fehler:
            self._antwort(400, {"fehler": f"Ungültige Eingabe: {fehler}"})
        except Exception as fehler:  # noqa: BLE001
            self._antwort(500, {"fehler": str(fehler)})

    def _json_body(self):
        laenge = int(self.headers.get("Content-Length", 0) or 0)
        return json.loads(self.rfile.read(laenge) or b"{}")

    NUR_LIVE = "Nur im Live-Modus (NetzMonitor als Administrator gestartet) möglich."

    def _blockiert_aktion(self, d):
        """Aktionen zu einer blockierten Verbindung: erlauben (Freigabe-Regel), Regel ausschalten, ignorieren."""
        from . import fremdregeln
        api = self.api
        if not api.sperren or not api.block:
            raise ValueError(self.NUR_LIVE)
        b, aktion, dauer = d.get("blockiert") or {}, d.get("aktion"), d.get("dauer") or None
        programm, regel, richtung = str(b.get("programm") or ""), str(b.get("regel") or ""), b.get("richtung")
        if aktion == "ignorieren":
            api.block.ignorieren(programm, regel)
            return {"ok": True}
        if aktion == "erlauben":
            if richtung not in ("ein", "aus") or not os.path.isfile(programm):
                raise ValueError("Für dieses Programm kann keine Freigabe angelegt werden.")
            return {"id": api.sperren.anlegen(programm, "*", None, None, richtung, "allow", dauer)}
        if aktion == "regel_aus":
            ids = fremdregeln.ids_zum_namen(regel)
            if not ids:
                raise ValueError("Regel nicht gefunden.")
            for rid in ids:
                if api.waechter:
                    api.waechter.ignorieren(rid)
                if dauer:
                    fremdregeln.befristet_ausschalten(rid, dauer, api.db_pfad)
                else:
                    fremdregeln.umschalten(rid, False)
            return {"ok": True, "anzahl": len(ids)}
        raise ValueError("Unbekannte Aktion")

    def _modus_aktion(self, pfad, d):
        api = self.api
        if pfad == "/api/notfall":
            if not api.notfall:
                raise ValueError(self.NUR_LIVE)
            return api.notfall.einschalten(d.get("dauer") or None) if d.get("an") else api.notfall.ausschalten()
        if pfad == "/api/notfall/ausnahmen":
            if not api.notfall:
                raise ValueError(self.NUR_LIVE)
            pfade = d.get("pfade") or []
            if isinstance(pfade, str):
                pfade = pfade.splitlines()
            return api.notfall.ausnahmen_setzen(pfade)
        if pfad == "/api/netzprofile":
            if not api.netzprofile:
                raise ValueError(self.NUR_LIVE)
            return api.netzprofile.setzen(d)
        if pfad == "/api/kontingent":
            if not api.kontingent:
                raise ValueError(self.NUR_LIVE)
            return api.kontingent.setzen(d)
        if pfad == "/api/fragemodus":
            if not api.fragemodus:
                raise ValueError(self.NUR_LIVE)
            return api.fragemodus.setzen(bool(d.get("an")))
        if pfad == "/api/fragemodus/antwort":
            if not api.fragemodus:
                raise ValueError(self.NUR_LIVE)
            return api.fragemodus.antworten(str(d["pfad"]), bool(d.get("erlauben")))
        if pfad == "/api/drossel":
            if not api.drossel:
                raise ValueError(self.NUR_LIVE)
            schluessel = api.programm_schluessel(int(d["programm"]))
            if not schluessel:
                raise ValueError("Programm nicht gefunden")
            return {"id": api.drossel.anlegen(schluessel, int(d["kbit"]))}
        if pfad == "/api/drossel/setzen":
            if not api.drossel:
                raise ValueError(self.NUR_LIVE)
            schluessel = str(d.get("schluessel") or "")
            conn = datenbank.verbinden(api.db_pfad)
            try:
                bekannt = conn.execute("SELECT 1 FROM programme WHERE schluessel = ?", (schluessel,)).fetchone()
            finally:
                conn.close()
            if not bekannt:
                raise ValueError("Programm nicht gefunden")
            api.drossel.setzen_mbit(schluessel, int(d.get("mbit") or 0))
            return {"upload_kbit": (api.drossel.fuer_programm(schluessel) or {}).get("kbit")}
        if pfad == "/api/drossel/entfernen":
            if not api.drossel:
                raise ValueError(self.NUR_LIVE)
            api.drossel.entfernen(int(d["id"]))
            return {"ok": True}
        return None

    def _post_aktion(self, pfad, d):
        api = self.api
        if pfad == "/api/sprache":
            return api.sprache_setzen(d)
        if pfad == "/api/geo/laden":
            if not api.geo:
                raise ValueError("Geodaten nicht verfügbar")
            api.geo.laden_starten()
            return api.geo_status({})
        if pfad == "/api/ordner":
            api.ordner_oeffnen(int(d["programm"]))
            return {"ok": True}
        if pfad == "/api/sperren":
            if not api.sperren:
                raise ValueError(self.NUR_LIVE)
            port = d.get("port")
            return {"id": api.sperren.anlegen(
                d["programm"], d.get("ziel") or "*", int(port) if port not in (None, "") else None,
                (d.get("proto") or "").upper() or None, d.get("richtung") or "aus",
                d.get("aktion") or "block", d.get("dauer") or None, nur_unterwegs=bool(d.get("nur_unterwegs")))}
        if pfad.startswith("/api/hosts"):
            from . import hosts
            if not api.sperren:
                raise ValueError(self.NUR_LIVE)
            sicherung = os.path.dirname(api.db_pfad)
            if pfad == "/api/hosts":
                domains = d.get("domains") or []
                if isinstance(domains, str):
                    domains = re.split(r"[\s,;]+", domains)
                return {"neu": hosts.hinzufuegen(domains, d.get("ip") or "0.0.0.0", sicherung_ordner=sicherung)}
            if pfad == "/api/hosts/umschalten":
                hosts.umschalten(str(d["id"]), bool(d.get("an")), sicherung_ordner=sicherung)
                return {"ok": True}
            if pfad == "/api/hosts/entfernen":
                hosts.entfernen(str(d["id"]), sicherung_ordner=sicherung)
                return {"ok": True}
            return None
        if pfad in ("/api/fremdregeln/umschalten", "/api/fremdregeln/entfernen"):
            from . import fremdregeln
            if not api.sperren:
                raise ValueError(self.NUR_LIVE)
            if api.waechter:
                api.waechter.ignorieren(str(d["id"]))
            if pfad.endswith("umschalten"):
                if not d.get("an") and d.get("dauer"):
                    fremdregeln.befristet_ausschalten(str(d["id"]), d["dauer"], api.db_pfad)
                else:
                    fremdregeln.umschalten(str(d["id"]), bool(d.get("an")))
                    if d.get("an"):
                        conn = datenbank.verbinden(api.db_pfad)
                        try:
                            conn.execute("DELETE FROM befristet_aus WHERE regel_id = ?", (str(d["id"]),))
                            conn.commit()
                        finally:
                            conn.close()
                        from . import ablauf
                        ablauf.aufgabe_loeschen(fremdregeln.aufgaben_name(str(d["id"])))
            else:
                fremdregeln.entfernen(str(d["id"]), os.path.dirname(api.db_pfad))
            return {"ok": True}
        if pfad in ("/api/regelwaechter/rueckgaengig", "/api/regelwaechter/ok"):
            if not api.waechter:
                raise ValueError(self.NUR_LIVE)
            if pfad.endswith("ok"):
                api.waechter.akzeptieren(int(d["id"]) if d.get("id") is not None else None)
            else:
                api.waechter.rueckgaengig(int(d["id"]))
            return {"ok": True}
        if pfad == "/api/blockprotokoll":
            if not api.block:
                raise ValueError(self.NUR_LIVE)
            if d.get("an"):
                api.block.einschalten()
            else:
                api.block.ausschalten()
            return api.block.status()
        if pfad.startswith("/api/beobachtung/"):
            b = api.beobachtung
            if not b:
                raise ValueError(self.NUR_LIVE)
            if pfad == "/api/beobachtung/start":
                return {"id": b.starten(d.get("pfad"), str(d.get("argumente") or ""), d.get("modus") or "online",
                                        bool(d.get("admin")), sandbox=bool(d.get("sandbox")))}
            if pfad == "/api/beobachtung/sandbox_einschalten":
                from . import sandbox
                if not sandbox.zustand(neu=True)["einschaltbar"]:
                    raise ValueError("Die Windows Sandbox lässt sich hier nicht einschalten.")
                sandbox.einschalten()
                return sandbox.zustand()
            if pfad == "/api/beobachtung/sandbox_zustand":
                from . import sandbox
                return sandbox.zustand(neu=bool(d.get("neu")))
            if pfad == "/api/beobachtung/sandbox_schliessen":
                b.sandbox_schliessen()
                return {"ok": True}
            if pfad == "/api/beobachtung/stopp":
                b.stoppen(bool(d.get("beenden")))
                return {"ok": True}
            if pfad == "/api/beobachtung/waehlen":
                from .beobachtung import datei_waehlen
                start = os.path.dirname(str(d.get("pfad") or "")) or None
                return {"pfad": datei_waehlen(start if start and os.path.isdir(start) else None)}
            if pfad == "/api/beobachtung/loeschen":
                b.loeschen(int(d["id"]))
                return {"ok": True}
            return None
        if pfad == "/api/blockiert/aktion":
            return self._blockiert_aktion(d)
        if pfad == "/api/sperren/umschalten":
            if not api.sperren:
                raise ValueError(self.NUR_LIVE)
            api.sperren.umschalten(int(d["id"]), bool(d.get("an")))
            return {"ok": True}
        if pfad == "/api/meldungen/gelesen":
            api.meldungen_gelesen()
            return {"ok": True}
        if pfad == "/api/listen":
            if not api.listen:
                raise ValueError(self.NUR_LIVE)
            if d.get("sperren") and not api.listen.firewall_erlaubt:
                raise ValueError(self.NUR_LIVE)
            schluessel = d["schluessel"]
            if schluessel.startswith("land_"):
                if not re.fullmatch(r"land_[A-Z]{2}", schluessel):
                    raise ValueError("Ungültiger Ländercode")
            elif schluessel not in LISTEN:
                raise ValueError("Unbekannte Liste")
            api.listen.optionen_setzen(schluessel, d.get("alarm"), d.get("sperren"))
            return {"ok": True}
        if pfad == "/api/listen/aktualisieren":
            if not api.listen:
                raise ValueError(self.NUR_LIVE)
            threading.Thread(target=api.listen.alle_aktualisieren, kwargs={"erzwingen": True}, daemon=True).start()
            return {"ok": True}
        if pfad == "/api/einstellungen":
            bereich, schluessel = d.get("bereich"), d.get("schluessel")
            if bereich == "melden" and schluessel in ("neue_programme", "sperrlisten", "neue_ziele", "integritaet",
                                                       "regeln", "blockiert", "ports", "menge", "gemerkt",
                                                       "kontingent", "fragemodus"):
                api.einstellungen.setzen("melden", schluessel, bool(d.get("wert")))
            elif bereich == "pruefen" and schluessel == "aktiv":
                api.einstellungen.setzen("pruefen", "aktiv", bool(d.get("wert")))
            elif bereich == "pruefen" and schluessel == "vt_schluessel":
                wert = str(d.get("wert") or "").strip()
                if wert and not re.fullmatch(r"[0-9a-fA-F]{64}", wert):
                    raise ValueError("Ein VirusTotal-API-Schlüssel besteht aus 64 Hex-Zeichen.")
                api.einstellungen.setzen("pruefen", "vt_schluessel", wert)
            else:
                raise ValueError("Unbekannte Einstellung")
            return {"ok": True}
        if pfad == "/api/pruefen":
            if not api.integritaet:
                raise ValueError(self.NUR_LIVE)
            from .signaturen import datei_pfad
            schluessel = api.programm_schluessel(int(d["programm"]))
            datei = datei_pfad(schluessel) if schluessel else None
            if not datei or not os.path.isfile(datei):
                raise ValueError("Datei nicht gefunden")
            api.integritaet.alle_pruefen(nur_pfad=datei, erzwingen=True)
            return api.integritaet.info(datei) or {}
        if pfad == "/api/merken":
            return api.merken(d)
        if pfad == "/api/alarme":
            return api.alarme_setzen(d)
        if pfad == "/api/heimnetz/hersteller":
            api.heimnetz({})
            api._heimnetz.hersteller.herunterladen()
            return {"ok": True}
        if pfad == "/api/pause":
            if not api.sammler:
                raise ValueError(self.NUR_LIVE)
            api.sammler.pausiert = bool(d.get("an"))
            if api.tray:
                api.tray.aktualisieren()
            return {"pausiert": api.sammler.pausiert}
        if pfad == "/api/autostart":
            from . import autostart
            if not api.sammler:
                raise ValueError(self.NUR_LIVE)
            if d.get("an"):
                autostart.einrichten(api.basis, api.port)
            else:
                autostart.entfernen()
            return {"autostart": autostart.aktiv()}
        if pfad == "/api/bandbreite":
            werte = {}
            for k in ("down_mbit", "up_mbit"):
                if k in d:
                    v = int(d[k])
                    if not 1 <= v <= 10000:
                        raise ValueError("Die Bandbreite muss zwischen 1 und 10000 Mbit/s liegen.")
                    werte[k] = v
            api.einstellungen.mehrere_setzen("bandbreite", werte)
            return api.einstellungen.get("bandbreite")
        if pfad.startswith(("/api/notfall", "/api/netzprofile", "/api/kontingent", "/api/fragemodus", "/api/drossel")):
            return self._modus_aktion(pfad, d)
        if pfad == "/api/beenden":
            if api.beenden:
                threading.Timer(0.5, api.beenden.set).start()
            return {"ok": True}
        return None

    def do_POST(self):
        if not self._schreibzugriff_ok():
            return self._antwort(403, {"fehler": "nicht erlaubt"})
        try:
            erg = self._post_aktion(self.path, self._json_body())
        except (ValueError, KeyError, TypeError, RuntimeError) as fehler:
            return self._antwort(400, {"fehler": str(fehler)})
        if erg is None:
            return self._antwort(404, {"fehler": "nicht gefunden"})
        self._antwort(200, erg)

    def do_DELETE(self):
        if not self._schreibzugriff_ok():
            return self._antwort(403, {"fehler": "nicht erlaubt"})
        try:
            m = re.fullmatch(r"/api/sperren/(\d+)", self.path)
            if m and self.api.sperren:
                self.api.sperren.entfernen(int(m.group(1)))
                return self._antwort(200, {"ok": True})
            m = re.fullmatch(r"/api/laender/([A-Z]{2})", self.path)
            if m and self.api.listen:
                self.api.listen.land_entfernen(m.group(1))
                return self._antwort(200, {"ok": True})
        except RuntimeError as fehler:
            return self._antwort(400, {"fehler": str(fehler)})
        self._antwort(404, {"fehler": "nicht gefunden"})


def starten(api, port):
    handler = type("NetzMonitorHandler", (Handler,), {"api": api})
    # Unter Windows erlaubt SO_REUSEADDR mehrere Server auf demselben Port –
    # dann antworten zufällig alte und neue Instanz. Daher abschalten.
    server_klasse = type("Server", (ThreadingHTTPServer,), {"allow_reuse_address": False})
    try:
        server = server_klasse(("127.0.0.1", port), handler)
    except OSError as fehler:
        raise SystemExit(f"Port {port} ist belegt – läuft NetzMonitor schon? ({fehler})")
    server.daemon_threads = True
    t = threading.Thread(target=server.serve_forever, name="web", daemon=True)
    t.start()
    return server
