"""Integritätsprüfung der Programmdateien im Hintergrund.

Für jedes Programm, das im Netz auftaucht, merkt sich NetzMonitor Prüfsumme und Signatur der Exe.
Ändert sich die Datei, wird neu geprüft und die neue Prüfsumme mit Hash-Datenbanken abgeglichen:

- Team Cymru Malware Hash Registry (DNS-Abfrage, kein Schlüssel nötig): bekannte Schadsoftware
- CIRCL hashlookup (kein Schlüssel nötig): bekannte saubere Dateien, teils auch bekannte Schadsoftware
- VirusTotal (optional, eigener kostenloser API-Schlüssel): Ergebnis von ~70 Virenscannern

Übertragen werden nur Prüfsummen, nie die Dateien selbst.
"""
import ctypes
import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.request

from . import datenbank
from .signaturen import STATUS_TEXT, datei_pfad, pruefe as signaturen_pruefen

INTERVALL_S = 600          # alle 10 Minuten auf Änderungen schauen
NEU_ABFRAGEN_S = 7 * 86400  # unauffällige Ergebnisse nach einer Woche neu abfragen
URTEIL_TEXT = {"schaedlich": "als Schadsoftware bekannt", "verdaechtig": "verdächtig",
               "bekannt": "als saubere Datei bekannt", "unauffaellig": "keine Treffer",
               "unbekannt": "nicht abfragbar"}
RANG = {"schaedlich": 0, "verdaechtig": 1, "unbekannt": 2, "unauffaellig": 3, "bekannt": 4}


# ---------------------------------------------------------------- Prüfsummen

def pruefsummen(pfad):
    s256, s1, m5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    with open(pfad, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            s256.update(block)
            s1.update(block)
            m5.update(block)
    return s256.hexdigest(), s1.hexdigest(), m5.hexdigest()


# ---------------------------------------------------------------- Abfragen

def _dns_txt(name):
    """TXT-Einträge über die Windows-DNS-API (DnsQuery_W). None bei Fehler, [] wenn nicht vorhanden."""
    dnsapi = ctypes.windll.dnsapi
    ergebnis = ctypes.c_void_p()
    status = dnsapi.DnsQuery_W(ctypes.c_wchar_p(name), 16, 0, None, ctypes.byref(ergebnis), None)
    if status in (9003, 9501):  # NXDOMAIN / kein Eintrag
        return []
    if status != 0:
        return None
    texte = []
    try:
        zeiger = ergebnis.value
        while zeiger:
            typ = ctypes.c_ushort.from_address(zeiger + 16).value
            if typ == 16:
                anzahl = ctypes.c_uint32.from_address(zeiger + 32).value
                for i in range(anzahl):
                    p = ctypes.c_void_p.from_address(zeiger + 40 + 8 * i).value
                    if p:
                        texte.append(ctypes.wstring_at(p))
            zeiger = ctypes.c_void_p.from_address(zeiger).value
    finally:
        dnsapi.DnsRecordListFree(ergebnis, 1)
    return texte


def cymru(sha1):
    """{'treffer': bool, 'erkennung': % der Scanner} oder None bei Fehler."""
    texte = _dns_txt(f"{sha1}.hash.cymru.com")
    if texte is None:
        return None
    for t in texte:
        teile = t.split()
        if len(teile) == 2 and teile[1].isdigit():
            return {"treffer": True, "erkennung": int(teile[1]), "zuletzt": int(teile[0])}
    return {"treffer": False}


def _json_holen(url, kopf=None, timeout=20):
    anfrage = urllib.request.Request(url, headers={"User-Agent": "NetzMonitor", "Accept": "application/json", **(kopf or {})})
    try:
        with urllib.request.urlopen(anfrage, timeout=timeout) as antwort:
            return 200, json.loads(antwort.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as fehler:
        return fehler.code, None


def circl(sha1):
    """{'bekannt': bool, 'boesartig': Quelle|None, 'name': ...} oder None bei Fehler."""
    try:
        code, d = _json_holen(f"https://hashlookup.circl.lu/lookup/sha1/{sha1}")
    except (OSError, ValueError):
        return None
    if code == 404:
        return {"bekannt": False}
    if code != 200 or not isinstance(d, dict):
        return None
    return {"bekannt": True, "boesartig": d.get("KnownMalicious"),
            "name": d.get("FileName") or (d.get("ProductCode") or {}).get("ProductName")}


def virustotal(sha256, schluessel):
    """{'bekannt', 'boesartig', 'verdaechtig', 'gesamt'} oder None bei Fehler/ohne Schlüssel."""
    if not schluessel:
        return None
    try:
        code, d = _json_holen(f"https://www.virustotal.com/api/v3/files/{sha256}", {"x-apikey": schluessel})
    except (OSError, ValueError):
        return None
    if code == 404:
        return {"bekannt": False}
    if code != 200:
        return {"fehler": f"HTTP {code}"}
    stat = d.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {"bekannt": True, "boesartig": stat.get("malicious", 0), "verdaechtig": stat.get("suspicious", 0),
            "gesamt": sum(v for v in stat.values() if isinstance(v, int))}


def bewerten(abfragen, signatur, signierer, vorher=None):
    """Urteil und Gründe aus Datenbank-Abfragen, Signatur und (bei Änderungen) dem vorherigen Stand."""
    gruende, urteil = [], "unauffaellig"

    def schlechter(neu):
        nonlocal urteil
        if RANG[neu] < RANG[urteil]:
            urteil = neu

    cy, ci, vt = abfragen.get("cymru"), abfragen.get("circl"), abfragen.get("vt")
    if cy and cy.get("treffer"):
        schlechter("schaedlich")
        gruende.append(f"Team Cymru: bekannte Schadsoftware ({cy['erkennung']} % der Virenscanner)")
    if ci and ci.get("boesartig"):
        schlechter("schaedlich")
        gruende.append(f"CIRCL: als bösartig gelistet ({ci['boesartig']})")
    if vt and vt.get("bekannt"):
        n = vt.get("boesartig", 0)
        if n >= 3:
            schlechter("schaedlich")
        elif n or vt.get("verdaechtig"):
            schlechter("verdaechtig")
        if n or vt.get("verdaechtig"):
            gruende.append(f"VirusTotal: {n} von {vt.get('gesamt')} Scannern melden Schadsoftware")
    if signatur in ("HashMismatch", "NotTrusted"):
        schlechter("verdaechtig")
        gruende.append(f"Signatur: {STATUS_TEXT.get(signatur, signatur)}")
    if vorher and vorher.get("signatur") == "Valid":
        if signatur != "Valid":
            schlechter("verdaechtig")
            gruende.append(f"war signiert von „{vorher.get('signierer')}“, jetzt {STATUS_TEXT.get(signatur, signatur)}")
        elif vorher.get("signierer") and signierer and vorher["signierer"] != signierer:
            schlechter("verdaechtig")
            gruende.append(f"Signierer gewechselt: „{vorher['signierer']}“ → „{signierer}“")
    if urteil == "unauffaellig":
        if ci and ci.get("bekannt"):
            urteil = "bekannt"
        elif all(a is None for a in (cy, ci, vt)):
            urteil = "unbekannt"
    return urteil, gruende


# ---------------------------------------------------------------- Prüfer

class Integritaetspruefer:
    def __init__(self, db_pfad, einstellungen, melder=None):
        self.db_pfad = db_pfad
        self.einstellungen = einstellungen
        self.melder = melder
        self.status = {"laeuft": False, "zuletzt": None, "dateien": 0, "fehler": None}
        self._lock = threading.Lock()
        self._vt_zuletzt = 0.0

    def aktiv(self):
        return self.einstellungen.get("pruefen", "aktiv", True)

    def hintergrund_starten(self, stop_event):
        def schleife():
            if stop_event.wait(60):  # Start nicht ausbremsen
                return
            while True:
                if self.aktiv():
                    try:
                        self.alle_pruefen(stop_event)
                    except Exception as fehler:  # noqa: BLE001
                        self.status["fehler"] = str(fehler)
                        print("Fehler bei der Integritätsprüfung:", fehler)
                if stop_event.wait(INTERVALL_S):
                    return
        threading.Thread(target=schleife, name="integritaet", daemon=True).start()

    # ------------------------------------------------------------ Abfragen mit Zwischenspeicher

    def _abfragen(self, conn, sha256, sha1, erzwingen=False):
        r = conn.execute("SELECT zeit, details FROM hash_pruefungen WHERE sha256 = ?", (sha256,)).fetchone()
        if r and not erzwingen:
            details = json.loads(r[1])
            alt = time.time() - r[0]
            nochmal = details.get("_urteil") in ("unauffaellig", "unbekannt") and alt > NEU_ABFRAGEN_S
            if not nochmal:
                return details
        vt_schluessel = self.einstellungen.get("pruefen", "vt_schluessel", "")
        abfragen = {"cymru": cymru(sha1), "circl": circl(sha1)}
        if vt_schluessel:
            warten = 16 - (time.time() - self._vt_zuletzt)  # kostenloser Schlüssel: 4 Abfragen/Minute
            if warten > 0:
                time.sleep(warten)
            abfragen["vt"] = virustotal(sha256, vt_schluessel)
            self._vt_zuletzt = time.time()
        return abfragen

    def _speichern(self, conn, sha256, abfragen, urteil):
        conn.execute("INSERT OR REPLACE INTO hash_pruefungen VALUES(?,?,?,?)",
                     (sha256, int(time.time()), urteil, json.dumps({**abfragen, "_urteil": urteil})))

    # ------------------------------------------------------------ Prüflauf

    def alle_pruefen(self, stop_event=None, nur_pfad=None, erzwingen=False):
        """Prüft geänderte (oder neue) Programmdateien. Gibt die Ergebnisse der geprüften Dateien zurück."""
        with self._lock:
            self.status["laeuft"] = True
            conn = datenbank.verbinden(self.db_pfad)
            try:
                return self._lauf(conn, stop_event, nur_pfad, erzwingen)
            finally:
                conn.close()
                self.status.update(laeuft=False, zuletzt=int(time.time()))

    def _lauf(self, conn, stop_event, nur_pfad, erzwingen):
        prog_je_pfad = {}
        for pid, schluessel, name in conn.execute("SELECT id, schluessel, name FROM programme"):
            pfad = datei_pfad(schluessel)
            if pfad and pfad not in prog_je_pfad:
                prog_je_pfad[pfad] = (pid, name.split(" (")[0])
        if nur_pfad:
            prog_je_pfad = {nur_pfad: prog_je_pfad.get(nur_pfad, (None, os.path.basename(nur_pfad)))}
        bekannt = {r["pfad"]: dict(r) for r in conn.execute("SELECT * FROM dateien")}
        self.status["dateien"] = len(bekannt)

        # 1. geänderte oder neue Dateien finden und Prüfsummen bilden
        zu_pruefen = []
        for pfad in prog_je_pfad:
            if stop_event is not None and stop_event.is_set():
                return []
            try:
                st = os.stat(pfad)
            except OSError:
                continue
            alt = bekannt.get(pfad)
            if alt and not erzwingen and alt["groesse"] == st.st_size and abs(alt["mtime"] - st.st_mtime) < 1:
                continue
            try:
                sha256, sha1, md5 = pruefsummen(pfad)
            except OSError:
                continue
            if alt and alt["sha256"] == sha256 and not erzwingen:
                conn.execute("UPDATE dateien SET groesse = ?, mtime = ? WHERE pfad = ?", (st.st_size, st.st_mtime, pfad))
                continue
            zu_pruefen.append((pfad, st, sha256, sha1, md5, alt))
        conn.commit()
        if not zu_pruefen:
            return []

        # 2. Signaturen gesammelt prüfen (ein PowerShell-Aufruf)
        try:
            signaturen = signaturen_pruefen([z[0] for z in zu_pruefen])
        except Exception:  # noqa: BLE001
            signaturen = {}

        # 3. Datenbanken abfragen, bewerten, speichern, melden
        jetzt = int(time.time())
        ergebnisse = []
        for pfad, st, sha256, sha1, md5, alt in zu_pruefen:
            if stop_event is not None and stop_event.is_set():
                break
            signatur, signierer = signaturen.get(pfad, ("UnknownError", ""))
            geaendert = bool(alt and alt["sha256"] != sha256)
            abfragen = self._abfragen(conn, sha256, sha1, erzwingen)
            urteil, gruende = bewerten(abfragen, signatur, signierer, alt if geaendert else None)
            self._speichern(conn, sha256, abfragen, urteil)
            conn.execute("""INSERT OR REPLACE INTO dateien VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                         (pfad, st.st_size, st.st_mtime, sha256, sha1, md5, signatur, signierer,
                          alt["erstmals"] if alt else jetzt, jetzt, jetzt if geaendert else (alt or {}).get("geaendert")))
            conn.execute("INSERT OR REPLACE INTO signaturen VALUES(?,?,?,?,?,?)",
                         (pfad, st.st_size, st.st_mtime, signatur, signierer, jetzt))
            if geaendert:
                conn.execute("""INSERT INTO datei_historie(pfad, zeit, alt_sha256, neu_sha256, alt_signierer,
                                neu_signierer, neu_signatur, urteil, gruende) VALUES(?,?,?,?,?,?,?,?,?)""",
                             (pfad, jetzt, alt["sha256"], sha256, alt["signierer"], signierer, signatur,
                              urteil, json.dumps(gruende, ensure_ascii=False)))
            self._melden(conn, pfad, prog_je_pfad.get(pfad, (None, os.path.basename(pfad))),
                         geaendert, urteil, gruende, signatur, signierer)
            conn.commit()
            ergebnisse.append({"pfad": pfad, "urteil": urteil, "gruende": gruende, "geaendert": geaendert})
            time.sleep(0.3)  # Abfragen schonend verteilen
        return ergebnisse

    def _melden(self, conn, pfad, prog, geaendert, urteil, gruende, signatur, signierer):
        if not self.melder:
            return
        pid, name = prog
        alarm = urteil in ("schaedlich", "verdaechtig")
        sig_text = f"signiert von {signierer}" if signatur == "Valid" and signierer else STATUS_TEXT.get(signatur, signatur)
        if alarm:
            titel = "Programm möglicherweise kompromittiert" if geaendert else "Verdächtige Programmdatei"
            text = f"{name}: " + "; ".join(gruende)
            self.melder.melden(conn, "integritaet", titel, text, pid, None, "integritaet")
        elif geaendert:
            text = f"{name} wurde geändert (z. B. durch ein Update) – {sig_text}, Hash-Datenbanken: {URTEIL_TEXT[urteil]}."
            self.melder.melden(conn, "aenderung", "Programmdatei geändert", text, pid, None, None)

    # ------------------------------------------------------------ Abfrage für die Oberfläche

    def info(self, pfad):
        conn = datenbank.verbinden(self.db_pfad)
        try:
            r = conn.execute("SELECT * FROM dateien WHERE pfad = ?", (pfad,)).fetchone()
            if not r:
                return None
            erg = dict(r)
            p = conn.execute("SELECT zeit, urteil, details FROM hash_pruefungen WHERE sha256 = ?", (r["sha256"],)).fetchone()
            if p:
                erg.update(abfrage_zeit=p["zeit"], urteil=p["urteil"], abfragen=json.loads(p["details"]))
            erg["historie"] = [dict(h) for h in conn.execute(
                "SELECT zeit, alt_sha256, neu_sha256, neu_signierer, urteil, gruende FROM datei_historie "
                "WHERE pfad = ? ORDER BY id DESC LIMIT 10", (pfad,))]
            return erg
        finally:
            conn.close()

    def urteile(self, pfade):
        """{pfad: urteil} für Markierungen in Tabellen."""
        pfade = [p for p in pfade if p]
        if not pfade:
            return {}
        conn = datenbank.verbinden(self.db_pfad)
        try:
            platz = ",".join("?" * len(pfade))
            return dict(conn.execute(f"""SELECT d.pfad, h.urteil FROM dateien d JOIN hash_pruefungen h
                                         ON h.sha256 = d.sha256 WHERE d.pfad IN ({platz})""", pfade).fetchall())
        finally:
            conn.close()
