"""Offline-Geolokalisierung von IP-Adressen mit den kostenlosen DB-IP-Lite-Daten.

Die Daten (Stadt + Netzbetreiber/ASN) werden einmalig heruntergeladen und in eine
eigene SQLite-Datei importiert. Abfragen verlassen danach den PC nicht.
Quelle: https://db-ip.com – Lizenz CC BY 4.0 (Namensnennung in der Oberfläche).
"""
import csv
import datetime
import gzip
import io
import ipaddress
import os
import socket
import sqlite3
import threading
import urllib.request

QUELLEN = {
    "asn": "https://download.db-ip.com/free/dbip-asn-lite-{monat}.csv.gz",
    "stadt": "https://download.db-ip.com/free/dbip-city-lite-{monat}.csv.gz",
}
V4_PRAEFIX = b"\0" * 10 + b"\xff\xff"


def schluessel(ip):
    """IP → 16 Byte, big-endian; IPv4 als ::ffff:a.b.c.d. Bytevergleich = numerischer Vergleich."""
    if ":" in ip:
        return socket.inet_pton(socket.AF_INET6, ip)
    return V4_PRAEFIX + socket.inet_aton(ip)


def ist_oeffentlich(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global


class GeoDB:
    def __init__(self, pfad):
        self.pfad = pfad
        self._lock = threading.Lock()
        self.fortschritt = {"phase": "bereit" if self.vorhanden() else "fehlt"}

    def vorhanden(self):
        return os.path.exists(self.pfad)

    # ------------------------------------------------------------ Abfrage

    def suche(self, ip):
        """{'land','region','stadt','lat','lon','asn','org'} oder {'lokal': True} oder None."""
        if not ist_oeffentlich(ip):
            return {"lokal": True}
        if not self.vorhanden():
            return None
        k = schluessel(ip)
        conn = sqlite3.connect(f"file:{self.pfad}?mode=ro", uri=True)
        try:
            erg = {}
            r = conn.execute("""SELECT ende, land, region, stadt, lat, lon FROM stadt
                                WHERE start <= ? ORDER BY start DESC LIMIT 1""", (k,)).fetchone()
            if r and r[0] >= k:
                erg.update(land=r[1], region=r[2], stadt=r[3], lat=r[4], lon=r[5])
            r = conn.execute("""SELECT ende, asn, org FROM asn
                                WHERE start <= ? ORDER BY start DESC LIMIT 1""", (k,)).fetchone()
            if r and r[0] >= k:
                erg.update(asn=r[1], org=r[2])
            return erg or None
        finally:
            conn.close()

    _land_cache = {}

    def laender(self, ips):
        """{ip: Ländercode} für viele IPs auf einmal (mit Zwischenspeicher)."""
        erg, fehlend = {}, []
        for ip in ips:
            if ip in self._land_cache:
                erg[ip] = self._land_cache[ip]
            elif ist_oeffentlich(ip):
                fehlend.append(ip)
        if fehlend and self.vorhanden():
            conn = sqlite3.connect(f"file:{self.pfad}?mode=ro", uri=True)
            try:
                for ip in fehlend:
                    k = schluessel(ip)
                    r = conn.execute("SELECT ende, land FROM stadt WHERE start <= ? ORDER BY start DESC LIMIT 1",
                                     (k,)).fetchone()
                    land = r[1] if r and r[0] >= k else None
                    if len(self._land_cache) > 50000:
                        self._land_cache.clear()
                    self._land_cache[ip] = erg[ip] = land
            finally:
                conn.close()
        return erg

    _alle_laender = None

    def alle_laender(self):
        if not self.vorhanden():
            return []
        if self._alle_laender is None:
            conn = sqlite3.connect(f"file:{self.pfad}?mode=ro", uri=True)
            try:
                self._alle_laender = [r[0] for r in conn.execute("SELECT DISTINCT land FROM stadt ORDER BY 1") if r[0]]
            finally:
                conn.close()
        return self._alle_laender

    def stand(self):
        if not self.vorhanden():
            return None
        conn = sqlite3.connect(f"file:{self.pfad}?mode=ro", uri=True)
        try:
            r = conn.execute("SELECT wert FROM meta WHERE schluessel='stand'").fetchone()
            return r[0] if r else None
        finally:
            conn.close()

    # ------------------------------------------------------------ Herunterladen + Import

    def laden_starten(self):
        with self._lock:
            if self.fortschritt.get("phase") in ("lade", "importiere"):
                return False
            self.fortschritt = {"phase": "lade", "datei": "", "prozent": 0}
        threading.Thread(target=self._laden, name="geo-laden", daemon=True).start()
        return True

    @staticmethod
    def _url(art):
        heute = datetime.date.today()
        vormonat = (heute.replace(day=1) - datetime.timedelta(days=1))
        for monat in (heute.strftime("%Y-%m"), vormonat.strftime("%Y-%m")):
            url = QUELLEN[art].format(monat=monat)
            try:
                anfrage = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "NetzMonitor"})
                with urllib.request.urlopen(anfrage, timeout=20):
                    return url, monat
            except OSError:
                continue
        raise RuntimeError(f"Keine aktuelle DB-IP-Datei für '{art}' gefunden.")

    def _herunterladen(self, url, ziel):
        anfrage = urllib.request.Request(url, headers={"User-Agent": "NetzMonitor"})
        with urllib.request.urlopen(anfrage, timeout=60) as antwort, open(ziel, "wb") as f:
            gesamt = int(antwort.headers.get("Content-Length") or 0)
            geladen = 0
            while True:
                block = antwort.read(1 << 20)
                if not block:
                    break
                f.write(block)
                geladen += len(block)
                if gesamt:
                    self.fortschritt["prozent"] = round(geladen * 100 / gesamt)

    def importieren(self, conn, art, gz_pfad):
        """Importiert eine DB-IP-CSV (gzip) in die Tabelle 'art'."""
        with gzip.open(gz_pfad, "rt", encoding="utf-8", newline="") as f:
            leser = csv.reader(f)
            stapel = []
            anzahl = 0
            for zeile in leser:
                try:
                    start, ende = schluessel(zeile[0]), schluessel(zeile[1])
                except (OSError, ValueError, IndexError):
                    continue
                if art == "stadt":
                    # ip_start, ip_end, kontinent, land, region, stadt, lat, lon
                    try:
                        stapel.append((start, ende, zeile[3], zeile[4], zeile[5],
                                       float(zeile[6]), float(zeile[7])))
                    except (ValueError, IndexError):
                        continue
                else:
                    # ip_start, ip_end, asn, organisation
                    stapel.append((start, ende, int(zeile[2] or 0), zeile[3] if len(zeile) > 3 else ""))
                if len(stapel) >= 50000:
                    self._einfuegen(conn, art, stapel)
                    anzahl += len(stapel)
                    stapel = []
                    self.fortschritt["zeilen"] = anzahl
            self._einfuegen(conn, art, stapel)

    @staticmethod
    def _einfuegen(conn, art, stapel):
        if not stapel:
            return
        if art == "stadt":
            conn.executemany("INSERT OR REPLACE INTO stadt VALUES(?,?,?,?,?,?,?)", stapel)
        else:
            conn.executemany("INSERT OR REPLACE INTO asn VALUES(?,?,?,?)", stapel)

    @staticmethod
    def tabellen_anlegen(conn):
        conn.executescript("""
            PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
            CREATE TABLE IF NOT EXISTS stadt(start BLOB PRIMARY KEY, ende BLOB, land TEXT,
                region TEXT, stadt TEXT, lat REAL, lon REAL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS asn(start BLOB PRIMARY KEY, ende BLOB, asn INTEGER,
                org TEXT) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS meta(schluessel TEXT PRIMARY KEY, wert TEXT);""")

    def _laden(self):
        neu = self.pfad + ".neu"
        try:
            if os.path.exists(neu):
                os.remove(neu)
            conn = sqlite3.connect(neu)
            self.tabellen_anlegen(conn)
            monat = ""
            for art in ("asn", "stadt"):
                url, monat = self._url(art)
                gz = os.path.join(os.path.dirname(self.pfad), f"dbip-{art}.csv.gz")
                self.fortschritt.update(phase="lade", datei=os.path.basename(url), prozent=0)
                self._herunterladen(url, gz)
                self.fortschritt.update(phase="importiere", zeilen=0)
                self.importieren(conn, art, gz)
                conn.commit()
                os.remove(gz)
            conn.execute("INSERT OR REPLACE INTO meta VALUES('stand', ?)", (monat,))
            conn.commit()
            conn.close()
            os.replace(neu, self.pfad)
            self._alle_laender = None
            GeoDB._land_cache = {}
            self.fortschritt = {"phase": "bereit"}
        except Exception as fehler:  # noqa: BLE001
            self.fortschritt = {"phase": "fehler", "fehler": str(fehler)}


def csv_gz_erzeugen(pfad, zeilen):
    """Hilfsfunktion für Tests: schreibt Zeilen als gzip-CSV."""
    puffer = io.StringIO()
    csv.writer(puffer).writerows(zeilen)
    with gzip.open(pfad, "wt", encoding="utf-8", newline="") as f:
        f.write(puffer.getvalue())
