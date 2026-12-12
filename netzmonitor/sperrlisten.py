"""Sperrlisten bekannter Schadadressen (Botnetze, gekaperte Netze, Angreifer) und Ländersperren.

Jede Liste kann
  * Alarm geben, wenn ein Programm eine gelistete Adresse kontaktiert, und/oder
  * als Firewall-Regel (ein- und ausgehend, alle Programme) eingetragen werden.
"""
import bisect
import ipaddress
import json
import os
import sqlite3
import threading
import time
import urllib.request

from .firewall import netsh

LISTEN = {
    "spamhaus": {
        "name": "Spamhaus DROP",
        "beschreibung": "Gekaperte oder von Kriminellen betriebene Netze – sollte man nie erreichen.",
        "urls": ["https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"],
        "standard": {"alarm": True, "sperren": False},
    },
    "firehol1": {
        "name": "FireHOL Level 1",
        "beschreibung": "Sammelliste für Firewalls (u. a. Spamhaus, DShield, Feodo) mit möglichst wenig Fehlalarmen.",
        "urls": ["https://iplists.firehol.org/files/firehol_level1.netset"],
        "standard": {"alarm": True, "sperren": False},
    },
    "et_compromised": {
        "name": "Emerging Threats – kompromittiert",
        "beschreibung": "Rechner, die nachweislich übernommen wurden und für Angriffe genutzt werden.",
        "urls": ["https://rules.emergingthreats.net/blockrules/compromised-ips.txt"],
        "standard": {"alarm": True, "sperren": False},
    },
    "cins": {
        "name": "CINS Army",
        "beschreibung": "Aktive Angreifer und Scanner (vor allem gegen eingehende Verbindungen).",
        "urls": ["https://cinsscore.com/list/ci-badguys.txt"],
        "standard": {"alarm": True, "sperren": False},
    },
    "feodo": {
        "name": "abuse.ch Feodo Tracker",
        "beschreibung": "Steuerserver von Botnetzen (Emotet, QakBot, Dridex …).",
        "urls": ["https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"],
        "standard": {"alarm": True, "sperren": False},
    },
}

# Diese Bereiche werden nie gesperrt (eigenes Netz, Loopback, Multicast …)
GESCHUETZT = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
    "::/127", "fc00::/7", "fe80::/10", "ff00::/8", "::ffff:0:0/96")]

REGEL_PRAEFIX = "NetzMonitor Liste "
MAX_ZEICHEN = 6000  # netsh-Befehlszeile darf nicht zu lang werden
AKTUALISIEREN_S = 24 * 3600


def eintraege_lesen(text):
    """Netze aus Text (Zeilenliste, Netset, Spamhaus-JSON-Zeilen) lesen und filtern."""
    netze = []
    for zeile in text.splitlines():
        zeile = zeile.strip()
        if not zeile or zeile[0] in "#;":
            continue
        if zeile.startswith("{"):
            try:
                zeile = json.loads(zeile).get("cidr", "")
            except ValueError:
                continue
            if not zeile:
                continue  # z. B. Metadaten-Zeile
        zeile = zeile.split()[0].split(";")[0]
        try:
            netz = ipaddress.ip_network(zeile, strict=False)
        except ValueError:
            continue
        if any(netz.version == g.version and netz.overlaps(g) for g in GESCHUETZT):
            continue
        netze.append(netz)
    v4 = list(ipaddress.collapse_addresses(n for n in netze if n.version == 4))
    v6 = list(ipaddress.collapse_addresses(n for n in netze if n.version == 6))
    return v4 + v6


class Bereiche:
    """Schneller Abgleich einer IP gegen sortierte, überschneidungsfreie Bereiche."""

    def __init__(self, bereiche):
        # bereiche: [(version, start_int, ende_int)]
        self.daten = {4: ([], []), 6: ([], [])}
        for version, start, ende in sorted(bereiche):
            s, e = self.daten[version]
            s.append(start)
            e.append(ende)
        self.anzahl = len(bereiche)

    def enthaelt(self, adresse):
        starts, enden = self.daten[adresse.version]
        i = bisect.bisect_right(starts, int(adresse)) - 1
        return i >= 0 and enden[i] >= int(adresse)


def _firewall_texte(eintraege):
    """Einträge (Netze oder 'a-b'-Bereiche als Text) in Blöcke für netsh aufteilen."""
    bloecke, aktuell, laenge = [], [], 0
    for e in eintraege:
        if aktuell and laenge + len(e) + 1 > MAX_ZEICHEN:
            bloecke.append(",".join(aktuell))
            aktuell, laenge = [], 0
        aktuell.append(e)
        laenge += len(e) + 1
    if aktuell:
        bloecke.append(",".join(aktuell))
    return bloecke


class Listenverwaltung:
    def __init__(self, ordner, einstellungen, geo=None, firewall_erlaubt=False):
        self.ordner = ordner
        self.einstellungen = einstellungen
        self.geo = geo
        self.firewall_erlaubt = firewall_erlaubt  # nur im Live-Modus (Administrator)
        self._lock = threading.Lock()
        self._abgleich = {}   # schluessel → Bereiche
        self._cache = {}      # ip → [schluessel]
        self.status = {}      # schluessel → {anzahl, stand, fehler, regeln}
        os.makedirs(ordner, exist_ok=True)
        for k in LISTEN:
            self._laden_aus_datei(k)
        for land in self.einstellungen.get("laender"):
            self._land_laden(land)

    # ------------------------------------------------------------ Einstellungen

    def optionen(self, schluessel):
        if schluessel.startswith("land_"):
            return self.einstellungen.get("laender", schluessel[5:], {"alarm": True, "sperren": False})
        return self.einstellungen.get("listen", schluessel, LISTEN[schluessel]["standard"])

    def uebersicht(self):
        erg = []
        for k, info in LISTEN.items():
            erg.append({"schluessel": k, "name": info["name"], "beschreibung": info["beschreibung"],
                        **self.status.get(k, {}), **self.optionen(k)})
        for land in sorted(self.einstellungen.get("laender")):
            k = "land_" + land
            erg.append({"schluessel": k, "land": land, "name": f"Land {land}", **self.status.get(k, {}),
                        **self.optionen(k)})
        return erg

    # ------------------------------------------------------------ Laden

    def _datei(self, schluessel):
        return os.path.join(self.ordner, schluessel + ".txt")

    def _laden_aus_datei(self, schluessel):
        pfad = self._datei(schluessel)
        if not os.path.exists(pfad):
            return
        with open(pfad, encoding="utf-8") as f:
            netze = [ipaddress.ip_network(z.strip()) for z in f if z.strip()]
        self._setzen(schluessel, [(n.version, int(n.network_address), int(n.broadcast_address)) for n in netze],
                     stand=int(os.path.getmtime(pfad)))

    def _setzen(self, schluessel, bereiche, stand, fehler=None):
        with self._lock:
            self._abgleich[schluessel] = Bereiche(bereiche)
            self._cache = {}
            self.status[schluessel] = {"anzahl": len(bereiche), "stand": stand, "fehler": fehler}

    def herunterladen(self, schluessel):
        texte = []
        for url in LISTEN[schluessel]["urls"]:
            anfrage = urllib.request.Request(url, headers={"User-Agent": "NetzMonitor"})
            with urllib.request.urlopen(anfrage, timeout=60) as antwort:
                texte.append(antwort.read().decode("utf-8", "replace"))
        netze = eintraege_lesen("\n".join(texte))
        if not netze:
            raise RuntimeError("Liste ist leer oder unlesbar")
        neu = self._datei(schluessel) + ".neu"
        with open(neu, "w", encoding="utf-8") as f:
            f.write("\n".join(str(n) for n in netze))
        os.replace(neu, self._datei(schluessel))
        self._laden_aus_datei(schluessel)

    def _land_laden(self, land):
        """Adressbereiche eines Landes aus der Geodatenbank (zusammengefasst)."""
        k = "land_" + land
        if not self.geo or not self.geo.vorhanden():
            self.status[k] = {"anzahl": 0, "stand": None, "fehler": "Geodaten fehlen"}
            return
        conn = sqlite3.connect(f"file:{self.geo.pfad}?mode=ro", uri=True)
        try:
            zeilen = conn.execute("SELECT start, ende FROM stadt WHERE land = ? ORDER BY start", (land,)).fetchall()
        finally:
            conn.close()
        bereiche = []
        for s, e in zeilen:
            a, b = int.from_bytes(s, "big"), int.from_bytes(e, "big")
            if bereiche and bereiche[-1][2] + 1 >= a:
                bereiche[-1][2] = max(bereiche[-1][2], b)
            else:
                bereiche.append([6, a, b])
        # IPv4-Bereiche liegen als ::ffff:a.b.c.d vor → zurückrechnen
        mapped_start = int(ipaddress.IPv6Address("::ffff:0.0.0.0"))
        mapped_ende = int(ipaddress.IPv6Address("::ffff:255.255.255.255"))
        erg = []
        for v, a, b in bereiche:
            if mapped_start <= a and b <= mapped_ende:
                erg.append((4, a - mapped_start, b - mapped_start))
            else:
                erg.append((v, a, b))
        self._setzen(k, erg, stand=int(time.time()))

    def _bereich_texte(self, schluessel):
        """Firewall-Texte: CIDR für Listen, a-b für Länder."""
        if schluessel.startswith("land_"):
            b = self._abgleich.get(schluessel)
            texte = []
            for v in (4, 6):
                starts, enden = b.daten[v]
                klasse = ipaddress.IPv4Address if v == 4 else ipaddress.IPv6Address
                for s, e in zip(starts, enden):
                    texte.append(str(klasse(s)) if s == e else f"{klasse(s)}-{klasse(e)}")
            return texte
        with open(self._datei(schluessel), encoding="utf-8") as f:
            return [z.strip() for z in f if z.strip()]

    # ------------------------------------------------------------ Abgleich

    def treffer(self, ip):
        """Liste der Sperrlisten-Schlüssel, die diese IP enthalten."""
        erg = self._cache.get(ip)
        if erg is None:
            try:
                adresse = ipaddress.ip_address(ip)
            except ValueError:
                return []
            with self._lock:
                erg = [k for k, b in self._abgleich.items() if b.enthaelt(adresse)]
                if len(self._cache) > 100000:
                    self._cache = {}
                self._cache[ip] = erg
        return erg

    def name(self, schluessel):
        return LISTEN[schluessel]["name"] if schluessel in LISTEN else f"Land {schluessel[5:]}"

    # ------------------------------------------------------------ Firewall

    def firewall_anwenden(self, schluessel):
        """Regeln einer Liste neu anlegen (sperren=True) oder entfernen."""
        if not self.firewall_erlaubt:
            return
        name = REGEL_PRAEFIX + schluessel
        try:
            netsh("delete", "rule", f"name={name}")
        except RuntimeError:
            pass  # gab noch keine
        if not self.optionen(schluessel).get("sperren") or schluessel not in self._abgleich:
            self.status.setdefault(schluessel, {})["regeln"] = 0
            return
        bloecke = _firewall_texte(self._bereich_texte(schluessel))
        for richtung in ("out", "in"):
            for block in bloecke:
                netsh("add", "rule", f"name={name}", f"dir={richtung}", "action=block", "enable=yes",
                      f"remoteip={block}", f"description=NetzMonitor Sperrliste: {self.name(schluessel)}")
        self.status[schluessel]["regeln"] = 2 * len(bloecke)

    def optionen_setzen(self, schluessel, alarm, sperren):
        wert = {"alarm": bool(alarm), "sperren": bool(sperren)}
        if schluessel.startswith("land_"):
            self.einstellungen.setzen("laender", schluessel[5:], wert)
            if schluessel not in self._abgleich:
                self._land_laden(schluessel[5:])
        else:
            self.einstellungen.setzen("listen", schluessel, wert)
        self.firewall_anwenden(schluessel)

    def land_entfernen(self, land):
        k = "land_" + land
        self.einstellungen.setzen("laender", land, None)
        if self.firewall_erlaubt:
            try:
                netsh("delete", "rule", f"name={REGEL_PRAEFIX}{k}")
            except RuntimeError:
                pass
        with self._lock:
            self._abgleich.pop(k, None)
            self.status.pop(k, None)
            self._cache = {}

    def alle_aktualisieren(self, erzwingen=False):
        for k in LISTEN:
            st = self.status.get(k, {})
            if not erzwingen and st.get("stand") and time.time() - st["stand"] < AKTUALISIEREN_S:
                continue
            try:
                self.herunterladen(k)
                self.status[k]["fehler"] = None
                if self.optionen(k).get("sperren"):
                    self.firewall_anwenden(k)
            except Exception as fehler:  # noqa: BLE001
                self.status.setdefault(k, {})["fehler"] = str(fehler)[:200]

    def hintergrund_starten(self, stop_event):
        def schleife():
            self.alle_aktualisieren()
            while not stop_event.wait(3600):
                self.alle_aktualisieren()
        threading.Thread(target=schleife, name="sperrlisten", daemon=True).start()
