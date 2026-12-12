"""Geräte im Heimnetz: Mit welchen Geräten im eigenen Netz tauscht der PC Daten aus – mit Name und Hersteller.

- MAC-Adressen aus der ARP-Tabelle von Windows (GetIpNetTable, nur IPv4)
- Hersteller aus dem ersten Teil der MAC-Adresse (IEEE-Liste, einmal herunterladen)
- Namen per UPnP (Fernseher, Lautsprecher, Router), Windows-Druckerliste, Reverse-DNS (Router),
  NetBIOS (Windows-PCs, NAS), mDNS (Apple, Linux, Drucker) und SNMP
- Standard-Gateway = Router
Namen werden im Hintergrund gesucht und in der Tabelle geraete zwischengespeichert.
"""
import csv
import html
import ctypes
import ctypes.wintypes as w
import io
import ipaddress
import os
import random
import re
import select
import socket
import struct
import threading
import time
import urllib.parse
import urllib.request

from . import datenbank

OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
NAMEN_NEU_S = 6 * 3600          # Namen höchstens alle 6 Stunden neu suchen
# Namen, die das Gerät selbst nennt (UPnP) oder die Windows kennt (Drucker), werden nicht durch DNS/mDNS-Namen ersetzt
STARK_SQL = "geraete.quelle IN ('UPnP','Drucker') AND COALESCE(excluded.quelle,'') NOT IN ('UPnP','Drucker')"

iphlpapi = ctypes.WinDLL("iphlpapi")


class MIB_IPNETROW(ctypes.Structure):
    _fields_ = [("dwIndex", w.DWORD), ("dwPhysAddrLen", w.DWORD), ("bPhysAddr", ctypes.c_ubyte * 8),
                ("dwAddr", w.DWORD), ("dwType", w.DWORD)]


class MIB_IPFORWARDROW(ctypes.Structure):
    _fields_ = [(n, w.DWORD) for n in ("dest", "mask", "policy", "nexthop", "ifindex", "type", "proto", "age",
                                       "nexthopas", "metric1", "metric2", "metric3", "metric4", "metric5")]


def _tabelle(funktion, zeilentyp):
    groesse = w.ULONG(0)
    funktion(None, ctypes.byref(groesse), False)
    if not groesse.value:
        return []
    puffer = ctypes.create_string_buffer(groesse.value)
    if funktion(puffer, ctypes.byref(groesse), False) != 0:
        return []
    anzahl = struct.unpack_from("<I", puffer, 0)[0]
    zeilen = (zeilentyp * anzahl).from_buffer_copy(puffer, 4) if anzahl else []
    return list(zeilen)


def arp_tabelle():
    """{ip: mac} der bekannten Nachbarn (dynamische und statische Einträge, ohne Broadcast/Multicast)."""
    erg = {}
    for z in _tabelle(iphlpapi.GetIpNetTable, MIB_IPNETROW):
        if z.dwType not in (3, 4) or z.dwPhysAddrLen != 6:
            continue
        mac = "-".join(f"{b:02X}" for b in z.bPhysAddr[:6])
        if mac in ("FF-FF-FF-FF-FF-FF", "00-00-00-00-00-00") or mac.startswith("01-00-5E"):
            continue
        ip = socket.inet_ntoa(struct.pack("<I", z.dwAddr))
        erg[ip] = mac
    return erg


def gateways():
    """IP-Adressen der Standard-Gateways (Router)."""
    erg = set()
    for z in _tabelle(iphlpapi.GetIpForwardTable, MIB_IPFORWARDROW):
        if z.dest == 0 and z.mask == 0 and z.nexthop:
            erg.add(socket.inet_ntoa(struct.pack("<I", z.nexthop)))
    return erg


def mac_zufaellig(mac):
    """Lokal verwaltete (zufällige) MAC-Adresse? Handys/Laptops nutzen sie aus Datenschutzgründen."""
    try:
        return bool(int(mac[:2], 16) & 0x02)
    except (TypeError, ValueError):
        return False


# ------------------------------------------------------------ Hersteller

class Hersteller:
    def __init__(self, pfad):
        self.pfad = pfad
        self._liste = None
        self.status = {"phase": "bereit" if os.path.exists(pfad) else "fehlt", "fehler": None}

    def _laden(self):
        if self._liste is None:
            self._liste = {}
            try:
                with open(self.pfad, encoding="utf-8") as f:
                    for zeile in f:
                        teil = zeile.rstrip("\n").split("\t", 1)
                        if len(teil) == 2:
                            self._liste[teil[0]] = html.unescape(teil[1])   # IEEE-Liste enthält z. B. „&amp;“
            except OSError:
                pass
        return self._liste

    def name(self, mac):
        if not mac:
            return None
        if mac_zufaellig(mac):
            return "zufällige Adresse (Datenschutz-Funktion des Geräts)"
        return self._laden().get(mac.replace("-", "").replace(":", "").upper()[:6])

    def herunterladen(self):
        """IEEE-Liste laden und als kompakte Textdatei speichern (Hintergrund)."""
        if self.status["phase"] == "lade":
            return

        def lauf():
            self.status = {"phase": "lade", "fehler": None}
            try:
                anfrage = urllib.request.Request(OUI_URL, headers={"User-Agent": "NetzMonitor"})
                with urllib.request.urlopen(anfrage, timeout=120) as r:
                    text = r.read().decode("utf-8", "replace")
                zeilen = []
                for z in csv.reader(io.StringIO(text)):
                    if len(z) >= 3 and len(z[1]) == 6 and z[0] in ("MA-L", "MA-M", "MA-S"):
                        zeilen.append(f"{z[1].upper()}\t{z[2].strip()}")
                if len(zeilen) < 1000:
                    raise ValueError("Liste unvollständig")
                tmp = self.pfad + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write("\n".join(zeilen) + "\n")
                os.replace(tmp, self.pfad)
                self._liste = None
                self.status = {"phase": "bereit", "fehler": None, "eintraege": len(zeilen)}
            except Exception as fehler:  # noqa: BLE001
                self.status = {"phase": "fehler", "fehler": str(fehler)}

        threading.Thread(target=lauf, name="oui", daemon=True).start()


# ------------------------------------------------------------ Namen

def _ptr(ip, warten=2.0):
    """Reverse-DNS über Windows – mit Zeitlimit (über ein VPN kann die Abfrage sonst 20 s hängen)."""
    erg = []

    def frage():
        try:
            erg.append(socket.gethostbyaddr(ip)[0])
        except OSError:
            pass
    t = threading.Thread(target=frage, daemon=True)
    t.start()
    t.join(warten)
    return erg[0] if erg and erg[0] != ip else None


SYSNAME_OID = bytes([0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00])   # 1.3.6.1.2.1.1.5.0


def _snmp(ip, warten=0.6):
    """SNMP v1 „sysName“ mit der Standard-Gemeinschaft „public“ (nur lesen) – viele Drucker, NAS und Router antworten."""
    def tlv(tag, inhalt):
        return bytes([tag, len(inhalt)]) + inhalt
    varbind = tlv(0x30, tlv(0x30, SYSNAME_OID + b"\x05\x00"))
    pdu = tlv(0xA0, tlv(0x02, struct.pack(">I", random.randint(1, 0x7FFFFFFF))) + b"\x02\x01\x00\x02\x01\x00" + varbind)
    anfrage = tlv(0x30, b"\x02\x01\x00" + tlv(0x04, b"public") + pdu)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(warten)
        s.sendto(anfrage, (ip, 161))
        daten, _ = s.recvfrom(2048)
    except OSError:
        return None
    finally:
        s.close()
    pos = daten.find(SYSNAME_OID)
    if pos < 0:
        return None
    pos += len(SYSNAME_OID)
    if pos + 2 > len(daten) or daten[pos] != 0x04:
        return None
    laenge = daten[pos + 1]
    name = daten[pos + 2:pos + 2 + laenge].decode("utf-8", "replace").strip()
    return name or None


def _netbios(ip, warten=0.6):
    """NetBIOS-Knotenstatus-Abfrage (nbstat) – liefert den Rechnernamen von Windows-PCs, NAS, Samba."""
    tid = random.randint(0, 0xFFFF)
    anfrage = struct.pack(">HHHHHH", tid, 0, 1, 0, 0, 0) + b"\x20" + b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + b"\x00" \
        + struct.pack(">HH", 0x21, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(warten)
        s.sendto(anfrage, (ip, 137))
        daten, _ = s.recvfrom(2048)
    except OSError:
        return None
    finally:
        s.close()
    try:
        pos = 12
        while daten[pos] != 0:          # Name in der Antwort überspringen
            pos += daten[pos] + 1
        pos += 1 + 10                   # Ende Name, Typ, Klasse, TTL
        pos += 2                        # Datenlänge
        anzahl = daten[pos]
        pos += 1
        for _ in range(anzahl):
            name = daten[pos:pos + 15].decode("ascii", "replace").strip()
            typ = daten[pos + 15]
            flags = struct.unpack_from(">H", daten, pos + 16)[0]
            pos += 18
            if typ == 0x00 and not flags & 0x8000:   # Rechnername (keine Gruppe)
                return name
    except (IndexError, struct.error):
        return None
    return None


def _dns_name_lesen(daten, pos, tiefe=0):
    teile = []
    while pos < len(daten) and tiefe < 10:
        n = daten[pos]
        if n == 0:
            return ".".join(teile), pos + 1
        if n & 0xC0 == 0xC0:
            ziel = struct.unpack_from(">H", daten, pos)[0] & 0x3FFF
            rest, _ = _dns_name_lesen(daten, ziel, tiefe + 1)
            if rest:
                teile.append(rest)
            return ".".join(teile), pos + 2
        teile.append(daten[pos + 1:pos + 1 + n].decode("utf-8", "replace"))
        pos += n + 1
    return ".".join(teile), pos


def _mdns(ip, warten=0.6, server=None):
    """Reverse-Abfrage per mDNS direkt an das Gerät (Apple, Linux/Avahi, viele Drucker und Fernseher).
    Mit server: normale DNS-Abfrage an diesen Server (Port 53) – der Router kennt die Namen seiner DHCP-Geräte,
    auch wenn Windows (z. B. wegen eines VPN) einen anderen DNS-Server nutzt."""
    frage = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    name = b"".join(bytes([len(t)]) + t.encode() for t in frage.split(".")) + b"\x00"
    if server:
        anfrage = struct.pack(">HHHHHH", random.randint(0, 0xFFFF), 0x0100, 1, 0, 0, 0) + name + struct.pack(">HH", 12, 1)
    else:
        anfrage = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + name + struct.pack(">HH", 12, 0x8001)  # PTR, QU-Bit
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(warten)
        s.sendto(anfrage, (server, 53) if server else (ip, 5353))
        daten, _ = s.recvfrom(4096)
    except OSError:
        return None
    finally:
        s.close()
    try:
        fragen, antworten = struct.unpack_from(">HH", daten, 4)
        pos = 12
        for _ in range(fragen):
            _, pos = _dns_name_lesen(daten, pos)
            pos += 4
        for _ in range(antworten):
            _, pos = _dns_name_lesen(daten, pos)
            typ, _k, _ttl, laenge = struct.unpack_from(">HHIH", daten, pos)
            pos += 10
            if typ == 12:
                ergebnis, _ = _dns_name_lesen(daten, pos)
                return ergebnis.removesuffix(".local") or None
            pos += laenge
    except (IndexError, struct.error):
        return None
    return None


SSDP_ZIEL = ("239.255.255.250", 1900)


def _eigene_ipv4():
    """Eigene private IPv4-Adressen (WLAN, LAN, VPN, virtuelle Netze)."""
    try:
        adressen = {a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    except OSError:
        return []
    return sorted(a for a in adressen if ipaddress.ip_address(a).is_private and not a.startswith(("169.254.", "127.")))


def _xml_feld(text, tag):
    m = re.search(rf"<{tag}>\s*([^<]*?)\s*</{tag}>", text)
    return html.unescape(m.group(1)).strip() if m else ""


def _upnp_name(beschreibungen, router=False):
    """Aus [(geraetetyp, friendlyName, modelName)] einen Anzeigenamen bilden."""
    if not beschreibungen:
        return None
    gateway = [b for b in beschreibungen if "InternetGatewayDevice" in b[0]]
    typ, freund, modell = (gateway or beschreibungen)[0]
    if (router or gateway) and modell:
        return modell[:80]
    if not freund:
        return modell[:80] or None
    if modell and modell.lower() not in freund.lower() and freund.lower() not in modell.lower():
        return f"{freund} – {modell}"[:80]
    return freund[:80]


def upnp_geraete(warten=3.0, quellen=None, router=()):
    """{ip: name} per UPnP/SSDP: Fernseher, Lautsprecher, Router, NAS und Mediaplayer nennen dort ihren Namen.
    Die Suche geht von jeder eigenen Adresse aus – ein VPN würde die Multicast-Anfrage sonst verschlucken."""
    anfrage = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
               "MX: 2\r\nST: upnp:rootdevice\r\n\r\n").encode()
    socks = []
    for adr in quellen if quellen is not None else _eigene_ipv4():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind((adr, 0))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(adr))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            s.sendto(anfrage, SSDP_ZIEL)
            s.setblocking(False)
            socks.append(s)
        except OSError:
            s.close()
    orte = {}
    ende = time.time() + warten
    try:
        while socks and time.time() < ende:
            lesbar, _, _ = select.select(socks, [], [], max(0.05, ende - time.time()))
            for s in lesbar:
                try:
                    daten, (ip, _p) = s.recvfrom(4096)
                except OSError:
                    continue
                for zeile in daten.decode("latin-1").split("\r\n"):
                    if zeile.lower().startswith("location:"):
                        orte.setdefault(ip, set()).add(zeile.split(":", 1)[1].strip())
    finally:
        for s in socks:
            s.close()
    erg = {}
    for ip, urls in orte.items():
        beschreibungen = []
        for url in sorted(urls)[:4]:
            if urllib.parse.urlsplit(url).hostname != ip:     # nur Beschreibungen vom antwortenden Gerät selbst
                continue
            try:
                with urllib.request.urlopen(url, timeout=2) as r:
                    text = r.read(65536).decode("utf-8", "replace")
            except (OSError, ValueError):
                continue
            beschreibungen.append((_xml_feld(text, "deviceType"), _xml_feld(text, "friendlyName"), _xml_feld(text, "modelName")))
        name = _upnp_name(beschreibungen, ip in router)
        if name:
            erg[ip] = name
    return erg


def windows_drucker():
    """{ip: Druckername} der in Windows eingerichteten Netzwerkdrucker (Standard-TCP/IP-Ports)."""
    import subprocess
    befehl = ("$p=@{}; Get-PrinterPort | Where-Object { $_.PrinterHostAddress } | ForEach-Object { $p[$_.Name]=$_.PrinterHostAddress }; "
              "Get-Printer | Where-Object { $p[$_.PortName] } | ForEach-Object { $p[$_.PortName] + [char]9 + $_.Name }")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", befehl],
                           capture_output=True, text=True, timeout=20, creationflags=0x08000000)
    except (OSError, subprocess.SubprocessError):
        return {}
    erg = {}
    for zeile in (r.stdout or "").splitlines():
        teil = zeile.strip().split("\t", 1)
        if len(teil) == 2:
            try:
                ipaddress.ip_address(teil[0])
            except ValueError:
                continue
            erg.setdefault(teil[0], teil[1].strip())
    return erg


def name_suchen(ip, router=()):
    """(name, quelle) – probiert Reverse-DNS, den Router als DNS-Server, NetBIOS und mDNS."""
    versuche = [("DNS", _ptr)] + [("Router", lambda i, r=r: _mdns(i, server=r)) for r in router] \
        + [("NetBIOS", _netbios), ("mDNS", _mdns), ("SNMP", _snmp)]
    for quelle, f in versuche:
        try:
            n = f(ip)
        except Exception:  # noqa: BLE001
            n = None
        if n:
            return n, quelle
    return None, None


_netze = {"zeit": 0, "liste": []}


def netze():
    """[(ip_network, Adaptername)] aller eigenen Netze – zeigt, ob ein Gerät im WLAN/LAN, im VPN oder im
    virtuellen Netz (Sandbox/Hyper-V) hängt. Fünf Minuten zwischengespeichert."""
    if time.time() - _netze["zeit"] < 300:
        return _netze["liste"]
    import json
    import subprocess
    liste = []
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-NetIPAddress | Select-Object IPAddress,PrefixLength,InterfaceAlias | ConvertTo-Json -Compress"],
                           capture_output=True, text=True, timeout=20, creationflags=0x08000000)
        daten = json.loads(r.stdout or "[]")
        for e in daten if isinstance(daten, list) else [daten]:
            try:
                netz = ipaddress.ip_network(f"{e['IPAddress'].split('%')[0]}/{e['PrefixLength']}", strict=False)
            except (KeyError, ValueError):
                continue
            if netz.is_loopback or netz.prefixlen == netz.max_prefixlen:
                continue
            liste.append((netz, e.get("InterfaceAlias") or ""))
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    liste.sort(key=lambda x: -x[0].prefixlen)          # genaueste Netze zuerst
    _netze.update(zeit=time.time(), liste=liste)
    return liste


def netz_name(ip, liste):
    try:
        adr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for netz, name in liste:
        if adr.version == netz.version and adr in netz:
            return name
    return None


# ------------------------------------------------------------ Übersicht

class Heimnetz:
    def __init__(self, db_pfad, oui_pfad):
        self.db_pfad = db_pfad
        self.hersteller = Hersteller(oui_pfad)
        self._suche_laeuft = False
        self._lock = threading.Lock()

    def _namen_suchen(self, ips, router=()):
        with self._lock:
            if self._suche_laeuft:
                return
            self._suche_laeuft = True

        def speichern(ip, name, quelle):
            conn = datenbank.verbinden(self.db_pfad)
            try:
                conn.execute("""INSERT INTO geraete(ip, name, quelle, geprueft) VALUES(?,?,?,?)
                                ON CONFLICT(ip) DO UPDATE SET geprueft = excluded.geprueft,
                                name = CASE WHEN {schwach} THEN geraete.name ELSE COALESCE(excluded.name, geraete.name) END,
                                quelle = CASE WHEN {schwach} THEN geraete.quelle ELSE COALESCE(excluded.quelle, geraete.quelle) END"""
                             .format(schwach=STARK_SQL), (ip, name, quelle, int(time.time())))
                conn.commit()
            finally:
                conn.close()

        def lauf():
            from concurrent.futures import ThreadPoolExecutor
            try:
                # Zuerst die Namen, die Geräte selbst nennen (UPnP) bzw. die Windows kennt (Drucker) –
                # sie gelten für alle Geräte, nicht nur die gerade gesuchten, und gehen den übrigen Quellen vor.
                bekannt = {}
                for quelle, f in (("Drucker", windows_drucker), ("UPnP", lambda: upnp_geraete(router=router))):
                    try:
                        for ip, name in f().items():
                            bekannt.setdefault(ip, (name, quelle))
                    except Exception:  # noqa: BLE001
                        pass
                for ip, (name, quelle) in bekannt.items():
                    speichern(ip, name, quelle)
                rest = [ip for ip in ips if ip not in bekannt]
                with ThreadPoolExecutor(max_workers=6) as pool:   # schonend: wenige gleichzeitige Abfragen
                    list(pool.map(lambda ip: speichern(ip, *name_suchen(ip, router)), rest))
            finally:
                self._suche_laeuft = False

        threading.Thread(target=lauf, name="heimnetz-namen", daemon=True).start()

    def uebersicht(self, stunden=24, eigene=()):
        jetzt = int(time.time())
        ab = jetzt // 60 - int(stunden * 60)
        conn = datenbank.verbinden(self.db_pfad)
        try:
            verkehr = {}
            for r in conn.execute("""SELECT v.ip, p.name, p.schluessel, SUM(v.raus), SUM(v.rein), MAX(v.minute), GROUP_CONCAT(DISTINCT v.port)
                                     FROM verkehr v JOIN programme p ON p.id = v.programm
                                     WHERE v.lokal = 1 AND v.minute >= ? GROUP BY v.ip, p.name""", (ab,)):
                ip, prog, schluessel, raus, rein, zuletzt, ports = r
                e = verkehr.setdefault(ip, {"programme": [], "raus": 0, "rein": 0, "zuletzt": 0, "ports": set()})
                e["programme"].append({"name": prog, "schluessel": schluessel, "raus": raus, "rein": rein})
                e["raus"] += raus
                e["rein"] += rein
                e["zuletzt"] = max(e["zuletzt"], zuletzt)
                e["ports"].update(int(p) for p in str(ports or "").split(",") if p)
            gespeichert = {r[0]: dict(r) for r in conn.execute("SELECT * FROM geraete")}
        finally:
            conn.close()
        arp = arp_tabelle()
        router = gateways()
        eigene_netze = netze()
        eigene = set(eigene)
        alle_ips = (set(verkehr) | set(arp)) - eigene
        geraete, suchen = [], []
        for ip in alle_ips:
            try:
                adr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if adr.is_multicast or ip.endswith(".255"):
                continue
            g = gespeichert.get(ip, {})
            mac = arp.get(ip) or g.get("mac")
            e = verkehr.get(ip)
            if not g.get("geprueft") or jetzt - g["geprueft"] > NAMEN_NEU_S:
                if adr.version == 4:
                    suchen.append(ip)
            geraete.append({
                "ip": ip, "mac": mac, "hersteller": self.hersteller.name(mac), "name": g.get("name"),
                "quelle": g.get("quelle"), "router": ip in router, "ipv6": adr.version == 6, "netz": netz_name(ip, eigene_netze),
                "programme": sorted(e["programme"], key=lambda p: -(p["raus"] + p["rein"])) if e else [],
                "raus": e["raus"] if e else 0, "rein": e["rein"] if e else 0,
                "zuletzt": e["zuletzt"] if e else None, "ports": sorted(p for p in e["ports"] if p < 49152) if e else [],
                "nur_bekannt": e is None,
            })
        # MACs für später merken (ARP-Einträge verfallen nach einigen Minuten)
        if arp:
            conn = datenbank.verbinden(self.db_pfad)
            try:
                conn.executemany("""INSERT INTO geraete(ip, mac, zuletzt_gesehen) VALUES(?,?,?)
                                    ON CONFLICT(ip) DO UPDATE SET mac = excluded.mac, zuletzt_gesehen = excluded.zuletzt_gesehen""",
                                 [(ip, mac, jetzt) for ip, mac in arp.items()])
                conn.commit()
            finally:
                conn.close()
        if suchen:
            # zuerst Geräte im eigenen (noch vorhandenen) Netz mit MAC-Adresse, dann nach Datenmenge
            nach_ip = {g["ip"]: g for g in geraete}
            suchen.sort(key=lambda i: (not nach_ip[i]["netz"], not nach_ip[i]["mac"], -(nach_ip[i]["raus"] + nach_ip[i]["rein"])))
            self._namen_suchen(suchen, sorted(router))
        geraete.sort(key=lambda g: (not g["router"], g["nur_bekannt"], -(g["raus"] + g["rein"])))
        return {"geraete": geraete, "namen_suche": self._suche_laeuft or bool(suchen),
                "hersteller": self.hersteller.status}
