"""Sammelt Netzwerk- und DNS-Ereignisse aus ETW und schreibt sie minutenweise in SQLite."""
import ipaddress
import queue
import socket
import struct
import threading
import time

from . import datenbank, hosts
from .etw import EtwSitzung
from .live import LivePuffer
from .prozesse import ProzessAufloeser, anzeigename, httpsys_ports, system_bereich

# Microsoft-Windows-Kernel-Network
KERNEL_NETWORK = "7DD42A49-5329-4832-8DFD-43D979153A88"
KN_DATA1 = 0x7DD42A49
# Microsoft-Windows-DNS-Client
DNS_CLIENT = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D"
DNS_DATA1 = 0x1C95126E
# Microsoft-Windows-Kernel-Process (nur Prozessstarts, für „Beobachten“)
KERNEL_PROCESS = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716"
KP_DATA1 = 0x22FB2CD6
KP_KEYWORD_PROCESS = 0x10

# Ereignis-ID → (proto, art, ipv6)   art: raus / rein / verb
KN_EREIGNISSE = {
    10: ("tcp", "raus", False), 11: ("tcp", "rein", False),
    12: ("tcp", "verb", False), 15: ("tcp", "verb", False),
    26: ("tcp", "raus", True), 27: ("tcp", "rein", True),
    28: ("tcp", "verb", True), 31: ("tcp", "verb", True),
    42: ("udp", "raus", False), 43: ("udp", "rein", False),
    58: ("udp", "raus", True), 59: ("udp", "rein", True),
}

SITZUNGSNAME = "NetzMonitor"


def _lies_wstr(daten, pos):
    ende = pos
    n = len(daten)
    while ende + 1 < n and not (daten[ende] == 0 and daten[ende + 1] == 0):
        ende += 2
    return daten[pos:ende].decode("utf-16-le", "replace"), ende + 2


def dns_ergebnisse(text):
    """'type:  5 a.b;::ffff:1.2.3.4;2a00::1;' → ['1.2.3.4', '2a00::1']"""
    ips = []
    for teil in text.split(";"):
        teil = teil.strip()
        if not teil or teil.startswith("type:"):
            continue
        if teil.startswith("::ffff:"):
            teil = teil[7:]
        try:
            ips.append(str(ipaddress.ip_address(teil)))
        except ValueError:
            pass
    return ips


def eigene_adressen():
    """Rohbytes aller IP-Adressen dieses PCs (alle Adapter inkl. VPN)."""
    erg = set()
    try:
        for familie, *_rest, adresse in socket.getaddrinfo(socket.gethostname(), None):
            text = adresse[0].split("%")[0]
            erg.add(socket.inet_pton(familie, text))
    except OSError:
        pass
    return frozenset(erg)


class Sammler:
    def __init__(self, db_pfad, intervall_s=15, aufbewahrung_tage=30, bei_dns=None, melder=None):
        self.db_pfad = db_pfad
        self.melder = melder
        self.intervall_s = intervall_s
        self.aufbewahrung_tage = aufbewahrung_tage
        self.bei_dns = bei_dns  # Rückruf mit [(ziel, ip)] nach jedem Schreiben
        self.prozesse = ProzessAufloeser()
        self.gestartet = time.time()
        self.ereignisse = 0
        self.dns_ereignisse = 0
        self.pausiert = False      # Aufzeichnung kurz anhalten (Tray-Menü / Oberfläche)
        self.beobachter = None     # laufende Beobachtung (beobachtung.Sitzung) oder None
        self.bei_prozessstart = None  # Rückruf (pid, pfad) bei jedem Prozessstart (Frage-Modus)
        self.live = LivePuffer()   # Bytes/s der letzten 10 Minuten (Live-Kurve, Tray)

        self._lock = threading.Lock()
        self._puffer = {}          # (minute, schluessel, ziel, port, proto) → [raus, rein, verb, ip, lokal]
        self._dns_neu = {}         # (ziel, ip) → zeit
        self._dns_geschrieben = {}  # (ziel, ip) → zeit des letzten Schreibens
        self._ip_name = {}         # ip → name (global, zuletzt)
        self._pid_ip_name = {}     # (pid, ip) → name
        self._ip_info = {}         # rohbytes → (text, ignorieren, lokal)
        self._eigene = eigene_adressen()  # Rohbytes der eigenen IPs (v4 + v6)
        self._hosts_namen = {}            # ip → name aus der Hosts-Datei
        self._httpsys = {}                # lokaler Port → Programm/Dienst hinter HTTP.sys
        self._httpsys_zeit = 0.0
        self._ptr_queue = queue.Queue()
        self._ptr_bekannt = set()
        self._stop = threading.Event()
        self._threads = []

        self.etw = EtwSitzung(SITZUNGSNAME, [
            (KERNEL_NETWORK, 4, 0xFFFFFFFFFFFFFFFF),
            (DNS_CLIENT, 4, 0xFFFFFFFFFFFFFFFF),
            (KERNEL_PROCESS, 4, KP_KEYWORD_PROCESS),
        ], self._ereignis)

    # ------------------------------------------------------------ ETW-Rückruf

    def _ip(self, roh):
        info = self._ip_info.get(roh)
        if info is None:
            text = socket.inet_ntop(socket.AF_INET6 if len(roh) == 16 else socket.AF_INET, roh)
            adr = ipaddress.ip_address(text)
            if adr.version == 6 and adr.ipv4_mapped:
                adr = adr.ipv4_mapped
                text = str(adr)
            ignorieren = adr.is_loopback or adr.is_unspecified or adr.is_multicast
            lokal = adr.is_private or adr.is_link_local
            info = (text, ignorieren, lokal)
            if len(self._ip_info) > 50000:
                self._ip_info.clear()
            self._ip_info[roh] = info
        return info

    def _ereignis(self, anbieter, eid, kopf_pid, daten):
        b = self.beobachter
        if anbieter == KP_DATA1:
            # Prozessstart (Ereignis 1): sofort an eine laufende Beobachtung melden, damit auch
            # Kindprozesse erfasst werden, deren Elternprozess sich gleich wieder beendet
            start = self.bei_prozessstart
            if eid == 1 and (b is not None or start is not None) and len(daten) >= 24:
                pid = struct.unpack_from("<I", daten, 0)[0]
                # Layout ab Version 3: ProcessID, Sequenznummer (8), CreateTime (8), ParentProcessID
                v3 = getattr(self.etw, "version", 0) >= 3
                eltern = struct.unpack_from("<I", daten, 20 if v3 else 12)[0]
                pfad = self._bildpfad(daten)
                if b is not None:
                    b.prozess_gestartet(pid, eltern, pfad)
                if start is not None:
                    try:
                        start(pid, pfad)
                    except Exception as fehler:  # noqa: BLE001
                        print("Prozessstart:", fehler)
            return
        if self.pausiert and not b:
            return
        if anbieter == KN_DATA1:
            art = KN_EREIGNISSE.get(eid)
            if art is None:
                return
            proto, richtung, v6 = art
            if v6:
                if len(daten) < 44:
                    return
                pid, groesse = struct.unpack_from("<II", daten, 0)
                roh, roh_quelle = daten[8:24], daten[24:40]
                port, port_quelle = struct.unpack_from(">HH", daten, 40)
            else:
                if len(daten) < 20:
                    return
                pid, groesse = struct.unpack_from("<II", daten, 0)
                roh, roh_quelle = daten[8:12], daten[12:16]
                port, port_quelle = struct.unpack_from(">HH", daten, 16)
            # Bei manchen Ereignissen (v. a. UDP-Empfang) steht die eigene Adresse als Ziel
            # drin – dann ist die Gegenstelle die Quelladresse.
            if roh in self._eigene and roh_quelle not in self._eigene:
                roh, port, port_quelle = roh_quelle, port_quelle, port
            ip, ignorieren, lokal = self._ip(roh)
            if ignorieren:
                return
            ziel = self._pid_ip_name.get((pid, ip)) or self._ip_name.get(ip) or self._hosts_namen.get(ip) or ip
            if b is not None and b.gehoert(pid):
                b.verkehr(pid, ip, ziel, port, proto, richtung, groesse, lokal)
            if self.pausiert:
                return
            self.ereignisse += 1
            if pid == 4:  # Windows-Kern: nach Bereich (Port) aufteilen
                schluessel = "System|" + system_bereich(port_quelle, port, self._httpsys)
            else:
                schluessel = self.prozesse.programm(pid)
            self.live.buchen(schluessel, richtung, groesse, lokal)
            key = (int(time.time()) // 60, schluessel, ziel, port, proto)
            with self._lock:
                e = self._puffer.get(key)
                if e is None:
                    e = self._puffer[key] = [0, 0, 0, ip, int(lokal)]
                if richtung == "raus":
                    e[0] += groesse
                elif richtung == "rein":
                    e[1] += groesse
                else:
                    e[2] += 1
                e[3] = ip

        elif anbieter == DNS_DATA1 and eid == 3008:
            name, pos = _lies_wstr(daten, 0)
            if len(daten) < pos + 16:
                return
            status = struct.unpack_from("<I", daten, pos + 12)[0]
            if b is not None and b.gehoert(kopf_pid):
                ergebnis_b = _lies_wstr(daten, pos + 16)[0] if status == 0 else ""
                b.dns(kopf_pid, name.rstrip(".").lower(), dns_ergebnisse(ergebnis_b) if ergebnis_b else [], status)
            if status != 0 or self.pausiert:
                return
            ergebnis, _ = _lies_wstr(daten, pos + 16)
            name = name.rstrip(".").lower()
            if not name:
                return
            self.dns_ereignisse += 1
            jetzt = time.time()
            with self._lock:
                for ip in dns_ergebnisse(ergebnis):
                    self._ip_name[ip] = name
                    self._pid_ip_name[(kopf_pid, ip)] = name
                    self._dns_neu[(name, ip)] = jetzt
                if len(self._ip_name) > 50000:
                    self._ip_name.clear()
                if len(self._pid_ip_name) > 50000:
                    self._pid_ip_name.clear()

    def _bildpfad(self, daten):
        """Programmpfad aus einem Prozessstart (ImageName, Gerätepfad wie \\Device\\HarddiskVolume3\\…).
        Beim Start ist der Pfad über den Prozess oft noch nicht abfragbar. Davor liegt eine SID variabler
        Länge, deshalb wird der Gerätepfad gesucht statt an fester Stelle gelesen."""
        pos = daten.find("\\Device\\".encode("utf-16-le"), 16)
        if pos < 0:
            return None
        try:
            name, _ = _lies_wstr(daten, pos)
        except (IndexError, struct.error, UnicodeDecodeError):
            return None
        if getattr(self, "_laufwerke", None) is None:
            from .blockiert import laufwerke
            self._laufwerke = laufwerke()
        from .blockiert import pfad_umwandeln
        return pfad_umwandeln(name, self._laufwerke)

    # ------------------------------------------------------------ Schreiben

    def _schreiben(self, schreiber):
        with self._lock:
            puffer, self._puffer = self._puffer, {}
            dns_neu, self._dns_neu = self._dns_neu, {}
        zeilen = []
        namen = {}
        for (minute, schluessel, ziel, port, proto), (raus, rein, verb, ip, lokal) in puffer.items():
            prog = schreiber.programm_id(schluessel, anzeigename(schluessel))
            namen[prog] = anzeigename(schluessel)
            zeilen.append((minute, prog, ziel, port, proto, ip, lokal, raus, rein, verb))
            if ziel == ip and ip not in self._ptr_bekannt:
                self._ptr_bekannt.add(ip)
                self._ptr_queue.put(ip)
        # DNS-Zuordnungen höchstens stündlich je Paar schreiben
        jetzt = time.time()
        dns_zeilen = []
        for paar, zeit in dns_neu.items():
            if jetzt - self._dns_geschrieben.get(paar, 0) > 3600:
                self._dns_geschrieben[paar] = jetzt
                dns_zeilen.append((paar[0], paar[1], int(zeit)))
        if self.melder and zeilen:
            # vor dem Schreiben prüfen, damit "neue Ziele" noch als neu erkannt werden
            neue, schreiber.neue_programme = schreiber.neue_programme, []
            try:
                self.melder.pruefen(schreiber.conn, zeilen, neue, namen)
            except Exception as fehler:  # noqa: BLE001
                print("Fehler bei Meldungen:", fehler)
        if zeilen:
            schreiber.verkehr(zeilen)
        if dns_zeilen:
            schreiber.dns(dns_zeilen)
        schreiber.commit()
        if self.bei_dns and dns_neu:
            try:
                self.bei_dns(list(dns_neu))
            except Exception as fehler:  # noqa: BLE001
                print("Fehler beim Aktualisieren der Sperren:", fehler)

    def _schreib_schleife(self):
        conn = datenbank.anlegen(self.db_pfad)
        datenbank.aufraeumen(conn, self.aufbewahrung_tage)
        schreiber = datenbank.Schreiber(conn)
        letzte_reinigung = time.time()
        while not self._stop.wait(self.intervall_s):
            try:
                self._schreiben(schreiber)
                self._eigene = eigene_adressen()  # Adressen können wechseln (VPN, WLAN)
                self._hosts_namen = hosts.zuordnungen()
                if time.time() - self._httpsys_zeit > 300:
                    self._httpsys = httpsys_ports()
                    self._httpsys_zeit = time.time()
                if time.time() - letzte_reinigung > 6 * 3600:
                    datenbank.aufraeumen(conn, self.aufbewahrung_tage)
                    letzte_reinigung = time.time()
            except Exception as fehler:  # noqa: BLE001
                print("Fehler beim Schreiben:", fehler)
        self._schreiben(schreiber)
        conn.close()

    def _ptr_schleife(self):
        conn = datenbank.verbinden(self.db_pfad)
        schreiber = datenbank.Schreiber(conn)
        while not self._stop.is_set():
            try:
                ip = self._ptr_queue.get(timeout=1)
            except queue.Empty:
                continue
            try:
                name = socket.gethostbyaddr(ip)[0]
            except OSError:
                name = ""
            schreiber.ptr(ip, name)
            schreiber.commit()
            time.sleep(0.2)  # schonend
        conn.close()

    # ------------------------------------------------------------ Steuerung

    def jetzt_schreiben(self):
        """Für den Selbsttest: Puffer sofort schreiben."""
        conn = datenbank.verbinden(self.db_pfad)
        self._schreiben(datenbank.Schreiber(conn))
        conn.close()

    def start(self):
        datenbank.anlegen(self.db_pfad).close()
        self._httpsys = httpsys_ports()
        self._httpsys_zeit = time.time()
        self._hosts_namen = hosts.zuordnungen()
        self.etw.start()
        for ziel, name in ((self._schreib_schleife, "schreiber"), (self._ptr_schleife, "ptr")):
            t = threading.Thread(target=ziel, name=name, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self):
        self.etw.stop()
        self._stop.set()
        for t in self._threads:
            t.join(timeout=10)

    def status(self):
        verloren = self.etw.status()
        return {
            "gestartet": int(self.gestartet),
            "ereignisse": self.ereignisse,
            "dns_ereignisse": self.dns_ereignisse,
            "verlorene_ereignisse": verloren[0] if verloren else None,
            "fehler": self.etw.fehler,
        }
