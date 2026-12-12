"""Welche anderen Programme spricht ein beobachtetes Programm an? (RPC/COM über ETW)

Steuert ein Programm z. B. Outlook fern („E-Mail senden“), legt es eine geplante Aufgabe an oder startet
einen Dienst, dann startet es dafür keinen eigenen Prozess – es schickt Windows einen RPC-Aufruf.
Microsoft-Windows-RPC meldet jeden Aufruf:
  Ereignis 5 (Client-Aufruf beginnt) im aufrufenden Prozess,
  Ereignis 6 (Server-Aufruf beginnt) im angesprochenen Prozess,
beide mit Schnittstelle (UUID), Methode (OpNum) und Endpunkt. Über den Endpunkt wird der Aufruf des
beobachteten Programms dem angesprochenen Prozess zugeordnet.

Die Aufzeichnung läuft nur während einer Beobachtung (systemweit einige tausend Ereignisse pro Sekunde).
"""
import os
import struct
import threading
import time
import uuid

from .prozesse import prozess_pfad

RPC = "6AD52B32-D609-4BE9-AE07-CE8DAE937E39"
SITZUNGSNAME = "NetzMonitor RPC"

TASKS = "86d35949-83c9-4044-b424-db363231fd0c"        # ITaskSchedulerService (MS-TSCH)
SVCCTL = "367abb81-9844-35f1-ad32-98f038001003"       # Dienststeuerung (MS-SCMR)
WMI = {"f309ad18-d86a-11d0-a075-00c04fb68820",        # IWbemLevel1Login
       "9556dc99-828c-11cf-a37e-00aa003240c7",        # IWbemServices
       "44aca674-e8fc-11d0-a07c-00c04fb68820"}        # IWbemContext
ALTE_AUFGABEN = {"378e52b0-c0a9-11cf-822d-00aa0051e40f",  # SASec
                 "1ff70682-0a51-30e8-076d-740be8cee98b"}  # ATSvc

# Methoden, die etwas verändern oder auslösen (Lesen/Abfragen wird nicht einzeln gezeigt)
AUFGABE_OPS = {1: "geplante Aufgabe angelegt/geändert", 12: "geplante Aufgabe gestartet",
               13: "geplante Aufgabe gelöscht", 14: "geplante Aufgabe umbenannt", 19: "geplante Aufgabe (de)aktiviert"}
DIENST_OPS = {1: "Dienst gesteuert (z. B. angehalten)", 2: "Dienst gelöscht", 11: "Dienst geändert",
              12: "Dienst angelegt", 19: "Dienst gestartet", 23: "Dienst geändert", 24: "Dienst angelegt",
              31: "Dienst gestartet", 37: "Dienst geändert", 44: "Dienst angelegt", 45: "Dienst angelegt"}

# Windows-Bestandteile außerhalb des Windows-Ordners (Defender, Konsole, Terminal …) – kein „Fernsteuern“
INTERN_NAMEN = {"msmpeng.exe", "nissrv.exe", "mpdefendercoreservice.exe", "securityhealthservice.exe",
                "smartscreen.exe", "openconsole.exe", "windowsterminal.exe", "conhost.exe", "runtimebroker.exe"}
MAIL_PROGRAMME = {"outlook.exe", "olk.exe", "thunderbird.exe", "hxoutlook.exe", "hxtsr.exe", "winmail.exe"}


def _wstr(d, pos):
    ende = pos
    while ende + 1 < len(d) and d[ende:ende + 2] != b"\0\0":
        ende += 2
    return d[pos:ende].decode("utf-16-le", "replace"), ende + 2


def zerlegen(daten):
    """(uuid, opnum, endpunkt) aus Ereignis 5/6."""
    u = str(uuid.UUID(bytes_le=daten[:16]))
    opnum = struct.unpack_from("<I", daten, 16)[0]
    _, pos = _wstr(daten, 24)        # NetworkAddress
    ep, _ = _wstr(daten, pos)
    return u, opnum, ep


def einordnen(u, opnum, ziel_pfad):
    """Art und Text eines Aufrufs. art: aufgabe / dienst / wmi / com / intern."""
    name = os.path.basename(ziel_pfad or "").lower()
    if u == TASKS:
        return ("aufgabe", AUFGABE_OPS[opnum]) if opnum in AUFGABE_OPS else ("intern", "Aufgabenplanung abgefragt")
    if u in ALTE_AUFGABEN:
        return "aufgabe", "Aufgabenplanung (alte Schnittstelle)"
    if u == SVCCTL:
        return ("dienst", DIENST_OPS[opnum]) if opnum in DIENST_OPS else ("intern", "Dienste abgefragt")
    if u in WMI or name == "wmiprvse.exe":
        return "wmi", "WMI (Windows-Verwaltung) genutzt"
    windows = os.path.normcase(os.environ.get("WINDIR", r"C:\Windows")) + os.sep
    if (ziel_pfad and not os.path.normcase(ziel_pfad).startswith(windows) and name not in INTERN_NAMEN
            and "windows defender" not in ziel_pfad.lower()):
        return "com", "ferngesteuert (COM/RPC)"
    return "intern", "Windows-Schnittstelle"


class RpcBeobachter:
    """Zeichnet RPC-Aufrufe der Prozesse einer Sitzung auf und ordnet sie dem angesprochenen Prozess zu."""

    def __init__(self, sitzung):
        self.s = sitzung
        self.etw = None
        self.fehler = None
        self.aufrufe = {}       # (endpunkt, uuid, opnum) → anzahl
        self.erst = {}          # (endpunkt, uuid, opnum) → erste Zeit
        self.server = {}        # endpunkt → (pid, pfad)
        self._gesucht = {}      # endpunkt → Bytes zum schnellen Suchen in Server-Ereignissen
        self._lock = threading.Lock()

    def starten(self):
        from .etw import EtwSitzung
        try:
            self.etw = EtwSitzung(SITZUNGSNAME, [(RPC, 4, 0xFFFFFFFFFFFFFFFF)], self._ereignis)
            self.etw.start()
        except Exception as fehler:  # noqa: BLE001
            self.fehler = f"Aufrufe anderer Programme werden nicht erfasst: {fehler}"
            self.etw = None

    def stoppen(self):
        if self.etw:
            try:
                self.etw.stop()
            except Exception:  # noqa: BLE001
                pass
            self.etw = None

    def _ereignis(self, data1, eid, pid, daten):
        if eid == 5:
            if pid not in self.s.prozesse or len(daten) < 28:
                return
            u, opnum, ep = zerlegen(daten)
            if not ep:
                return
            k = (ep, u, opnum)
            with self._lock:
                self.aufrufe[k] = self.aufrufe.get(k, 0) + 1
                if k not in self.erst:
                    self.erst[k] = time.time()
                    if ep not in self._gesucht and ep not in self.server:
                        self._gesucht[ep] = ep.encode("utf-16-le") + b"\0\0"
            self.s.anstoss(u, opnum)
            srv = self.server.get(ep)
            if srv:
                self._art_melden(srv, u, opnum)
        elif eid == 6 and self._gesucht:
            for ep, roh in list(self._gesucht.items()):
                if roh in daten:
                    pfad = prozess_pfad(pid) or f"PID {pid}"
                    with self._lock:
                        self.server[ep] = (pid, pfad)
                        self._gesucht.pop(ep, None)
                        bisher = [(u, op) for (e, u, op) in self.aufrufe if e == ep]
                    self.s.ziel_erkannt(pid, pfad)
                    for u, op in bisher:
                        self._art_melden((pid, pfad), u, op)

    def _art_melden(self, srv, u, opnum):
        """Hat das Programm diesen Prozess gebeten, etwas zu starten (Aufgabe/Dienst/WMI)? Dann gelten dessen
        nächste neue Prozesse als vom Programm angestoßen."""
        art, _ = einordnen(u, opnum, srv[1])
        if art in ("aufgabe", "dienst", "wmi"):
            self.s.anstoss_server(srv[0], art)

    def liste(self):
        """Zusammengefasste Aufrufe je angesprochenem Prozess und Art."""
        with self._lock:
            aufrufe = dict(self.aufrufe)
            erst = dict(self.erst)
            server = dict(self.server)
        return aufrufe_zusammenfassen(aufrufe, erst, server, set(self.s.prozesse))


def aufrufe_zusammenfassen(aufrufe, erst, server, eigene_pids):
    erg = {}
    for (ep, u, opnum), n in aufrufe.items():
        pid, pfad = server.get(ep, (None, None))
        if pid in eigene_pids:
            continue                      # Aufrufe innerhalb des eigenen Prozessbaums
        art, text = einordnen(u, opnum, pfad)
        if pfad is None:
            pfad = {"aufgabe": "Aufgabenplanung", "dienst": "Dienststeuerung"}.get(art, ep)
        k = (pfad, pid, art, text)
        e = erg.setdefault(k, {"pfad": pfad, "pid": pid, "art": art, "text": text, "anzahl": 0, "erstes": erst.get((ep, u, opnum))})
        e["anzahl"] += n
        e["erstes"] = min(e["erstes"] or 0, erst.get((ep, u, opnum)) or 0) or e["erstes"]
        e["mail"] = os.path.basename(pfad).lower() in MAIL_PROGRAMME
    return sorted(erg.values(), key=lambda e: (e["art"] == "intern", -(e["anzahl"])))
