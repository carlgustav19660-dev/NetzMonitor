"""Beobachtet starten: ein Programm aus NetzMonitor heraus starten und seinen Netzverkehr mitschreiben.

Modi:
  online    – das Programm darf ins Netz, jede Verbindung und Namensauflösung wird mitgeschrieben.
  attrappe  – Netzwerk und DNS sehen für das Programm normal aus, aber die Firewall blockiert jede
              Verbindung des Programms (und seiner Kindprozesse). Jeder Versuch wird mit Ziel und
              Port protokolliert (über das Blockier-Protokoll, Ereignis 5157).

Das ist keine Sandbox: Das Programm läuft auf dem normalen PC und kann dort alles tun, was
der Benutzer darf. Gestartet wird es mit normalen Benutzerrechten (über den Explorer), auf
Wunsch mit Adminrechten.
"""
import ctypes
import ctypes.wintypes as w
import json
import os
import queue
import subprocess
import threading
import time

from . import ablauf, datenbank
from .firewall import netsh
from .prozesse import prozess_pfad

REGEL_PRAEFIX = "NetzMonitor Sitzung "
NEBEN = "neben_"        # Präfix der Art für Verkehr von Prozessen außerhalb des Prozessbaums (nur „alles mitschreiben“)
UEBER = "ueber_"        # Präfix für Verkehr von Programmen, die das beobachtete Programm angestoßen hat
ANSTOSS_S = 15          # so lange nach Aufgabe/Dienst/WMI-Aufruf gelten passende Prozessstarts als angestoßen
MAIL_PORTS = {25, 465, 587, 2525, 110, 995, 143, 993}
MAIL_NAMEN = ("smtp.", "smtp-", "imap.", "pop.", "pop3.", "mail.", "mx.", "submission.")
WERKZEUGE = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
             "regsvr32.exe", "schtasks.exe", "sc.exe", "reg.exe", "bitsadmin.exe", "certutil.exe", "wmic.exe",
             "msiexec.exe", "curl.exe", "net.exe", "netsh.exe", "vssadmin.exe", "bcdedit.exe", "taskkill.exe",
             "icacls.exe", "takeown.exe", "attrib.exe"}
ELTERN_NACHLAUF_S = 30  # so lange nach dem Ende eines Prozesses zählen seine neu gestarteten Kinder noch dazu
NACHLAUF_S = 5          # nach dem Ende des letzten Prozesses noch so lange auf Nachzügler warten
SICHERHEIT_H = 24       # Attrappe-Regeln werden spätestens dann von Windows selbst entfernt

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.CreateToolhelp32Snapshot.restype = w.HANDLE
kernel32.OpenProcess.restype = w.HANDLE


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", w.DWORD), ("cntUsage", w.DWORD), ("th32ProcessID", w.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", w.DWORD), ("cntThreads", w.DWORD),
                ("th32ParentProcessID", w.DWORD), ("pcPriClassBase", w.LONG), ("dwFlags", w.DWORD),
                ("szExeFile", w.WCHAR * 260)]


def prozessliste():
    """{pid: eltern_pid} aller laufenden Prozesse."""
    erg = {}
    h = kernel32.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
    if not h or h == w.HANDLE(-1).value:
        return erg
    try:
        e = PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(e)
        ok = kernel32.Process32FirstW(h, ctypes.byref(e))
        while ok:
            erg[e.th32ProcessID] = e.th32ParentProcessID
            ok = kernel32.Process32NextW(h, ctypes.byref(e))
    finally:
        kernel32.CloseHandle(h)
    return erg


def prozessnamen():
    """Namen (klein) aller laufenden Prozesse."""
    namen = set()
    h = kernel32.CreateToolhelp32Snapshot(0x2, 0)
    if not h or h == w.HANDLE(-1).value:
        return namen
    try:
        e = PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(e)
        ok = kernel32.Process32FirstW(h, ctypes.byref(e))
        while ok:
            namen.add(e.szExeFile.lower())
            ok = kernel32.Process32NextW(h, ctypes.byref(e))
    finally:
        kernel32.CloseHandle(h)
    return namen


def startzeit(pid):
    """Startzeit eines Prozesses (Unixzeit) oder None."""
    h = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return None
    try:
        t = [w.FILETIME() for _ in range(4)]
        if not kernel32.GetProcessTimes(h, *[ctypes.byref(x) for x in t]):
            return None
        wert = (t[0].dwHighDateTime << 32) | t[0].dwLowDateTime
        return wert / 1e7 - 11644473600
    finally:
        kernel32.CloseHandle(h)


def beenden(pid):
    h = kernel32.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
    if h:
        kernel32.TerminateProcess(h, 1)
        kernel32.CloseHandle(h)


def datei_waehlen(start_ordner=None):
    """Windows-Dialog „Datei öffnen“ für Programme. Gibt den Pfad oder None zurück."""
    class OPENFILENAMEW(ctypes.Structure):
        _fields_ = [("lStructSize", w.DWORD), ("hwndOwner", w.HWND), ("hInstance", w.HINSTANCE),
                    ("lpstrFilter", w.LPCWSTR), ("lpstrCustomFilter", w.LPWSTR), ("nMaxCustFilter", w.DWORD),
                    ("nFilterIndex", w.DWORD), ("lpstrFile", w.LPWSTR), ("nMaxFile", w.DWORD),
                    ("lpstrFileTitle", w.LPWSTR), ("nMaxFileTitle", w.DWORD), ("lpstrInitialDir", w.LPCWSTR),
                    ("lpstrTitle", w.LPCWSTR), ("Flags", w.DWORD), ("nFileOffset", w.WORD), ("nFileExtension", w.WORD),
                    ("lpstrDefExt", w.LPCWSTR), ("lCustData", w.LPARAM), ("lpfnHook", ctypes.c_void_p),
                    ("lpTemplateName", w.LPCWSTR), ("pvReserved", ctypes.c_void_p), ("dwReserved", w.DWORD),
                    ("FlagsEx", w.DWORD)]
    puffer = ctypes.create_unicode_buffer(1024)
    o = OPENFILENAMEW()
    o.lStructSize = ctypes.sizeof(o)
    o.lpstrFilter = "Programme (*.exe)\0*.exe\0Alle Dateien\0*.*\0\0"
    o.lpstrFile = ctypes.cast(puffer, w.LPWSTR)
    o.nMaxFile = 1024
    o.lpstrInitialDir = start_ordner
    o.lpstrTitle = "NetzMonitor – Programm zum Beobachten wählen"
    o.Flags = 0x00001000 | 0x00000800 | 0x00080000 | 0x00000008  # FILEMUSTEXIST|PATHMUSTEXIST|EXPLORER|NOCHANGEDIR
    if ctypes.windll.comdlg32.GetOpenFileNameW(ctypes.byref(o)):
        return puffer.value
    return None


def _prozesse_aufteilen(liste):
    """Liste aus zusammenfassung()["prozesse"] → (baum, fremde, angestossen) als {pid: {...}}."""
    baum, fremde, angestossen = {}, {}, {}
    for p in liste or []:
        e = {x: p.get(x) for x in ("pfad", "eltern", "start", "ende")}
        if p.get("angestossen"):
            angestossen[p["pid"]] = {**e, "wie": p["angestossen"]}
        else:
            (fremde if p.get("fremd") else baum)[p["pid"]] = e
    return baum, fremde, angestossen


def _grund(art):
    for praefix in (NEBEN, UEBER):
        if art.startswith(praefix):
            return art[len(praefix):]
    return art


class Sitzung:
    """Eine laufende Beobachtung. Rückrufe kommen aus den ETW-/Ereignis-Threads und müssen schnell sein."""

    def __init__(self, sid, pfad, argumente, modus, admin, ort="pc"):
        self.id, self.pfad, self.argumente, self.modus, self.admin = sid, pfad, argumente, modus, admin
        self.ort = ort                  # pc / sandbox
        self.lauf = None                # sandbox.Lauf bei ort == "sandbox"
        self.start = time.time()
        self.ende = None
        self.status = "startet"
        self.fehler = None
        self.pids = set()               # aktuell laufende beobachtete Prozesse
        self.prozesse = {}              # pid → {pfad, eltern, start, ende} – alle, auch beendete (Ereignisse kommen verzögert)
        self.daten = {}                 # (art, prozess, ziel, ip, port, proto) → [raus, rein, anzahl, erstes, letztes, lokal]
        self.gesperrte_pfade = set()
        self.hinweis = None
        self.block_temporaer = False
        self.alles = False              # in der Sandbox: auch Verkehr fremder Prozesse mitschreiben (als „nebenbei“)
        self.fremde = {}                # pid → {pfad, eltern, start, ende} – während der Sitzung gestartet, nicht im Baum
        self.wurzel = None
        self.wurzel_pfad = os.path.normcase(pfad or "")
        self.neu = queue.Queue()        # per ETW gemeldete neue Prozesse im Baum (zum Sperren im Attrappe-Modus)
        self.eigene_pid = os.getpid()
        self.angestossen = {}           # pid → {pfad, eltern, start, ende, wie} – vom Programm angesprochen/angestoßen
        self.rpc = None                 # rpcwatch.RpcBeobachter (nur live)
        self.aufrufe_fest = []          # gespeicherte bzw. aus der Sandbox übernommene Aufrufe
        self._anstoss = {}              # aufgabe / dienst / wmi → Zeit des letzten Aufrufs
        self._anstoss_server = {}       # pid des angesprochenen Dienstes → (art, zeit)
        self._pfad_cache = {}
        self._lock = threading.Lock()
        self.ende_lock = threading.Lock()

    def gehoert(self, pid):
        """Soll Verkehr dieses Prozesses mitgeschrieben werden?"""
        return (pid in self.prozesse or pid in self.angestossen
                or (self.alles and pid is not None and pid != self.eigene_pid))

    # -- andere Programme (RPC/COM, siehe rpcwatch.py)
    def anstoss(self, u, opnum):
        """RPC-Aufruf des Programms: merken, wenn er Aufgabe/Dienst/WMI betrifft (für folgende Prozessstarts)."""
        from . import rpcwatch as rw
        if u == rw.TASKS and opnum in rw.AUFGABE_OPS or u in rw.ALTE_AUFGABEN:
            self._anstoss["aufgabe"] = time.time()
        elif u == rw.SVCCTL and opnum in rw.DIENST_OPS:
            self._anstoss["dienst"] = time.time()
        elif u in rw.WMI:
            self._anstoss["wmi"] = time.time()

    def anstoss_server(self, pid, art):
        self._anstoss_server[pid] = (art, time.time())

    def ziel_erkannt(self, pid, pfad):
        """Das Programm hat per RPC/COM diesen Prozess angesprochen."""
        from . import rpcwatch as rw
        if pid in self.prozesse or pid in self.angestossen:
            return
        art, _ = rw.einordnen("", 0, pfad)
        if art in ("com", "wmi"):
            self._angestossen(pid, None, pfad, "per COM ferngesteuert" if art == "com" else "über WMI angesprochen")

    def _angestossen(self, pid, eltern, pfad, wie):
        with self._lock:
            if pid in self.prozesse or pid in self.angestossen:
                return
            self.angestossen[pid] = {"pfad": pfad or prozess_pfad(pid) or "?", "eltern": eltern,
                                     "start": startzeit(pid) or time.time(), "ende": None, "wie": wie}
            self.fremde.pop(pid, None)

    def _anstoss_pruefen(self, pid, eltern, bild):
        """Startet Windows kurz nach einem Aufgaben-/Dienst-/WMI-Aufruf des Programms einen Prozess, gilt er
        als angestoßen. Ebenso Kinder angestoßener Programme."""
        jetzt = time.time()
        if eltern in self.angestossen:
            self._angestossen(pid, eltern, bild, "von " + os.path.basename(self.angestossen[eltern]["pfad"]) + " gestartet")
            return True
        wie = None
        a = self._anstoss_server.get(eltern)
        if a and jetzt - a[1] < ANSTOSS_S:
            # genau der Dienst, den das Programm gerade angesprochen hat, startet etwas
            wie = {"aufgabe": "über geplante Aufgabe gestartet", "dienst": "als Dienst gestartet",
                   "wmi": "über WMI gestartet"}[a[0]]
        elif (jetzt - self._anstoss.get("wmi", 0) < ANSTOSS_S
              and os.path.basename(prozess_pfad(eltern) or "").lower() == "wmiprvse.exe"):
            wie = "über WMI gestartet"      # WMI startet Prozesse aus einem eigenen Hostprozess heraus
        if not wie:
            return False
        self._angestossen(pid, eltern, bild, wie)
        return True

    def aufrufe(self):
        return self.rpc.liste() if self.rpc else list(self.aufrufe_fest)

    def aufnehmen(self, pid, eltern, pfad=None):
        """Prozess in den Baum aufnehmen. Gibt True zurück, wenn er neu ist."""
        pfad = prozess_pfad(pid) or pfad or "?"
        with self._lock:
            if pid in self.prozesse:
                return False
            self.prozesse[pid] = {"pfad": pfad, "eltern": eltern, "start": startzeit(pid) or time.time(), "ende": None}
            self.fremde.pop(pid, None)
            self.pids.add(pid)
        return True

    def prozess_gestartet(self, pid, eltern, bild=None):
        """ETW-Rückruf bei jedem Prozessstart auf dem System (muss schnell sein). bild: Pfad aus dem Ereignis."""
        if pid in self.prozesse or self.status not in ("startet", "laeuft"):
            return
        e = self.prozesse.get(eltern)
        im_baum = e is not None and (e.get("ende") is None or time.time() - e["ende"] < ELTERN_NACHLAUF_S)
        if not im_baum and self.wurzel is None:
            pfad = bild or prozess_pfad(pid) or ""
            if os.path.normcase(pfad) == self.wurzel_pfad:
                if self.aufnehmen(pid, None, pfad):
                    self.wurzel = pid
                    self.neu.put(pid)
                return
        if im_baum:
            if self.aufnehmen(pid, eltern, bild):
                self.neu.put(pid)
        elif self._anstoss_pruefen(pid, eltern, bild):
            pass
        elif self.alles and pid != self.eigene_pid:
            with self._lock:
                self.fremde.setdefault(pid, {"pfad": bild or prozess_pfad(pid) or "?", "eltern": eltern,
                                             "start": time.time(), "ende": None})

    def _fremd_pfad(self, pid):
        f = self.fremde.get(pid)
        if f:
            return f["pfad"]
        p = self._pfad_cache.get(pid)
        if p is None:
            p = self._pfad_cache[pid] = prozess_pfad(pid) or f"PID {pid}"
        return p

    # -- Rückrufe
    def _buchen(self, art, pid, ziel, ip, port, proto, raus=0, rein=0, anzahl=1, lokal=False):
        p = self.prozesse.get(pid)
        if p is not None:
            if p.get("pfad") in (None, "?"):
                p["pfad"] = prozess_pfad(pid) or "?"
            prozess = p.get("pfad") or str(pid)
        elif pid in self.angestossen:
            art, prozess = UEBER + art, self.angestossen[pid]["pfad"]
        else:
            art, prozess = NEBEN + art, self._fremd_pfad(pid)
        k = (art, prozess, ziel or ip, ip, port, proto)
        jetzt = time.time()
        with self._lock:
            e = self.daten.get(k)
            if e is None:
                e = self.daten[k] = [0, 0, 0, jetzt, jetzt, int(bool(lokal))]
            e[0] += raus
            e[1] += rein
            e[2] += anzahl
            e[4] = jetzt

    def verkehr(self, pid, ip, ziel, port, proto, richtung, groesse, lokal):
        self._buchen("verbindung", pid, ziel, ip, port, proto,
                     raus=groesse if richtung == "raus" else 0, rein=groesse if richtung == "rein" else 0,
                     anzahl=1 if richtung not in ("raus", "rein") else 0, lokal=lokal)

    def dns(self, pid, name, ips, status):
        self._buchen("dns", pid, name, ",".join(ips[:5]), 0, "DNS" if status == 0 else f"DNS-Fehler {status}")

    def versuch(self, e):
        self._buchen("versuch", e.get("pid"), None, e["ip"], e["port"], e["proto"])

    # -- Ausgabe
    def zusammenfassung(self, listen=None, geo=None):
        with self._lock:
            daten = [{"art": k[0], "prozess": k[1], "ziel": k[2], "ip": k[3], "port": k[4], "proto": k[5],
                      "raus": v[0], "rein": v[1], "anzahl": v[2], "erstes": v[3], "letztes": v[4], "lokal": v[5]}
                     for k, v in self.daten.items()]
            prozesse = [{"pid": pid, **p} for pid, p in self.prozesse.items()]
            prozesse += [{"pid": pid, **p, "fremd": True} for pid, p in self.fremde.items()]
            prozesse += [{"pid": pid, **{k: v for k, v in p.items() if k != "wie"}, "angestossen": p["wie"]}
                         for pid, p in self.angestossen.items()]
        aufrufe = self.aufrufe()
        for p in prozesse:
            p["werkzeug"] = (os.path.basename(p.get("pfad") or "").lower() in WERKZEUGE and not p.get("fremd")
                             and p["pid"] != self.wurzel and p.get("eltern") is not None)
        grund = lambda d: _grund(d["art"])  # noqa: E731
        laender = geo.laender({d["ip"] for d in daten if grund(d) != "dns" and d["ip"]}) if geo else {}
        namen_je_ip = {}
        for d in sorted(daten, key=lambda d: d["art"] != grund(d)):   # eigene Auflösungen zuerst
            if grund(d) == "dns":
                for ip in d["ip"].split(","):
                    if ip:
                        namen_je_ip.setdefault(ip, d["ziel"])
        for d in daten:
            if grund(d) == "versuch" and d["ziel"] == d["ip"] and d["ip"] in namen_je_ip:
                d["ziel"] = namen_je_ip[d["ip"]]   # blockierte Versuche mit dem aufgelösten Namen versehen
            if grund(d) != "dns" and d["ip"]:
                d["listen"] = [listen.name(x) for x in listen.treffer(d["ip"])] if listen else []
                d["land"] = laender.get(d["ip"])
            d["mail"] = (d["port"] in MAIL_PORTS) if grund(d) != "dns" else d["ziel"].startswith(MAIL_NAMEN)
        eigen = [d for d in daten if d["art"] == grund(d)]
        neben = [d for d in daten if d["art"].startswith(NEBEN)]
        ueber = [d for d in daten if d["art"].startswith(UEBER)]
        ziele = {d["ziel"] for d in eigen if d["art"] != "dns" and not d["lokal"]}
        return {
            "id": self.id, "pfad": self.pfad, "argumente": self.argumente, "modus": self.modus, "admin": self.admin,
            "ort": self.ort,
            "start": self.start, "ende": self.ende, "status": self.status, "fehler": self.fehler, "hinweis": self.hinweis,
            "prozesse": prozesse, "daten": daten, "aufrufe": aufrufe,
            "alles": self.alles,
            "summe": {"ziele": len(ziele), "dns": sum(1 for d in eigen if d["art"] == "dns"),
                      "versuche": sum(d["anzahl"] for d in eigen if d["art"] == "versuch"),
                      "raus": sum(d["raus"] for d in eigen), "rein": sum(d["rein"] for d in eigen),
                      "gelistet": sum(1 for d in eigen if d.get("listen")),
                      "nebenbei": len({d["ziel"] for d in neben if not d["lokal"]}),
                      "nebenbei_gelistet": sum(1 for d in neben if d.get("listen")),
                      "angestossen": len({a["pfad"] for a in aufrufe if a["art"] != "intern"} |
                                         {p["pfad"] for p in prozesse if p.get("angestossen")}),
                      "ueber_ziele": len({d["ziel"] for d in ueber if grund(d) != "dns" and not d["lokal"]}),
                      "ueber_gelistet": sum(1 for d in ueber if d.get("listen")),
                      "mail": any(d["mail"] for d in eigen + ueber) or any(a.get("mail") for a in aufrufe),
                      "werkzeuge": sorted({os.path.basename(p["pfad"]) for p in prozesse if p.get("werkzeug")})},
        }


class Beobachtung:
    def __init__(self, db_pfad, sammler, block, listen=None, geo=None, waechter=None, daten_ordner=None,
                 sicherheitsaufgabe=True, programm_sperren=True, alles=False):
        self.db_pfad = db_pfad
        self.programm_sperren = programm_sperren   # Attrappe: Firewall-Regel je Programm (in der Sandbox sperrt der Wächter alles)
        self.alles = alles                         # Sandbox: Verkehr aller Prozesse mitschreiben
        self.sammler = sammler
        self.block = block
        self.listen = listen
        self.geo = geo
        self.waechter = waechter
        self.daten_ordner = daten_ordner or os.path.dirname(db_pfad)
        self.sicherheitsaufgabe = sicherheitsaufgabe   # in der Sandbox nicht nötig
        self.sandbox_ordner = os.path.join(self.daten_ordner, "sandbox")
        self.aktiv = None
        self._lock = threading.Lock()
        self._aufraeumen()

    # -- Start
    def starten(self, pfad, argumente="", modus="online", admin=False, sandbox=False):
        pfad = os.path.normpath(str(pfad or "").strip().strip('"'))
        if not os.path.isfile(pfad) or not pfad.lower().endswith((".exe", ".com", ".bat", ".cmd")):
            raise ValueError("Bitte eine vorhandene Programmdatei (.exe) angeben.")
        if modus not in (("online", "attrappe", "offline") if sandbox else ("online", "attrappe")):
            raise ValueError("Ungültiger Modus")
        if sandbox:
            from . import sandbox as sb
            z = sb.zustand()
            if not z["verfuegbar"]:
                z = sb.zustand(neu=True)          # evtl. inzwischen eingeschaltet
            if not z["verfuegbar"]:
                raise ValueError(z["hinweis"])
            if sb.laeuft_schon(prozessnamen()):
                raise ValueError("Es ist schon eine Windows Sandbox offen – Windows erlaubt nur eine. Bitte erst schließen.")
            admin = False
        with self._lock:
            if self.aktiv and self.aktiv.status in ("startet", "laeuft"):
                raise ValueError("Es läuft schon eine Beobachtung – bitte erst beenden.")
            ort = "sandbox" if sandbox else "pc"
            conn = datenbank.verbinden(self.db_pfad)
            try:
                cur = conn.execute("INSERT INTO sitzungen(start, pfad, argumente, modus, admin, status, ort) VALUES(?,?,?,?,?,?,?)",
                                   (int(time.time()), pfad, argumente or "", modus, int(bool(admin)), "startet", ort))
                conn.commit()
                sid = cur.lastrowid
            finally:
                conn.close()
            s = Sitzung(sid, pfad, argumente or "", modus, bool(admin), ort)
            s.alles = self.alles
            self.aktiv = s
        if sandbox:
            try:
                self._sandbox_starten(s)
            except Exception as fehler:
                s.fehler = str(fehler)
                self._abschliessen(s, "fehler")
                raise
            return sid
        try:
            if modus == "attrappe":
                if self.block and not self.block.aktiv():
                    self.block.einschalten()
                    s.block_temporaer = True
                self._sperren(s, pfad)
                if self.sicherheitsaufgabe:
                    ablauf.aufgabe_anlegen(f"Sitzung {sid}", "netsh.exe",
                                           f'advfirewall firewall delete rule name="{REGEL_PRAEFIX}{sid}"',
                                           time.time() + SICHERHEIT_H * 3600)
            self._anmelden(s)
            vorher = set(prozessliste())
            self._programm_starten(s)
            root = self._wurzel_finden(s, vorher)
            if not root:
                raise RuntimeError("Das Programm wurde nicht gefunden – es hat sich evtl. sofort wieder beendet "
                                   "oder an eine schon laufende Instanz übergeben.")
            s.status = "laeuft"
            threading.Thread(target=self._verfolgen, args=(s,), name="beobachtung", daemon=True).start()
        except Exception as fehler:
            s.fehler = str(fehler)
            self._abschliessen(s, "fehler")
            raise
        return sid

    def _sperren(self, s, pfad):
        if not self.programm_sperren or pfad.lower() in s.gesperrte_pfade:
            return
        s.gesperrte_pfade.add(pfad.lower())
        for richtung in ("out", "in"):
            netsh("add", "rule", f"name={REGEL_PRAEFIX}{s.id}", f"dir={richtung}", "action=block", "enable=yes",
                  f"program={pfad}", f"description=NetzMonitor: Attrappe für Beobachtung {s.id}")

    def _anmelden(self, s):
        if self.sammler:
            # Aufrufe anderer Programme (COM/RPC) nur mitschreiben, solange beobachtet wird
            from .rpcwatch import RpcBeobachter
            s.rpc = RpcBeobachter(s)
            s.rpc.starten()
            if s.rpc.fehler:
                s.hinweis = s.rpc.fehler
                s.rpc = None
            self.sammler.beobachter = s
        if self.block:
            self.block.beobachter = s

    def _programm_starten(self, s):
        if s.admin:
            subprocess.Popen(f'"{s.pfad}" {s.argumente}'.strip(), cwd=os.path.dirname(s.pfad))
            return
        # Mit normalen Benutzerrechten: über den (nicht erhöhten) Explorer und eine Verknüpfung
        from .tray import ist_admin, verknuepfung_schreiben
        if not ist_admin():
            subprocess.Popen(f'"{s.pfad}" {s.argumente}'.strip(), cwd=os.path.dirname(s.pfad))
            return
        lnk = os.path.join(os.environ.get("LOCALAPPDATA") or self.daten_ordner, "NetzMonitor", "beobachten.lnk")
        if not verknuepfung_schreiben(lnk, s.pfad, s.argumente):
            raise RuntimeError("Verknüpfung zum Starten konnte nicht angelegt werden.")
        subprocess.Popen(["explorer.exe", lnk], creationflags=subprocess.CREATE_NO_WINDOW)

    def _wurzel_finden(self, s, vorher, warten_s=20):
        """Wartet auf den gestarteten Prozess – per ETW-Startmeldung (auch wenn er sich sofort wieder
        beendet) oder ersatzweise durch Nachschauen in der Prozessliste."""
        ende = time.time() + warten_s
        while time.time() < ende:
            if s.wurzel is not None:
                return s.wurzel
            for pid in set(prozessliste()) - vorher:
                if os.path.normcase(prozess_pfad(pid) or "") == s.wurzel_pfad:
                    if s.wurzel is None:
                        self._aufnehmen(s, pid, None)
                        s.wurzel = pid
                    return s.wurzel
            time.sleep(0.05)
        return None

    def _aufnehmen(self, s, pid, eltern):
        if s.aufnehmen(pid, eltern):
            self._nach_aufnahme(s, pid)

    def _nach_aufnahme(self, s, pid):
        pfad = (s.prozesse.get(pid) or {}).get("pfad") or ""
        if s.modus == "attrappe" and os.path.isfile(pfad):
            try:
                self._sperren(s, pfad)
            except RuntimeError as fehler:
                print("Beobachtung: Kindprozess nicht gesperrt:", fehler)

    def _verfolgen(self, s):
        leer_seit = None
        letztes_speichern = time.time()
        while s.status == "laeuft":
            liste = prozessliste()
            for pid, eltern in liste.items():
                if pid not in s.prozesse and eltern in s.pids:
                    st = startzeit(pid)
                    if st is None or st >= s.start - 1:   # Schutz gegen wiederverwendete Prozess-IDs
                        self._aufnehmen(s, pid, eltern)
            for pid in list(s.pids):
                if pid not in liste:
                    s.pids.discard(pid)
                    s.prozesse[pid]["ende"] = time.time()
            for pid, f in list(s.fremde.items()):
                if f["ende"] is None and pid not in liste:
                    f["ende"] = time.time()
            if not s.pids:
                leer_seit = leer_seit or time.time()
                if time.time() - leer_seit > NACHLAUF_S:
                    self._abschliessen(s, "beendet")
                    return
            else:
                leer_seit = None
            if time.time() - letztes_speichern > 30:
                self._speichern(s)
                letztes_speichern = time.time()
            # bis zur nächsten Runde: per ETW gemeldete neue Prozesse sofort behandeln (Attrappe: sperren)
            bis = time.time() + 0.5
            while (rest := bis - time.time()) > 0:
                try:
                    self._nach_aufnahme(s, s.neu.get(timeout=rest))
                except queue.Empty:
                    break

    # -- Windows Sandbox
    def _sandbox_starten(self, s):
        from . import sandbox as sb
        sb.alte_laeufe_entfernen(self.sandbox_ordner)
        s.lauf = sb.Lauf(s, self.sandbox_ordner)
        info = s.lauf.vorbereiten()
        if not info["ganzer_ordner"] and info["programm_ordner"]:
            s.hinweis = ("Nur die Exe wurde in die Sandbox kopiert (der Programmordner ist ein allgemeiner oder sehr "
                         "großer Ordner). Braucht das Programm weitere Dateien daneben, startet es evtl. nicht.")
        s.lauf.starten()
        threading.Thread(target=self._sandbox_verfolgen, args=(s,), name="beobachtung-sandbox", daemon=True).start()

    def _sandbox_uebernehmen(self, s, st):
        prozesse, fremde, angestossen = _prozesse_aufteilen(st.get("prozesse"))
        daten = {(d["art"], d["prozess"], d["ziel"], d["ip"], d["port"], d["proto"]):
                 [d["raus"], d["rein"], d["anzahl"], d["erstes"], d["letztes"], d["lokal"]] for d in st.get("daten") or []}
        with s._lock:
            s.prozesse, s.fremde, s.angestossen, s.daten = prozesse, fremde, angestossen, daten
            s.aufrufe_fest = st.get("aufrufe") or []
            s.alles = bool(st.get("alles"))
        s.pids = {pid for pid, p in prozesse.items() if not p.get("ende")}

    def _sandbox_verfolgen(self, s):
        from . import sandbox as sb
        letztes_speichern = time.time()
        while s.status in ("startet", "laeuft"):
            time.sleep(1)
            st = s.lauf.stand()
            if st:
                if st.get("daten") is not None:
                    self._sandbox_uebernehmen(s, st)
                if st.get("fertig"):
                    s.fehler = st.get("fehler") or s.fehler
                    self._abschliessen(s, st.get("status") if st.get("status") in ("beendet", "gestoppt") else "fehler")
                    return
                if st.get("phase") == "laeuft" and s.status == "startet":
                    s.status = "laeuft"
            if s.lauf.letzter_stand:
                alter = s.lauf.herzschlag_alter()
                if alter is not None and alter > sb.HERZSCHLAG_S:
                    s.fehler = "Die Sandbox wurde geschlossen, bevor die Beobachtung fertig war."
                    self._abschliessen(s, "abgebrochen")
                    return
            elif time.time() - s.lauf.gestartet > sb.START_WARTEN_S:
                s.fehler = ("Der Wächter in der Sandbox hat sich nicht gemeldet. Ist die Sandbox gestartet? "
                            + (s.lauf.log_ende() or ""))
                self._abschliessen(s, "fehler")
                return
            if time.time() - letztes_speichern > 30:
                self._speichern(s)
                letztes_speichern = time.time()

    def sandbox_schliessen(self):
        """Fährt die Sandbox der laufenden Beobachtung herunter (Programm wird beendet)."""
        s = self.aktiv
        if not s or s.ort != "sandbox" or not s.lauf:
            raise ValueError("Keine Sandbox-Beobachtung.")
        s.lauf.stopp_anfordern(True, schliessen=True)
        threading.Thread(target=self._sandbox_zu_pruefen, daemon=True, name="Sandbox schließen").start()

    @staticmethod
    def _sandbox_zu_pruefen(warten=40):
        """Fährt der Wächter die Sandbox nicht herunter (hängt o. Ä.), wird das Sandbox-Fenster beendet.
        Es kann immer nur eine Sandbox offen sein – das ist die dieser Beobachtung."""
        from . import sandbox
        ende = time.time() + warten
        while time.time() < ende:
            if not sandbox.laeuft_schon(prozessnamen()):
                return
            time.sleep(2)
        subprocess.run(["taskkill", "/f", "/im", "WindowsSandboxRemoteSession.exe", "/im", "WindowsSandboxClient.exe"],
                       capture_output=True, creationflags=0x08000000)

    # -- Ende
    def stoppen(self, programm_beenden=False):
        s = self.aktiv
        if not s or s.status not in ("startet", "laeuft"):
            raise ValueError("Es läuft keine Beobachtung.")
        if s.ort == "sandbox":
            if s.status == "startet" or not s.lauf:
                s.fehler = "Vor dem Start abgebrochen – bitte das Sandbox-Fenster selbst schließen."
                self._abschliessen(s, "gestoppt")
                return
            s.lauf.stopp_anfordern(programm_beenden)
            ende = time.time() + 15
            while s.status in ("startet", "laeuft") and time.time() < ende:
                time.sleep(0.3)
            if s.status in ("startet", "laeuft"):
                self._abschliessen(s, "gestoppt")
            return
        if programm_beenden:
            for pid in list(s.pids):
                beenden(pid)
        self._abschliessen(s, "gestoppt")

    def _abschliessen(self, s, status):
        with s.ende_lock:
            if s.status in ("beendet", "gestoppt", "fehler"):
                return
            s.status = status
            s.ende = time.time()
        if self.sammler and getattr(self.sammler, "beobachter", None) is s:
            self.sammler.beobachter = None
        if self.block and getattr(self.block, "beobachter", None) is s:
            time.sleep(5)        # Sicherheitsprotokoll liefert verzögert: letzte Ereignisse noch mitnehmen
            self.block.beobachter = None
        if s.rpc:
            rpc, s.rpc = s.rpc, None
            s.aufrufe_fest = rpc.liste()
            rpc.stoppen()
        if s.modus == "attrappe" and s.ort == "pc":
            try:
                netsh("delete", "rule", f"name={REGEL_PRAEFIX}{s.id}")
            except RuntimeError:
                pass
            ablauf.aufgabe_loeschen(f"Sitzung {s.id}")
            if s.block_temporaer and self.block:
                try:
                    self.block.ausschalten()
                except Exception as fehler:  # noqa: BLE001
                    print("Beobachtung: Blockier-Protokoll nicht zurückgesetzt:", fehler)
        self._speichern(s)

    def _speichern(self, s):
        z = s.zusammenfassung()
        conn = datenbank.verbinden(self.db_pfad)
        try:
            conn.execute("UPDATE sitzungen SET ende = ?, status = ?, fehler = ?, prozesse = ?, aufrufe = ? WHERE id = ?",
                         (int(s.ende) if s.ende else None, s.status, s.fehler,
                          json.dumps(z["prozesse"], ensure_ascii=False), json.dumps(z["aufrufe"], ensure_ascii=False), s.id))
            conn.execute("DELETE FROM sitzung_daten WHERE sitzung = ?", (s.id,))
            conn.executemany("""INSERT INTO sitzung_daten(sitzung, art, prozess, ziel, ip, port, proto, raus, rein,
                anzahl, erstes, letztes, lokal) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                [(s.id, d["art"], d["prozess"], d["ziel"], d["ip"], d["port"], d["proto"], d["raus"], d["rein"],
                  d["anzahl"], int(d["erstes"]), int(d["letztes"]), d["lokal"]) for d in z["daten"]])
            conn.commit()
        finally:
            conn.close()

    def _aufraeumen(self):
        """Nach einem Absturz: übrig gebliebene Attrappe-Regeln und offene Sitzungen bereinigen."""
        conn = datenbank.verbinden(self.db_pfad)
        try:
            offen = [r[0] for r in conn.execute(
                "SELECT id FROM sitzungen WHERE status IN ('startet', 'laeuft') AND modus = 'attrappe' AND ort = 'pc'")]
            conn.execute("UPDATE sitzungen SET status = 'abgebrochen' WHERE status IN ('startet', 'laeuft')")
            conn.commit()
        finally:
            conn.close()
        for sid in offen:
            try:
                netsh("delete", "rule", f"name={REGEL_PRAEFIX}{sid}")
            except RuntimeError:
                pass
            ablauf.aufgabe_loeschen(f"Sitzung {sid}")

    # -- Abfragen
    def bericht(self, sid=None):
        s = self.aktiv
        if s and (sid is None or sid == s.id):
            return s.zusammenfassung(self.listen, self.geo)
        if sid is None:
            return None
        conn = datenbank.verbinden(self.db_pfad)
        try:
            k = conn.execute("SELECT * FROM sitzungen WHERE id = ?", (sid,)).fetchone()
            if not k:
                raise ValueError("Sitzung nicht gefunden")
            daten = [dict(r) for r in conn.execute("SELECT * FROM sitzung_daten WHERE sitzung = ?", (sid,))]
        finally:
            conn.close()
        alt = Sitzung(k["id"], k["pfad"], k["argumente"], k["modus"], bool(k["admin"]), k["ort"])
        alt.start, alt.ende, alt.status, alt.fehler = k["start"], k["ende"], k["status"], k["fehler"]
        alt.prozesse, alt.fremde, alt.angestossen = _prozesse_aufteilen(json.loads(k["prozesse"] or "[]"))
        alt.aufrufe_fest = json.loads(k["aufrufe"] or "[]")
        alt.alles = k["ort"] == "sandbox"
        for d in daten:
            alt.daten[(d["art"], d["prozess"], d["ziel"], d["ip"], d["port"], d["proto"])] = [
                d["raus"], d["rein"], d["anzahl"], d["erstes"], d["letztes"], d["lokal"]]
        return alt.zusammenfassung(self.listen, self.geo)

    def liste(self):
        conn = datenbank.verbinden(self.db_pfad)
        try:
            return [dict(r) for r in conn.execute(
                """SELECT s.id, s.start, s.ende, s.pfad, s.modus, s.status, s.ort,
                          (SELECT COUNT(DISTINCT ziel) FROM sitzung_daten d WHERE d.sitzung = s.id AND d.art IN ('verbindung', 'versuch') AND d.lokal = 0) AS ziele,
                          (SELECT COALESCE(SUM(anzahl), 0) FROM sitzung_daten d WHERE d.sitzung = s.id AND d.art = 'versuch') AS versuche
                   FROM sitzungen s ORDER BY s.id DESC LIMIT 50""")]
        finally:
            conn.close()

    def loeschen(self, sid):
        if self.aktiv and self.aktiv.id == sid and self.aktiv.status in ("startet", "laeuft"):
            raise ValueError("Laufende Beobachtung kann nicht gelöscht werden.")
        conn = datenbank.verbinden(self.db_pfad)
        try:
            conn.execute("DELETE FROM sitzung_daten WHERE sitzung = ?", (sid,))
            conn.execute("DELETE FROM sitzungen WHERE id = ?", (sid,))
            conn.commit()
        finally:
            conn.close()
        if self.aktiv and self.aktiv.id == sid:
            self.aktiv = None
