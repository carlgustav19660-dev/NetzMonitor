"""Protokoll blockierter Verbindungen: Trefferzähler je Regel und Meldungen.

Windows schreibt blockierte Verbindungen ins Sicherheitsprotokoll (Ereignis 5157), sobald die
Überwachungsrichtlinie „Filterplattformverbindung – Fehler“ eingeschaltet ist. NetzMonitor schaltet
sie auf Wunsch ein (und beim Ausschalten auf den alten Stand zurück), liest die Ereignisse live mit
und ordnet sie über die WFP-Filter-ID der Firewall-Regel zu, die blockiert hat.
"""
import ctypes
import ctypes.wintypes as w
import os
import re
import subprocess
import threading
import time

from . import datenbank, fremdregeln

UNTERKATEGORIE = "{0CCE9226-69AE-11D9-BED3-505054503030}"   # Filterplattformverbindung
EREIGNIS_ABFRAGE = "*[System[(EventID=5157)]]"
MELDE_PAUSE_S = 24 * 3600     # gleiche Blockade (Programm, Regel, Richtung) höchstens einmal am Tag melden
MAX_MELDUNGEN_JE_STUNDE = 10
AUFBEWAHRUNG_TAGE = 30
PROTOKOLLE = {"6": "TCP", "17": "UDP", "1": "ICMP", "58": "ICMPv6"}

# ---------------------------------------------------------------- Überwachungsrichtlinie


class _GUID(ctypes.Structure):
    _fields_ = [("Data1", w.DWORD), ("Data2", w.WORD), ("Data3", w.WORD), ("Data4", ctypes.c_ubyte * 8)]


class _AUDIT_POLICY_INFORMATION(ctypes.Structure):
    _fields_ = [("AuditSubCategoryGuid", _GUID), ("AuditingInformation", w.ULONG), ("AuditCategoryGuid", _GUID)]


def _guid(text):
    g = _GUID()
    ctypes.windll.ole32.CLSIDFromString(text, ctypes.byref(g))
    return g


def richtlinie_lesen():
    """Bitmaske der Überwachung (1 = Erfolg, 2 = Fehler) oder None, wenn nicht lesbar."""
    alt = ctypes.c_bool()
    ctypes.windll.ntdll.RtlAdjustPrivilege(8, True, False, ctypes.byref(alt))  # SeSecurityPrivilege
    advapi = ctypes.windll.advapi32
    zeiger = ctypes.POINTER(_AUDIT_POLICY_INFORMATION)()
    g = _guid(UNTERKATEGORIE)
    if not advapi.AuditQuerySystemPolicy(ctypes.byref(g), 1, ctypes.byref(zeiger)):
        return None
    try:
        return zeiger.contents.AuditingInformation & 3
    finally:
        advapi.AuditFree(zeiger)


def richtlinie_setzen(erfolg, fehler):
    erg = subprocess.run(["auditpol", "/set", f"/subcategory:{UNTERKATEGORIE}",
                          f"/success:{'enable' if erfolg else 'disable'}", f"/failure:{'enable' if fehler else 'disable'}"],
                         capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    if erg.returncode != 0:
        raise RuntimeError("auditpol: " + (erg.stdout + erg.stderr).decode("cp850", "replace").strip()[:200])


# ---------------------------------------------------------------- WFP-Filter → Regelname

class Filternamen:
    def __init__(self):
        self._cache = {}
        self._engine = None
        f = ctypes.windll.fwpuclnt
        f.FwpmEngineOpen0.argtypes = [w.LPCWSTR, w.UINT, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(w.HANDLE)]
        f.FwpmFilterGetById0.argtypes = [w.HANDLE, ctypes.c_uint64, ctypes.POINTER(ctypes.c_void_p)]
        f.FwpmFreeMemory0.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        self._f = f

    def name(self, filter_id):
        if filter_id in self._cache:
            return self._cache[filter_id]
        if self._engine is None:
            h = w.HANDLE()
            if self._f.FwpmEngineOpen0(None, 10, None, None, ctypes.byref(h)) != 0:  # RPC_C_AUTHN_WINNT
                return f"Filter {filter_id}"
            self._engine = h
        p = ctypes.c_void_p()
        name = f"Filter {filter_id}"
        if self._f.FwpmFilterGetById0(self._engine, filter_id, ctypes.byref(p)) == 0 and p.value:
            # FWPM_FILTER0: GUID filterKey (16 Byte), dann displayData.name (Zeiger)
            name_zeiger = ctypes.c_void_p.from_address(p.value + 16).value
            if name_zeiger:
                name = ctypes.wstring_at(name_zeiger)
            self._f.FwpmFreeMemory0(ctypes.byref(p))
        if len(self._cache) > 5000:
            self._cache.clear()
        self._cache[filter_id] = name
        return name


# ---------------------------------------------------------------- Gerätepfade → Laufwerkspfade

def laufwerke():
    erg = {}
    puffer = ctypes.create_unicode_buffer(1024)
    for b in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        if ctypes.windll.kernel32.QueryDosDeviceW(f"{b}:", puffer, 1024):
            erg[puffer.value.lower()] = f"{b}:"
    return erg


def pfad_umwandeln(geraetepfad, zuordnung):
    if not geraetepfad or geraetepfad.lower() == "system":
        return "System"
    klein = geraetepfad.lower()
    for geraet, buchstabe in zuordnung.items():
        if klein.startswith(geraet + "\\"):
            return buchstabe + geraetepfad[len(geraet):]
    return geraetepfad


# ---------------------------------------------------------------- Ereignisse lesen

_DATEN = re.compile(r"<Data Name='(\w+)'>([^<]*)</Data>")


def ereignis_auswerten(xml, filternamen, zuordnung):
    d = dict(_DATEN.findall(xml))
    eingehend = d.get("Direction") == "%%14592"
    try:
        filter_id = int(d.get("FilterRTID") or 0)
    except ValueError:
        filter_id = 0
    return {
        "programm": pfad_umwandeln(d.get("Application", ""), zuordnung),
        "richtung": "ein" if eingehend else "aus",
        # Quelle = eigene Seite, Ziel = Gegenstelle (in beiden Richtungen)
        "ip": d.get("DestAddress", ""),
        "port": int(d.get("SourcePort" if eingehend else "DestPort") or 0),
        "proto": PROTOKOLLE.get(d.get("Protocol", ""), d.get("Protocol", "")),
        "regel": filternamen.name(filter_id) if filter_id else "?",
        "pid": int(d.get("ProcessID") or 0),
    }


class _Abo:
    """EvtSubscribe im Pull-Modus."""

    def __init__(self, kanal="Security", abfrage=EREIGNIS_ABFRAGE):
        api = ctypes.windll.wevtapi
        api.EvtSubscribe.restype = w.HANDLE
        api.EvtSubscribe.argtypes = [w.HANDLE, w.HANDLE, w.LPCWSTR, w.LPCWSTR, w.HANDLE, ctypes.c_void_p,
                                     ctypes.c_void_p, w.DWORD]
        api.EvtNext.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE), w.DWORD, w.DWORD, ctypes.POINTER(w.DWORD)]
        api.EvtRender.argtypes = [w.HANDLE, w.HANDLE, w.DWORD, w.DWORD, ctypes.c_void_p, ctypes.POINTER(w.DWORD),
                                  ctypes.POINTER(w.DWORD)]
        api.EvtClose.argtypes = [w.HANDLE]
        k32 = ctypes.windll.kernel32
        k32.CreateEventW.restype = w.HANDLE
        self.api, self.k32 = api, k32
        self.signal = k32.CreateEventW(None, True, True, None)
        self.abo = api.EvtSubscribe(None, self.signal, kanal, abfrage, None, None, None, 1)  # nur neue Ereignisse
        if not self.abo:
            raise OSError(ctypes.GetLastError(), "Sicherheitsprotokoll kann nicht gelesen werden (Adminrechte?)")
        self._puffer = ctypes.create_unicode_buffer(16384)

    def warten(self, ms):
        self.k32.WaitForSingleObject(self.signal, ms)

    def abholen(self):
        """Alle wartenden Ereignisse als XML-Texte."""
        erg = []
        handles = (w.HANDLE * 64)()
        anzahl = w.DWORD()
        while self.api.EvtNext(self.abo, 64, handles, 0, 0, ctypes.byref(anzahl)):
            for i in range(anzahl.value):
                genutzt, props = w.DWORD(), w.DWORD()
                if self.api.EvtRender(None, handles[i], 1, ctypes.sizeof(self._puffer), self._puffer,
                                      ctypes.byref(genutzt), ctypes.byref(props)):
                    erg.append(self._puffer.value)
                self.api.EvtClose(handles[i])
        self.k32.ResetEvent(self.signal)
        return erg

    def schliessen(self):
        if self.abo:
            self.api.EvtClose(self.abo)
            self.abo = None


# ---------------------------------------------------------------- Verwaltung

class Blockprotokoll:
    def __init__(self, db_pfad, einstellungen, melder):
        self.db_pfad = db_pfad
        self.einstellungen = einstellungen
        self.melder = melder
        self._lock = threading.Lock()
        self._puffer = {}          # (minute, programm, regel, art, richtung, ip, port, proto) → anzahl
        self._gemeldet = {}        # (programm, regel, richtung) → zeit
        self._meldezeiten = []
        self._regelnamen = (0, set())
        self._thread = None
        self._stop = threading.Event()
        self.fehler = None
        self.laeuft = False
        self.beobachter = None     # laufende Beobachtung (bekommt blockierte Versuche ihrer Prozesse)

    # -- Ein/Aus
    def aktiv(self):
        return bool(self.einstellungen.get("blockprotokoll", "aktiv", False))

    def einschalten(self):
        vorher = richtlinie_lesen()
        if vorher is None:
            raise RuntimeError("Überwachungsrichtlinie nicht lesbar (Adminrechte nötig).")
        if not self.aktiv():
            self.einstellungen.setzen("blockprotokoll", "vorher", vorher)
        richtlinie_setzen(bool(vorher & 1), True)
        self.einstellungen.setzen("blockprotokoll", "aktiv", True)
        self.starten()

    def ausschalten(self):
        vorher = self.einstellungen.get("blockprotokoll", "vorher")
        self._stop.set()
        if vorher is not None:
            richtlinie_setzen(bool(vorher & 1), bool(vorher & 2))
        self.einstellungen.setzen("blockprotokoll", "aktiv", False)
        self.einstellungen.setzen("blockprotokoll", "vorher", None)

    def status(self):
        return {"aktiv": self.aktiv(), "laeuft": self.laeuft, "fehler": self.fehler,
                "richtlinie": richtlinie_lesen()}

    # -- Lesen
    def starten(self, stop_global=None):
        if not self.aktiv():
            return
        if self._thread and self._thread.is_alive():
            if not self._stop.is_set():
                return              # läuft bereits
            # alter Durchlauf ist noch beim Beenden (z. B. kurz aus- und wieder eingeschaltet): abwarten
            self._thread.join(timeout=5)
            if self._thread.is_alive():
                self._stop.clear()  # hängt noch: einfach weiterlaufen lassen statt einen zweiten zu starten
                return
        self._stop = threading.Event()
        if stop_global is not None:
            self._stop_global = stop_global
        self._thread = threading.Thread(target=self._schleife, name="blockprotokoll", daemon=True)
        self._thread.start()

    def _beendet(self):
        g = getattr(self, "_stop_global", None)
        return self._stop.is_set() or (g is not None and g.is_set())

    def _schleife(self):
        try:
            # Richtlinie könnte von außen (z. B. Gruppenrichtlinie) zurückgesetzt worden sein
            stand = richtlinie_lesen()
            if stand is not None and not stand & 2:
                richtlinie_setzen(bool(stand & 1), True)
            abo = _Abo()
        except Exception as fehler:  # noqa: BLE001
            self.fehler = str(fehler)
            return
        self.fehler, self.laeuft = None, True
        filternamen = Filternamen()
        zuordnung = laufwerke()
        letztes_schreiben = time.time()
        try:
            while not self._beendet():
                abo.warten(2000)
                for xml in abo.abholen():
                    try:
                        self._verbuchen(ereignis_auswerten(xml, filternamen, zuordnung))
                    except Exception as fehler:  # noqa: BLE001
                        print("Blockprotokoll:", fehler)
                if time.time() - letztes_schreiben >= 30:
                    self.schreiben()
                    letztes_schreiben = time.time()
        finally:
            abo.schliessen()
            self.schreiben()
            self.laeuft = False

    def _art(self, regel, programm, richtung):
        if regel.startswith("NetzMonitor Liste"):
            return "liste"
        if regel.startswith("NetzMonitor"):   # eigene Sperren, Sitzungs-Attrappen
            return "netzmonitor"
        zeit, namen = self._regelnamen
        if time.time() - zeit > 60:
            namen = {fremdregeln.regel_lesen(rid, wert)["name"] for rid, wert in fremdregeln.alle_werte().items()}
            self._regelnamen = (time.time(), namen)
        if regel in namen:
            return "regel"
        if richtung == "ein" and ":\\" in programm:
            return "standard"   # eingehend ohne Freigabe (Windows-Grundeinstellung „blockieren“)
        return "system"         # Schutzregeln von Windows-Diensten u. Ä.

    def _verbuchen(self, e):
        b = self.beobachter
        if b is not None and b.gehoert(e.get("pid")):
            b.versuch(e)
        art = self._art(e["regel"], e["programm"], e["richtung"])
        schluessel = (int(time.time()) // 60, e["programm"], e["regel"], art, e["richtung"], e["ip"], e["port"], e["proto"])
        with self._lock:
            self._puffer[schluessel] = self._puffer.get(schluessel, 0) + 1
        e["art"] = art
        if art in ("regel", "standard"):
            self._vielleicht_melden(e)

    def _vielleicht_melden(self, e):
        if not self.melder or not self.einstellungen.get("melden", "blockiert", True):
            return
        if f"{e['programm']}|{e['regel']}".lower() in {x.lower() for x in
                                                       self.einstellungen.get("blockprotokoll", "ignoriert", [])}:
            return
        jetzt = time.time()
        schluessel = (e["programm"].lower(), e["regel"], e["richtung"])
        if jetzt - self._gemeldet.get(schluessel, 0) < MELDE_PAUSE_S:
            return
        self._meldezeiten = [t for t in self._meldezeiten if jetzt - t < 3600]
        if len(self._meldezeiten) >= MAX_MELDUNGEN_JE_STUNDE:
            return
        self._gemeldet[schluessel] = jetzt
        self._meldezeiten.append(jetzt)
        name = e["programm"].split("\\")[-1]
        richtung = "eingehende" if e["richtung"] == "ein" else "ausgehende"
        gegen = f"{e['ip']}" + (f" ({e['proto']}/{e['port']})" if e["port"] else "")
        if e["art"] == "regel":
            text = f"{name}: {richtung} Verbindung {'von' if e['richtung'] == 'ein' else 'zu'} {gegen} – durch Regel „{e['regel']}“."
        else:
            text = (f"{name}: {richtung} Verbindung von {gegen} – es gibt keine Freigabe "
                    "(Windows blockiert eingehende Verbindungen standardmäßig).")
        conn = datenbank.verbinden(self.db_pfad)
        try:
            self.melder.melden(conn, "blockiert", "Verbindung blockiert", text, ziel=e["ip"],
                               toast_art="blockiert", daten={"blockiert": e})
            conn.commit()
        finally:
            conn.close()

    def schreiben(self):
        with self._lock:
            puffer, self._puffer = self._puffer, {}
        if not puffer:
            return
        treffer = {}
        for (minute, _p, regel, *_r), anzahl in puffer.items():
            t = treffer.setdefault(regel, [0, 0])
            t[0] += anzahl
            t[1] = max(t[1], minute * 60 + 59)
        conn = datenbank.verbinden(self.db_pfad)
        try:
            conn.executemany("""INSERT INTO blockiert(minute, programm, regel, art, richtung, ip, port, proto, anzahl)
                VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(minute, programm, regel, richtung, ip, port, proto)
                DO UPDATE SET anzahl = anzahl + excluded.anzahl""", [(*k, v) for k, v in puffer.items()])
            conn.executemany("""INSERT INTO regel_treffer(regel, anzahl, zuletzt) VALUES(?,?,?)
                ON CONFLICT(regel) DO UPDATE SET anzahl = anzahl + excluded.anzahl,
                zuletzt = MAX(zuletzt, excluded.zuletzt)""", [(r, a, z) for r, (a, z) in treffer.items()])
            conn.execute("DELETE FROM blockiert WHERE minute < ?", (int(time.time()) // 60 - AUFBEWAHRUNG_TAGE * 1440,))
            conn.commit()
        finally:
            conn.close()

    # -- Abfragen
    def treffer(self):
        conn = datenbank.verbinden(self.db_pfad)
        try:
            return {r["regel"]: {"anzahl": r["anzahl"], "zuletzt": r["zuletzt"]}
                    for r in conn.execute("SELECT * FROM regel_treffer")}
        finally:
            conn.close()

    def letzte(self, stunden=24, anzahl=200):
        conn = datenbank.verbinden(self.db_pfad)
        try:
            return [dict(r) for r in conn.execute("""
                SELECT programm, regel, art, richtung, ip, port, proto, SUM(anzahl) AS anzahl, MAX(minute) * 60 AS zuletzt
                FROM blockiert WHERE minute >= ? GROUP BY programm, regel, art, richtung, ip, port, proto
                ORDER BY zuletzt DESC LIMIT ?""", (int(time.time()) // 60 - stunden * 60, anzahl))]
        finally:
            conn.close()

    def ignorieren(self, programm, regel):
        liste = self.einstellungen.get("blockprotokoll", "ignoriert", [])
        eintrag = f"{programm}|{regel}"
        if eintrag not in liste:
            self.einstellungen.setzen("blockprotokoll", "ignoriert", liste + [eintrag])


def zum_testen_lesen(sekunden=10):
    """Hilfe für den Admintest: Ereignisse einige Sekunden lang mitlesen."""
    abo = _Abo()
    fn, zu = Filternamen(), laufwerke()
    ende = time.time() + sekunden
    erg = []
    try:
        while time.time() < ende:
            abo.warten(500)
            erg += [ereignis_auswerten(x, fn, zu) for x in abo.abholen()]
    finally:
        abo.schliessen()
    return erg


if __name__ == "__main__":  # pragma: no cover
    print(richtlinie_lesen(), os.getpid())
