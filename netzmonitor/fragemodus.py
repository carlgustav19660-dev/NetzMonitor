"""Frage-Modus: Ein Programm, das noch nie im Netz war, wird beim Start sofort gesperrt und erst nach
deiner Freigabe ins Netz gelassen.

Bekannt (ohne Rückfrage) sind alle Programme aus dem bisherigen Verlauf, Windows selbst, Fernzugriff und VPN
sowie alles, was du schon einmal erlaubt hast. Versionsnummern im Pfad werden beim Vergleich ignoriert,
damit ein Update (z. B. …\\app-1.0.9\\Discord.exe → …\\app-1.0.10\\…) nicht erneut fragt.

Grenze: Die Sperre entsteht wenige Millisekunden nach dem Start. Ein Programm, das sofort eine Verbindung
aufbaut, kann seine erste Verbindung noch durchbekommen. Der Windows-Standard „ausgehend erlauben“ bleibt.
"""
import os
import queue
import re
import sys
import threading
import time

from . import datenbank
from .notfall import ist_fernzugriff
from .prozesse import anzeigename, ist_windows

NEU_LADEN_S = 600


def normal(pfad):
    """Pfad zum Vergleichen: klein, Versionsnummern durch # ersetzt."""
    return re.sub(r"\d+(?:[._-]\d+)+", "#", (pfad or "").split("|")[0].lower())


class Fragemodus:
    def __init__(self, db_pfad, einstellungen, sperren=None, melder=None):
        self.db_pfad = db_pfad
        self.einstellungen = einstellungen
        self.sperren = sperren
        self.melder = melder
        self._bekannt = None
        self._geladen = 0.0
        self._lock = threading.Lock()
        self._warteschlange = queue.Queue()
        self._eigene = {normal(sys.executable), normal(os.path.join(os.path.dirname(sys.executable), "pythonw.exe"))}
        threading.Thread(target=self._arbeiten, name="fragemodus", daemon=True).start()

    def aktiv(self):
        return bool(self.einstellungen.get("fragemodus", "aktiv", False))

    def setzen(self, an):
        self.einstellungen.setzen("fragemodus", "aktiv", bool(an))
        with self._lock:
            self._bekannt = None    # beim Einschalten frisch laden
        return self.status()

    def _laden(self):
        conn = datenbank.verbinden(self.db_pfad)
        try:
            bekannt = {normal(r[0]) for r in conn.execute("SELECT schluessel FROM programme")}
            bekannt |= {normal(r[0]) for r in conn.execute("SELECT pfad FROM fragen")}
        finally:
            conn.close()
        return bekannt

    def ist_bekannt(self, pfad):
        n = normal(pfad)
        with self._lock:
            if self._bekannt is None or time.time() - self._geladen > NEU_LADEN_S:
                self._bekannt = self._laden()
                self._geladen = time.time()
            return n in self._bekannt or n in self._eigene

    def prozess_gestartet(self, pid, pfad):
        """Aus dem ETW-Rückruf – muss schnell sein; die eigentliche Arbeit macht ein eigener Thread."""
        if not pfad or not self.aktiv():
            return
        if not os.path.isabs(pfad) or not pfad.lower().endswith(".exe") or ist_windows(pfad) or ist_fernzugriff(pfad):
            return
        if self.ist_bekannt(pfad):
            return
        with self._lock:
            self._bekannt.add(normal(pfad))   # nur einmal fragen, auch bei vielen Starts
        self._warteschlange.put(pfad)

    def _arbeiten(self):
        while True:
            pfad = self._warteschlange.get()
            try:
                self._neu(pfad)
            except Exception as fehler:  # noqa: BLE001
                print("Frage-Modus:", pfad, fehler)

    def _neu(self, pfad):
        sperr_id = None
        if self.sperren:
            sperr_id = self.sperren.anlegen(pfad, "*", richtung="aus", aktion="block", herkunft="frage")
        name = anzeigename(pfad)
        conn = datenbank.verbinden(self.db_pfad)
        try:
            conn.execute("INSERT OR REPLACE INTO fragen(pfad, name, sperr_id, zeit, status) VALUES(?,?,?,?, 'offen')",
                         (pfad, name, sperr_id, int(time.time())))
            if self.melder:
                self.melder.melden(conn, "frage", "Neues Programm wartet auf Freigabe",
                                   f"{name} wurde gestartet und ist gesperrt, bis du es erlaubst.",
                                   toast_art="fragemodus", daten={"frage": {"pfad": pfad, "name": name}})
            conn.commit()
        finally:
            conn.close()

    def antworten(self, pfad, erlauben):
        conn = datenbank.verbinden(self.db_pfad)
        try:
            r = conn.execute("SELECT sperr_id, status FROM fragen WHERE pfad = ?", (pfad,)).fetchone()
        finally:
            conn.close()
        if not r:
            raise ValueError("Zu diesem Programm gibt es keine Rückfrage.")
        if erlauben and r["sperr_id"] and self.sperren:
            try:
                self.sperren.entfernen(r["sperr_id"])
            except RuntimeError as fehler:
                raise RuntimeError(f"Sperre konnte nicht entfernt werden: {fehler}") from fehler
        conn = datenbank.verbinden(self.db_pfad)
        try:
            conn.execute("UPDATE fragen SET status = ?, sperr_id = ? WHERE pfad = ?",
                         ("erlaubt" if erlauben else "gesperrt", None if erlauben else r["sperr_id"], pfad))
            conn.commit()
        finally:
            conn.close()
        return self.status()

    def status(self):
        conn = datenbank.verbinden(self.db_pfad)
        try:
            fragen = [dict(r) for r in conn.execute("SELECT * FROM fragen ORDER BY zeit DESC LIMIT 200")]
        finally:
            conn.close()
        return {"aktiv": self.aktiv(), "offen": [f for f in fragen if f["status"] == "offen"],
                "beantwortet": [f for f in fragen if f["status"] != "offen"][:30]}
