"""Upload eines Programms drosseln – über eine Windows-QoS-Richtlinie (ohne eigenen Treiber).

Grenzen von Windows: Gedrosselt wird nur gesendeter Verkehr (Upload), und die Richtlinie erkennt das
Programm am Dateinamen (z. B. „OneDrive.exe“) – gleichnamige Programme in anderen Ordnern sind mitbetroffen.
"""
import os
import threading
import time

from . import datenbank
from .notfall import powershell

PRAEFIX = "NetzMonitor Drossel "
MIN_KBIT, MAX_KBIT = 64, 10_000_000
# Prozesse, unter denen viele verschiedene Dienste laufen – eine Richtlinie nach Dateiname träfe alle
GEMEINSAM = {"svchost.exe", "dllhost.exe", "rundll32.exe", "taskhostw.exe", "services.exe", "lsass.exe"}

SKRIPT_ANLEGEN = r"""
$ErrorActionPreference = 'Stop'
Remove-NetQosPolicy -Name $env:NM_NAME -Confirm:$false -ErrorAction SilentlyContinue
New-NetQosPolicy -Name $env:NM_NAME -AppPathNameMatchCondition $env:NM_DATEI -NetworkProfile All `
  -ThrottleRateActionBitsPerSecond ([uint64]$env:NM_BITS) -Confirm:$false | Out-Null
"""
SKRIPT_ENTFERNEN = r"""
Remove-NetQosPolicy -Name $env:NM_NAME -Confirm:$false -ErrorAction SilentlyContinue
"""


def datei_name(schluessel):
    pfad = (schluessel or "").split("|")[0]
    if not os.path.isabs(pfad) or not pfad.lower().endswith(".exe"):
        raise ValueError("Für dieses Programm ist keine Drosselung möglich.")
    if os.path.basename(pfad).lower() in GEMEINSAM:
        raise ValueError("svchost.exe und ähnliche Windows-Sammelprozesse lassen sich nicht einzeln drosseln – "
                         "die Grenze würde für alle Windows-Dienste gelten.")
    return os.path.basename(pfad)


class Drosselung:
    def __init__(self, db_pfad, ps=powershell):
        self.db_pfad = db_pfad
        self._ps = ps
        self._lock = threading.Lock()

    def liste(self):
        conn = datenbank.verbinden(self.db_pfad)
        try:
            return [dict(r) for r in conn.execute("SELECT * FROM drosseln ORDER BY id DESC")]
        finally:
            conn.close()

    def anlegen(self, schluessel, kbit):
        datei = datei_name(schluessel)
        kbit = int(kbit)
        if not MIN_KBIT <= kbit <= MAX_KBIT:
            raise ValueError(f"Die Grenze muss zwischen {MIN_KBIT} und {MAX_KBIT} kbit/s liegen.")
        with self._lock:
            conn = datenbank.verbinden(self.db_pfad)
            try:
                alt = conn.execute("SELECT id FROM drosseln WHERE lower(datei) = lower(?)", (datei,)).fetchone()
                if alt:   # gleicher Dateiname: vorhandene Richtlinie ändern
                    drossel_id = alt[0]
                    conn.execute("UPDATE drosseln SET kbit = ?, programm = ? WHERE id = ?", (kbit, schluessel, drossel_id))
                else:
                    drossel_id = conn.execute(
                        "INSERT INTO drosseln(programm, datei, kbit, erstellt) VALUES(?,?,?,?)",
                        (schluessel, datei, kbit, int(time.time()))).lastrowid
                self._ps(SKRIPT_ANLEGEN, {"NM_NAME": f"{PRAEFIX}{drossel_id}", "NM_DATEI": datei,
                                          "NM_BITS": str(kbit * 1000)})
                conn.commit()
                return drossel_id
            finally:
                conn.close()

    def entfernen(self, drossel_id):
        with self._lock:
            self._ps(SKRIPT_ENTFERNEN, {"NM_NAME": f"{PRAEFIX}{int(drossel_id)}"})
            conn = datenbank.verbinden(self.db_pfad)
            try:
                conn.execute("DELETE FROM drosseln WHERE id = ?", (int(drossel_id),))
                conn.commit()
            finally:
                conn.close()

    def setzen_mbit(self, schluessel, mbit):
        """Upload-Grenze in ganzen Mbit/s setzen (Live-Ansicht); 0/None = Drosselung entfernen."""
        datei = datei_name(schluessel)
        mbit = int(mbit or 0)
        if mbit < 0 or mbit > MAX_KBIT // 1000:
            raise ValueError("Ungültige Grenze")
        if mbit == 0:
            alt = self.fuer_programm(schluessel)
            if alt:
                self.entfernen(alt["id"])
            return None
        return self.anlegen(schluessel, mbit * 1000) if datei else None

    def grenzen(self):
        """{dateiname klein: kbit} aller Drosselungen."""
        return {r["datei"].lower(): r["kbit"] for r in self.liste()}

    def fuer_programm(self, schluessel):
        try:
            datei = datei_name(schluessel)
        except ValueError:
            return None
        conn = datenbank.verbinden(self.db_pfad)
        try:
            r = conn.execute("SELECT * FROM drosseln WHERE lower(datei) = lower(?)", (datei,)).fetchone()
            return dict(r) if r else None
        finally:
            conn.close()
