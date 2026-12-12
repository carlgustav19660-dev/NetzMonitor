"""Prüft die digitale Signatur von Programmdateien (Authenticode, inkl. Katalogsignaturen).

Läuft gesammelt im Hintergrund über PowerShell Get-AuthenticodeSignature; Ergebnisse
werden mit Größe und Änderungszeit zwischengespeichert.
"""
import json
import os
import queue
import subprocess
import tempfile
import threading
import time

from . import datenbank

SKRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$pfade = Get-Content -LiteralPath $env:NM_DATEI -Encoding UTF8 -Raw | ConvertFrom-Json
$erg = foreach ($p in $pfade) {
  $s = Get-AuthenticodeSignature -LiteralPath $p
  $n = ''
  if ($s.SignerCertificate) { $n = $s.SignerCertificate.GetNameInfo('SimpleName', $false) }
  [pscustomobject]@{ pfad = $p; status = [string]$s.Status; signierer = $n }
}
@($erg) | ConvertTo-Json -Compress
"""

STATUS_TEXT = {"Valid": "signiert", "NotSigned": "nicht signiert", "HashMismatch": "verändert",
               "NotTrusted": "nicht vertrauenswürdig", "UnknownError": "nicht prüfbar"}


def pruefe(pfade):
    """{pfad: (status, signierer)}"""
    if not pfade:
        return {}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump(list(pfade), f)
        datei = f.name
    try:
        erg = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", SKRIPT],
                             env=dict(os.environ, NM_DATEI=datei), capture_output=True, timeout=300,
                             creationflags=subprocess.CREATE_NO_WINDOW)
        text = erg.stdout.decode("utf-8", "replace").strip()
        daten = json.loads(text) if text else []
        if isinstance(daten, dict):
            daten = [daten]
        return {d["pfad"]: (d.get("status") or "UnknownError", d.get("signierer") or "") for d in daten}
    finally:
        os.remove(datei)


def datei_pfad(schluessel):
    pfad = schluessel.split("|")[0]
    if pfad == "System":
        pfad = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "ntoskrnl.exe")
    return pfad if os.path.isabs(pfad) else None


class Signaturpruefer:
    def __init__(self, db_pfad):
        self.db_pfad = db_pfad
        self._queue = queue.Queue()
        self._in_arbeit = set()
        threading.Thread(target=self._schleife, name="signaturen", daemon=True).start()

    def ergebnisse(self, schluessel_liste):
        """{schluessel: {'status','text','signierer'}} – fehlende werden zur Prüfung vorgemerkt."""
        pfade = {s: datei_pfad(s) for s in schluessel_liste}
        conn = datenbank.verbinden(self.db_pfad)
        try:
            bekannt = {r[0]: r for r in conn.execute("SELECT pfad, groesse, mtime, status, signierer FROM signaturen")}
        finally:
            conn.close()
        erg = {}
        for s, pfad in pfade.items():
            if not pfad:
                continue
            r = bekannt.get(pfad)
            try:
                st = os.stat(pfad)
            except OSError:
                continue
            if r and r[1] == st.st_size and abs(r[2] - st.st_mtime) < 1:
                erg[s] = {"status": r[3], "text": STATUS_TEXT.get(r[3], r[3]), "signierer": r[4]}
            elif pfad not in self._in_arbeit:
                self._in_arbeit.add(pfad)
                self._queue.put(pfad)
        return erg

    def _schleife(self):
        while True:
            pfade = [self._queue.get()]
            time.sleep(1)  # weitere sammeln
            while not self._queue.empty() and len(pfade) < 200:
                pfade.append(self._queue.get())
            try:
                ergebnis = pruefe(pfade)
            except Exception:  # noqa: BLE001
                ergebnis = {}
            conn = datenbank.verbinden(self.db_pfad)
            try:
                for pfad in pfade:
                    try:
                        st = os.stat(pfad)
                    except OSError:
                        continue
                    status, signierer = ergebnis.get(pfad, ("UnknownError", ""))
                    conn.execute("INSERT OR REPLACE INTO signaturen VALUES(?,?,?,?,?,?)",
                                 (pfad, st.st_size, st.st_mtime, status, signierer, int(time.time())))
                conn.commit()
            finally:
                conn.close()
                self._in_arbeit.difference_update(pfade)
