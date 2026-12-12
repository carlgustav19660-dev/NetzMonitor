"""Einstellungen (in der Tabelle meta als JSON gespeichert)."""
import copy
import json
import threading

from . import datenbank

STANDARD = {
    # Sprache der Oberfläche: "auto" (wie Windows) oder ein Code aus i18n.SPRACHEN
    "allgemein": {"sprache": "auto"},
    # je Sperrliste: alarm = Treffer melden, sperren = als Firewall-Regel eintragen
    "listen": {},
    # je Ländercode: {"alarm": bool, "sperren": bool}
    "laender": {},
    "melden": {"neue_programme": True, "sperrlisten": True, "neue_ziele": False, "integritaet": True,
               "regeln": True, "blockiert": True, "ports": True, "menge": True, "gemerkt": True,
               "kontingent": True, "fragemodus": True},
    # Eigene Alarme: Datenmenge (raus, ohne lokales Netz) je Programm in einem Zeitfenster; gemerkte Programme/Ziele
    "alarme": {"menge_aktiv": False, "menge_mb": 100, "menge_min": 10, "menge_ausnahmen": [], "gemerkt": []},
    # Protokoll blockierter Verbindungen (Windows-Überwachungsrichtlinie); vorher = alter Zustand zum Zurücksetzen
    "blockprotokoll": {"aktiv": False, "vorher": None, "ignoriert": []},
    # Integritätsprüfung der Programmdateien; vt_schluessel = optionaler VirusTotal-API-Schlüssel
    "pruefen": {"aktiv": True, "vt_schluessel": ""},
    # Notfall-Sperre: Zustand (aktiv, bis …) und eigene Ausnahmen (Programmpfade)
    "notfall": {"ausnahmen": []},
    # Datenkontingent je Monat: gesamt_mb (0 = keins), aktion melden/sperren, netz ('' = alle Netze),
    # programme [{schluessel, name, mb, aktion}]
    "kontingent": {"aktiv": False, "gesamt_mb": 0, "aktion": "melden", "netz": "", "warn_prozent": 80,
                   "programme": []},
    # Geschwindigkeit der Internetleitung (Mbit/s) – Bereich der Drossel-Pfeile in der Live-Ansicht
    "bandbreite": {"down_mbit": 100, "up_mbit": 40},
    # Frage-Modus: neue Programme erst nach Freigabe ins Netz lassen
    "fragemodus": {"aktiv": False},
    # Profile je Netzwerk: in nicht vertrauten Netzen zusätzliche Sperren
    "netzprofile": {"aktiv": False, "vertraut": [], "freigaben": True, "erkennung": True, "eingehend": True},
}


class Einstellungen:
    def __init__(self, db_pfad):
        self.db_pfad = db_pfad
        self._lock = threading.Lock()
        conn = datenbank.verbinden(db_pfad)
        try:
            r = conn.execute("SELECT wert FROM meta WHERE schluessel='einstellungen'").fetchone()
        finally:
            conn.close()
        self._daten = copy.deepcopy(STANDARD)
        if r:
            gespeichert = json.loads(r[0])
            for k, v in gespeichert.items():
                if isinstance(v, dict) and isinstance(self._daten.get(k), dict):
                    self._daten[k].update(v)
                else:
                    self._daten[k] = v

    def alle(self):
        with self._lock:
            return copy.deepcopy(self._daten)

    def get(self, bereich, schluessel=None, standard=None):
        with self._lock:
            wert = self._daten.get(bereich, {})
            if schluessel is None:
                return copy.deepcopy(wert)
            return copy.deepcopy(wert.get(schluessel, standard))

    def setzen(self, bereich, schluessel, wert):
        self.mehrere_setzen(bereich, {schluessel: wert})

    def mehrere_setzen(self, bereich, werte):
        """Mehrere Schlüssel eines Bereichs auf einmal setzen (None = entfernen)."""
        with self._lock:
            ziel = self._daten.setdefault(bereich, {})
            for schluessel, wert in werte.items():
                if wert is None:
                    ziel.pop(schluessel, None)
                else:
                    ziel[schluessel] = copy.deepcopy(wert)
            text = json.dumps(self._daten, ensure_ascii=False)
        conn = datenbank.verbinden(self.db_pfad)
        try:
            conn.execute("INSERT OR REPLACE INTO meta(schluessel, wert) VALUES('einstellungen', ?)", (text,))
            conn.commit()
        finally:
            conn.close()
