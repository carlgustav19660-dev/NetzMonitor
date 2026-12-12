"""Regelwächter: meldet, wenn andere Programme Firewall-Regeln anlegen, ändern oder löschen.

Alle 15 Sekunden wird der Stand der Regeln (Registry) mit dem zuletzt gesehenen verglichen.
Jede Änderung wird mit altem und neuem Wert gespeichert und lässt sich rückgängig machen.
Eigene Änderungen von NetzMonitor (Regeln „NetzMonitor …“ und Aktionen in der Oberfläche) werden
nicht gemeldet.
"""
import threading
import time

from . import datenbank, fremdregeln

INTERVALL_S = 15
SAMMEL_GRENZE = 10   # mehr Änderungen auf einmal (z. B. Windows-Update) → eine Sammelmeldung


def bewerten(art, alt, neu):
    """'lockerer' (Schutz wird schwächer), 'strenger' oder 'neutral'."""
    if art == "neu":
        return "lockerer" if neu["aktion"] == "erlauben" and neu["aktiv"] else "strenger" if neu["aktiv"] else "neutral"
    if art == "geloescht":
        return "lockerer" if alt["aktion"] == "sperren" and alt["aktiv"] else "strenger" if alt["aktiv"] else "neutral"
    # geändert
    def offen(r):
        return r["aktiv"] and r["aktion"] == "erlauben"

    def zu(r):
        return r["aktiv"] and r["aktion"] == "sperren"
    if (offen(neu) and not offen(alt)) or (zu(alt) and not zu(neu)):
        return "lockerer"
    if (zu(neu) and not zu(alt)) or (offen(alt) and not offen(neu)):
        return "strenger"
    if offen(neu) and (neu["adressen"] != alt["adressen"] or neu["ports"] != alt["ports"]
                       or neu["programm"] != alt["programm"] or neu["profile"] != alt["profile"]):
        return "lockerer"  # Freigabe geändert – im Zweifel melden
    return "neutral"


def beschreiben(r):
    teile = ["sperrt" if r["aktion"] == "sperren" else "erlaubt",
             "eingehend" if r["richtung"] == "ein" else "ausgehend"]
    if r["programm"]:
        teile.append(r["programm"].split("\\")[-1])
    if r["protokoll"]:
        teile.append(r["protokoll"] + ("/" + ",".join(r["ports"]) if r["ports"] else ""))
    if not r["aktiv"]:
        teile.append("(ausgeschaltet)")
    return " ".join(teile)


class Regelwaechter:
    def __init__(self, db_pfad, einstellungen, melder, praefix="NetzMonitor"):
        self.db_pfad = db_pfad
        self.einstellungen = einstellungen
        self.melder = melder
        self.praefix = praefix
        self._ignorieren = {}   # regel_id → bis (eigene Änderungen)
        self._lock = threading.Lock()

    def ignorieren(self, regel_id, sekunden=120):
        with self._lock:
            self._ignorieren[regel_id] = time.time() + sekunden

    def _ignoriert(self, regel_id):
        with self._lock:
            bis = self._ignorieren.get(regel_id)
            if bis and bis < time.time():
                del self._ignorieren[regel_id]
                return False
            return bool(bis)

    def pruefen(self):
        """Einen Abgleich durchführen. Gibt die Anzahl gemeldeter Änderungen zurück."""
        jetzt_werte = fremdregeln.alle_werte()
        if not jetzt_werte:
            return 0  # Registry nicht lesbar – nichts tun, sonst sähe alles wie gelöscht aus
        conn = datenbank.verbinden(self.db_pfad)
        try:
            alt_werte = dict(conn.execute("SELECT id, wert FROM regel_stand").fetchall())
            if not alt_werte:  # erster Lauf: Stand merken, nichts melden
                conn.executemany("INSERT INTO regel_stand VALUES(?,?)", jetzt_werte.items())
                conn.commit()
                return 0
            ausgeschaltet = {r[0] for r in conn.execute("SELECT regel_id FROM befristet_aus")}
            aenderungen = []
            for rid in set(alt_werte) | set(jetzt_werte):
                alt, neu = alt_werte.get(rid), jetzt_werte.get(rid)
                if alt == neu:
                    continue
                if neu is None:
                    conn.execute("DELETE FROM regel_stand WHERE id = ?", (rid,))
                else:
                    conn.execute("INSERT OR REPLACE INTO regel_stand VALUES(?,?)", (rid, neu))
                r_alt = fremdregeln.regel_lesen(rid, alt) if alt else None
                r_neu = fremdregeln.regel_lesen(rid, neu) if neu else None
                name = (r_neu or r_alt)["name"]
                if name.startswith(self.praefix) or self._ignoriert(rid) or rid in ausgeschaltet:
                    continue
                art = "neu" if alt is None else "geloescht" if neu is None else "geaendert"
                if art == "geaendert" and _nur_unwichtig(alt, neu):
                    continue
                aenderungen.append((art, rid, name, alt, neu, r_alt, r_neu))
            ergebnisse = []
            for art, rid, name, alt, neu, r_alt, r_neu in aenderungen:
                bewertung = bewerten(art, r_alt, r_neu)
                windows = int((r_neu or r_alt)["windows"])
                cur = conn.execute(
                    """INSERT INTO regel_aenderungen(zeit, art, regel_id, name, alt, neu, windows, bewertung)
                       VALUES(?,?,?,?,?,?,?,?)""", (int(time.time()), art, rid, name, alt, neu, windows, bewertung))
                ergebnisse.append((cur.lastrowid, art, name, r_alt, r_neu, bewertung, windows))
            if ergebnisse and self.melder and self.einstellungen.get("melden", "regeln", True):
                self._melden(conn, ergebnisse)
            conn.commit()
            return len(ergebnisse)
        finally:
            conn.close()

    def _melden(self, conn, ergebnisse):
        if len(ergebnisse) > SAMMEL_GRENZE:
            lockerer = sum(1 for e in ergebnisse if e[5] == "lockerer")
            windows = sum(1 for e in ergebnisse if e[6])
            self.melder.melden(conn, "regel", f"{len(ergebnisse)} Firewall-Regeln geändert",
                               f"{windows} davon Windows-eigene (vermutlich ein Update), {lockerer} lockern den Schutz. "
                               "Einzelheiten unter „Sperren & Listen“ → Regelwächter.",
                               toast_art="regeln" if lockerer > windows else None, daten={"ansicht": "sperren"})
            return
        for aid, art, name, r_alt, r_neu, bewertung, _windows in ergebnisse:
            was = {"neu": "Neue Firewall-Regel", "geloescht": "Firewall-Regel gelöscht", "geaendert": "Firewall-Regel geändert"}[art]
            if art == "geaendert":
                text = f"„{name}“: vorher {beschreiben(r_alt)} – jetzt {beschreiben(r_neu)}"
            else:
                text = f"„{name}“ {beschreiben(r_neu or r_alt)}"
            if bewertung == "lockerer":
                text += " – lockert den Schutz."
            self.melder.melden(conn, "regel", was, text, ziel=name,
                               toast_art="regeln" if bewertung == "lockerer" else None,
                               daten={"aenderung": aid, "bewertung": bewertung})

    def liste(self, anzahl=100):
        conn = datenbank.verbinden(self.db_pfad)
        try:
            zeilen = [dict(r) for r in conn.execute(
                "SELECT * FROM regel_aenderungen ORDER BY id DESC LIMIT ?", (anzahl,))]
        finally:
            conn.close()
        for z in zeilen:
            alt = fremdregeln.regel_lesen(z["regel_id"], z["alt"]) if z["alt"] else None
            neu = fremdregeln.regel_lesen(z["regel_id"], z["neu"]) if z["neu"] else None
            z["vorher"] = beschreiben(alt) if alt else None
            z["nachher"] = beschreiben(neu) if neu else None
            del z["alt"], z["neu"]
        return zeilen

    def rueckgaengig(self, aenderung_id):
        conn = datenbank.verbinden(self.db_pfad)
        try:
            a = conn.execute("SELECT * FROM regel_aenderungen WHERE id = ?", (aenderung_id,)).fetchone()
        finally:
            conn.close()
        if not a:
            raise ValueError("Änderung nicht gefunden")
        if a["erledigt"]:
            raise ValueError("Schon erledigt")
        rid = a["regel_id"]
        aktuell = fremdregeln.alle_werte().get(rid)
        erwartet = a["neu"]
        if aktuell != erwartet:
            raise ValueError("Die Regel wurde inzwischen erneut geändert – bitte die neueste Änderung zurücknehmen.")
        self.ignorieren(rid)
        if a["art"] == "neu":
            fremdregeln.loeschen_ohne_pruefung(rid)
        else:
            fremdregeln.wiederherstellen(rid, a["alt"])
        conn = datenbank.verbinden(self.db_pfad)
        try:
            conn.execute("UPDATE regel_aenderungen SET erledigt = 'rueckgaengig' WHERE id = ?", (aenderung_id,))
            conn.execute("UPDATE regel_aenderungen SET erledigt = 'ueberholt' WHERE regel_id = ? AND id < ? "
                         "AND erledigt IS NULL", (rid, aenderung_id))
            conn.commit()
        finally:
            conn.close()

    def akzeptieren(self, aenderung_id=None):
        """Änderung(en) als in Ordnung markieren (alle, wenn keine ID)."""
        conn = datenbank.verbinden(self.db_pfad)
        try:
            if aenderung_id is None:
                conn.execute("UPDATE regel_aenderungen SET erledigt = 'ok' WHERE erledigt IS NULL")
            else:
                conn.execute("UPDATE regel_aenderungen SET erledigt = 'ok' WHERE id = ?", (aenderung_id,))
            conn.commit()
        finally:
            conn.close()

    def hintergrund_starten(self, stop):
        def schleife():
            while not stop.wait(INTERVALL_S):
                try:
                    self.pruefen()
                except Exception as fehler:  # noqa: BLE001
                    print("Regelwächter:", fehler)
        try:
            self.pruefen()
        except Exception as fehler:  # noqa: BLE001
            print("Regelwächter:", fehler)
        threading.Thread(target=schleife, name="regelwaechter", daemon=True).start()


def _nur_unwichtig(alt, neu):
    """Änderungen nur an Feldern ohne Wirkung (z. B. Versionsnummer) ignorieren."""
    def kern(w):
        return sorted(t for t in w.split("|")[1:] if t and not t.startswith(("TTK", "Platform", "PCross")))
    return kern(alt) == kern(neu)
