"""Datenkontingent: Monatslimit für den Internetverkehr – für alles oder je Programm.

Gezählt wird gesendeter + empfangener Verkehr ohne lokales Netz, ab dem Einschalten. Jeder Eintrag wird
für „alle Netze“ ('') und zusätzlich für jedes gerade verbundene Netz gebucht – so lässt sich ein Limit auf
ein Netz beschränken (z. B. den Handy-Hotspot).

Bei warn_prozent (Standard 80 %) kommt eine Warnung, bei 100 % je nach Einstellung nur eine Meldung oder
eine Sperre bis zum Monatsende: je Programm als Firewall-Regel (nur Internet), für alles über die
Notfall-Sperre (Heimnetz, DNS, Fernzugriff und VPN bleiben offen). Ist das Limit an ein Netz gebunden,
gilt die Sperre nur, solange dieses Netz verbunden ist.
"""
import datetime
import math
import threading
import time

from . import datenbank
from .firewall import INTERNET

GESAMT = "*"   # Schlüssel des Limits für alle Programme
MB = 1024 * 1024


def monat(zeit=None):
    return time.strftime("%Y-%m", time.localtime(zeit or time.time()))


def monatsende(zeit=None):
    """Unixzeit des nächsten Monatsbeginns (lokale Zeit)."""
    d = datetime.datetime.fromtimestamp(zeit or time.time())
    naechster = (d.replace(day=28) + datetime.timedelta(days=4)).replace(day=1, hour=0, minute=0, second=0,
                                                                          microsecond=0)
    return int(naechster.timestamp())


def buchen(conn, zeilen, netze, jetzt=None):
    """zeilen wie Schreiber.verkehr; netze = Namen der verbundenen Netze. Ohne Commit (läuft im Schreibvorgang)."""
    m = monat(jetzt)
    summen = {}
    for _m, prog, _z, _p, _pr, _ip, lokal, raus, rein, _v in zeilen:
        if lokal or not (raus or rein):
            continue
        summen[prog] = summen.get(prog, 0) + raus + rein
    if not summen:
        return
    werte = []
    for netz in ["", *netze]:
        werte += [(m, netz, prog, b) for prog, b in summen.items()]
    conn.executemany("""INSERT INTO kontingent(monat, netz, programm, bytes) VALUES(?,?,?,?)
                        ON CONFLICT(monat, netz, programm) DO UPDATE SET bytes = bytes + excluded.bytes""", werte)


def verbrauch(conn, netz="", m=None):
    """{programmschlüssel: bytes, GESAMT: summe} für einen Monat und ein Netz."""
    erg = {GESAMT: 0}
    for schluessel, b in conn.execute(
            """SELECT p.schluessel, k.bytes FROM kontingent k JOIN programme p ON p.id = k.programm
               WHERE k.monat = ? AND k.netz = ?""", (m or monat(), netz or "")):
        erg[schluessel] = erg.get(schluessel, 0) + b
        erg[GESAMT] += b
    return erg


class Kontingent:
    """Zustand in einstellungen["kontingent_stand"]: monat, gewarnt [Schlüssel], erreicht [Schlüssel],
    sperren {Schlüssel: Sperr-ID}, notfall (bool)."""

    def __init__(self, db_pfad, einstellungen, melder=None, sperren=None, notfall=None, netze=None):
        self.db_pfad = db_pfad
        self.einstellungen = einstellungen
        self.melder = melder
        self.sperren = sperren
        self.notfall = notfall
        self.netze = netze or (lambda: [])   # Funktion → Namen der verbundenen Netze
        self._lock = threading.Lock()

    # ------------------------------------------------------------ Einstellungen

    def limits(self):
        """[(schlüssel, name, bytes, aktion)] – nur gesetzte Limits."""
        k = self.einstellungen.get("kontingent") or {}
        if not k.get("aktiv"):
            return []
        liste = []
        if float(k.get("gesamt_mb") or 0) > 0:
            liste.append((GESAMT, "Alle Programme", float(k["gesamt_mb"]) * MB, k.get("aktion") or "melden"))
        for p in k.get("programme") or []:
            if p.get("schluessel") and float(p.get("mb") or 0) > 0:
                liste.append((p["schluessel"], p.get("name") or p["schluessel"], float(p["mb"]) * MB,
                              p.get("aktion") or "melden"))
        return liste

    def setzen(self, d):
        werte = {}
        if "aktiv" in d:
            werte["aktiv"] = bool(d["aktiv"])
        if "gesamt_mb" in d:
            werte["gesamt_mb"] = max(0.0, float(d["gesamt_mb"] or 0))
        if "aktion" in d:
            if d["aktion"] not in ("melden", "sperren"):
                raise ValueError("Ungültige Aktion")
            werte["aktion"] = d["aktion"]
        if "netz" in d:
            werte["netz"] = str(d["netz"] or "").strip()[:100]
        if "warn_prozent" in d:
            werte["warn_prozent"] = min(99, max(10, int(d["warn_prozent"])))
        if "programme" in d:
            liste = []
            for p in d["programme"][:50]:
                if not p.get("schluessel") or p.get("aktion", "melden") not in ("melden", "sperren"):
                    raise ValueError("Ungültiger Eintrag")
                liste.append({"schluessel": str(p["schluessel"]), "name": str(p.get("name") or ""),
                              "mb": max(0.0, float(p.get("mb") or 0)), "aktion": p.get("aktion", "melden")})
            werte["programme"] = liste
        self.einstellungen.mehrere_setzen("kontingent", werte)
        # Limits geändert: gemerkte Warnungen neu bewerten
        self.einstellungen.mehrere_setzen("kontingent_stand", {"gewarnt": [], "erreicht": []})
        self.pruefen()
        return self.status()

    def status(self):
        k = self.einstellungen.get("kontingent") or {}
        stand = self.einstellungen.get("kontingent_stand") or {}
        conn = datenbank.verbinden(self.db_pfad)
        try:
            v = verbrauch(conn, k.get("netz") or "")
        finally:
            conn.close()
        eintraege = []
        for schluessel, name, grenze, aktion in self.limits():
            eintraege.append({"schluessel": schluessel, "name": name, "grenze": grenze, "aktion": aktion,
                              "verbraucht": v.get(schluessel, 0), "prozent": round(100 * v.get(schluessel, 0) / grenze, 1),
                              "gesperrt": schluessel in (stand.get("sperren") or {}) or
                              (schluessel == GESAMT and bool(stand.get("notfall")))})
        return {"einstellungen": k, "monat": monat(), "monatsende": monatsende(), "verbraucht": v.get(GESAMT, 0),
                "eintraege": eintraege, "netze": self.netze()}

    # ------------------------------------------------------------ Prüfen

    def pruefen(self):
        with self._lock:
            self._pruefen()

    def _pruefen(self):
        k = self.einstellungen.get("kontingent") or {}
        stand = self.einstellungen.get("kontingent_stand") or {}
        jetzt_monat = monat()
        if stand.get("monat") != jetzt_monat:          # neuer Monat: alles zurücksetzen
            self._alle_sperren_aufheben(stand)
            stand = {"monat": jetzt_monat, "gewarnt": [], "erreicht": [], "sperren": {}, "notfall": False}
        netz = k.get("netz") or ""
        im_netz = not netz or netz.casefold() in {n.casefold() for n in self.netze()}
        conn = datenbank.verbinden(self.db_pfad)
        try:
            v = verbrauch(conn, netz, jetzt_monat)
            limits = self.limits()
            warn = (k.get("warn_prozent") or 80) / 100
            gewarnt, erreicht = set(stand.get("gewarnt") or []), set(stand.get("erreicht") or [])
            soll_gesperrt = set()
            for schluessel, name, grenze, aktion in limits:
                genutzt = v.get(schluessel, 0)
                if genutzt >= grenze:
                    if schluessel not in erreicht:
                        erreicht.add(schluessel)
                        gewarnt.add(schluessel)
                        self._melden(conn, "Datenkontingent aufgebraucht",
                                     f"{name}: {genutzt / MB:.0f} von {grenze / MB:.0f} MB in diesem Monat verbraucht."
                                     + (" Internet ist bis zum Monatsende gesperrt." if aktion == "sperren" else ""))
                    if aktion == "sperren":
                        soll_gesperrt.add(schluessel)
                elif genutzt >= grenze * warn and schluessel not in gewarnt:
                    gewarnt.add(schluessel)
                    self._melden(conn, "Datenkontingent fast aufgebraucht",
                                 f"{name}: {genutzt / MB:.0f} von {grenze / MB:.0f} MB in diesem Monat verbraucht.")
            conn.commit()
        finally:
            conn.close()
        if not im_netz:
            soll_gesperrt = set()   # Limit gilt nur in einem anderen Netz
        stand["gewarnt"], stand["erreicht"] = sorted(gewarnt), sorted(erreicht)
        self._sperren_abgleichen(stand, soll_gesperrt)
        self.einstellungen.mehrere_setzen("kontingent_stand", stand)

    def _melden(self, conn, titel, text):
        if self.melder:
            self.melder.melden(conn, "kontingent", titel, text, toast_art="kontingent")

    def _sperren_abgleichen(self, stand, soll):
        sperren = dict(stand.get("sperren") or {})
        # Programme
        for schluessel in [s for s in sperren if s not in soll]:
            self._sperre_entfernen(sperren.pop(schluessel))
        if self.sperren:
            stunden = max(1, math.ceil((monatsende() - time.time()) / 3600))
            for schluessel in soll - {GESAMT} - set(sperren):
                try:
                    sperren[schluessel] = self.sperren.anlegen(schluessel, INTERNET, richtung="aus", aktion="block",
                                                               dauer=f"{stunden}h", herkunft="kontingent")
                except (ValueError, RuntimeError) as fehler:
                    print("Kontingent: Sperre für", schluessel, "nicht möglich:", fehler)
        stand["sperren"] = sperren
        # alles: Notfall-Sperre
        if self.notfall:
            aktiv = self.notfall.status()
            if GESAMT in soll and not aktiv["aktiv"]:
                try:
                    self.notfall.einschalten(art="kontingent", bis=monatsende())
                    stand["notfall"] = True
                except (ValueError, RuntimeError) as fehler:
                    print("Kontingent: Notfall-Sperre nicht möglich:", fehler)
            elif GESAMT not in soll and stand.get("notfall"):
                if aktiv["aktiv"] and aktiv["art"] == "kontingent":
                    try:
                        self.notfall.ausschalten()
                    except RuntimeError as fehler:
                        print("Kontingent: Notfall-Sperre nicht aufgehoben:", fehler)
                        return
                stand["notfall"] = False

    def _sperre_entfernen(self, sperr_id):
        if self.sperren:
            try:
                self.sperren.entfernen(sperr_id)
            except RuntimeError as fehler:
                print("Kontingent: Sperre", sperr_id, "nicht entfernt:", fehler)

    def _alle_sperren_aufheben(self, stand):
        self._sperren_abgleichen(dict(stand), set())

    def hintergrund_starten(self, stop):
        def schleife():
            while not stop.wait(60):
                try:
                    self.pruefen()
                except Exception as fehler:  # noqa: BLE001
                    print("Kontingent:", fehler)
        threading.Thread(target=schleife, name="kontingent", daemon=True).start()
