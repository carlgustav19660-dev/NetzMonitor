"""Meldungen (neue Programme, neue Ziele, Sperrlisten-Treffer) und Windows-Benachrichtigungen."""
import os
import subprocess
import threading
import time
from xml.sax.saxutils import escape

from . import datenbank
from .i18n import tr

TOAST_SKRIPT = r"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$x = New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml($env:NM_TOAST)
$t = New-Object Windows.UI.Notifications.ToastNotification $x
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show($t)
"""

LERNPHASE_S = 30 * 60  # nach dem allerersten Start keine "neues Programm"-Meldungen


def toast(titel, text, url):
    titel, text = tr(titel), tr(text)
    xml = (f'<toast activationType="protocol" launch="{escape(url)}"><visual><binding template="ToastGeneric">'
           f'<text>{escape(titel)}</text><text>{escape(text)}</text></binding></visual></toast>')
    umgebung = dict(os.environ, NM_TOAST=xml)
    subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-Command", TOAST_SKRIPT],
                     env=umgebung, creationflags=subprocess.CREATE_NO_WINDOW,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class Melder:
    """Wird vom Sammler nach jedem Schreiben aufgerufen."""

    def __init__(self, einstellungen, listen, url, toasts=True):
        self.einstellungen = einstellungen
        self.listen = listen
        self.url = url
        self.toasts = toasts
        self._gemeldet = {}           # (prog, ziel, liste) → zeit
        self._bekannte_paare = None   # (prog_id, ziel) für "neue Ziele"
        self._warteschlange = []      # (titel, text) für Benachrichtigungen
        self._lock = threading.Lock()
        self._erster_start = None
        self._prog_schluessel = {}    # Programm-ID → Schlüssel (Pfad|Dienst)
        self._raus_minuten = {}       # Programm-ID → {minute: Bytes raus ins Internet}
        self.nach_pruefen = []        # weitere Prüfer (conn, zeilen), z. B. Datenkontingent
        threading.Thread(target=self._toast_schleife, name="toasts", daemon=True).start()

    def _lernphase(self, conn):
        if self._erster_start is None:
            r = conn.execute("SELECT wert FROM meta WHERE schluessel='erster_start'").fetchone()
            if r:
                self._erster_start = float(r[0])
            else:
                self._erster_start = time.time()
                conn.execute("INSERT INTO meta VALUES('erster_start', ?)", (str(self._erster_start),))
        return time.time() - self._erster_start < LERNPHASE_S

    def _melden(self, conn, art, titel, text, programm=None, ziel=None, toast_art=None, daten=None):
        datenbank.meldung(conn, art, titel, text, programm, ziel, daten)
        if toast_art and self.einstellungen.get("melden", toast_art, True):
            with self._lock:
                self._warteschlange.append((titel, text))

    def melden(self, conn, art, titel, text, programm=None, ziel=None, toast_art=None, daten=None):
        """Öffentlich für andere Prüfer (z. B. Integritätsprüfung, Regelwächter)."""
        self._melden(conn, art, titel, text, programm, ziel, toast_art, daten)

    def pruefen(self, conn, zeilen, neue_programme, namen):
        """zeilen wie Schreiber.verkehr; neue_programme [(id, schluessel)]; namen {id: anzeigename}."""
        melden = self.einstellungen.get("melden")
        lernen = self._lernphase(conn)

        if neue_programme and not lernen and melden.get("neue_programme", True):
            for pid, _schluessel in neue_programme:
                name = namen.get(pid, "?")
                self._melden(conn, "programm", "Neues Programm im Netz",
                             f"{name} nimmt erstmals Netzwerkverbindungen auf.", pid, None, "neue_programme")

        jetzt = time.time()
        for _m, prog, ziel, port, proto, ip, lokal, _r, _e, _v in zeilen:
            if lokal:
                continue
            for liste in self.listen.treffer(ip) if self.listen else []:
                if not self.listen.optionen(liste).get("alarm"):
                    continue
                schluessel = (prog, ip, liste)
                if jetzt - self._gemeldet.get(schluessel, 0) < 3600:
                    continue
                self._gemeldet[schluessel] = jetzt
                ziel_text = ziel if ziel == ip else f"{ziel} ({ip})"
                self._melden(conn, "sperrliste", "Kontakt zu gelisteter Adresse",
                             f"{namen.get(prog, '?')} → {ziel_text} {proto.upper()}/{port} – steht auf: "
                             f"{self.listen.name(liste)}", prog, ziel, "sperrlisten")

        for weiterer in self.nach_pruefen:
            try:
                weiterer(conn, zeilen)
            except Exception as fehler:  # noqa: BLE001
                print("Prüfer:", fehler)
        self._ports_pruefen(conn, zeilen, namen, melden, jetzt)
        alarme = self.einstellungen.get("alarme") or {}
        self._menge_pruefen(conn, zeilen, namen, melden, alarme, jetzt)
        self._gemerkte_pruefen(conn, zeilen, namen, melden, alarme, jetzt)

        if melden.get("neue_ziele"):
            if self._bekannte_paare is None:
                self._bekannte_paare = set(conn.execute("SELECT DISTINCT programm, ziel FROM verkehr"))
            for _m, prog, ziel, *_rest in zeilen:
                if (prog, ziel) not in self._bekannte_paare:
                    self._bekannte_paare.add((prog, ziel))
                    if not lernen:
                        self._melden(conn, "ziel", "Neues Ziel", f"{namen.get(prog, '?')} → {ziel}",
                                     prog, ziel, "neue_ziele")
        else:
            self._bekannte_paare = None

    # ------------------------------------------------------------ eigene Alarme

    def _schluessel(self, conn, prog):
        s = self._prog_schluessel.get(prog)
        if s is None:
            r = conn.execute("SELECT schluessel FROM programme WHERE id = ?", (prog,)).fetchone()
            s = self._prog_schluessel[prog] = r[0] if r else ""
        return s

    def _einmal(self, schluessel, jetzt, abstand):
        """True, wenn zu diesem Schlüssel seit `abstand` Sekunden nichts gemeldet wurde (und merkt es sich)."""
        if jetzt - self._gemeldet.get(schluessel, 0) < abstand:
            return False
        self._gemeldet[schluessel] = jetzt
        return True

    def _ports_pruefen(self, conn, zeilen, namen, melden, jetzt):
        """Verbindungen zu verdächtigen Ports (Hintertüren, Mining, Tor, IRC …) – höchstens einmal am Tag je Programm und Port."""
        if not melden.get("ports", True):
            return
        from .dienste import verdacht
        from .rpcwatch import MAIL_PROGRAMME
        for _m, prog, ziel, port, proto, ip, lokal, _r, _e, _v in zeilen:
            v = verdacht(port)
            if lokal or not v or v[0] == "info":
                continue
            schluessel = self._schluessel(conn, prog)
            if port in (25, 2525) and os.path.basename(schluessel.split("|")[0]).lower() in MAIL_PROGRAMME:
                continue
            if not self._einmal(("port", prog, port), jetzt, 86400):
                continue
            ziel_text = ziel if ziel == ip else f"{ziel} ({ip})"
            self._melden(conn, "port", "Verdächtiger Port" if v[0] == "krit" else "Auffälliger Port",
                         f"{namen.get(prog, '?')} → {ziel_text} {proto.upper()}/{port}: {v[1]}", prog, ziel,
                         "ports" if v[0] == "krit" else None)

    def _menge_pruefen(self, conn, zeilen, namen, melden, alarme, jetzt):
        """Alarm, wenn ein Programm in `menge_min` Minuten mehr als `menge_mb` MB ins Internet schickt."""
        if not alarme.get("menge_aktiv"):
            self._raus_minuten.clear()
            return
        fenster = max(1, int(alarme.get("menge_min") or 10))
        grenze = max(1.0, float(alarme.get("menge_mb") or 100)) * 1024 * 1024
        ausnahmen = set(alarme.get("menge_ausnahmen") or [])
        betroffen = set()
        for minute, prog, _z, _p, _pr, _ip, lokal, raus, _e, _v in zeilen:
            if lokal or not raus:
                continue
            d = self._raus_minuten.setdefault(prog, {})
            d[minute] = d.get(minute, 0) + raus
            betroffen.add(prog)
        ab = int(jetzt // 60) - fenster + 1
        for prog in list(self._raus_minuten):
            d = self._raus_minuten[prog]
            for m in [m for m in d if m < ab]:
                del d[m]
            if not d:
                del self._raus_minuten[prog]
        for prog in betroffen:
            summe = sum(self._raus_minuten.get(prog, {}).values())
            if summe <= grenze:
                continue
            schluessel = self._schluessel(conn, prog)
            if schluessel in ausnahmen or not self._einmal(("menge", prog), jetzt, 3600):
                continue
            name = namen.get(prog, "?")
            self._melden(conn, "menge", "Viele Daten hochgeladen",
                         f"{name} hat in den letzten {fenster} Min. {summe / 1048576:.0f} MB ins Internet geschickt "
                         f"(Grenze {grenze / 1048576:.0f} MB).", prog, None, "menge",
                         {"menge": {"schluessel": schluessel, "name": name}})

    def _gemerkte_pruefen(self, conn, zeilen, namen, melden, alarme, jetzt):
        """Gemerkte Programme/Ziele: Meldung, sobald sie aktiv werden (höchstens einmal pro Stunde je Eintrag)."""
        gemerkt = alarme.get("gemerkt") or []
        if not gemerkt:
            return
        programme = {g["wert"] for g in gemerkt if g.get("art") == "programm"}
        ziele = [g["wert"].lower() for g in gemerkt if g.get("art") == "ziel"]
        for _m, prog, ziel, port, proto, ip, _lokal, raus, rein, _v in zeilen:
            schluessel = self._schluessel(conn, prog) if programme else ""
            if schluessel in programme and self._einmal(("gemerkt", "p", schluessel), jetzt, 3600):
                self._melden(conn, "gemerkt", "Gemerktes Programm aktiv",
                             f"{namen.get(prog, '?')} hat Verbindungen aufgebaut (z. B. zu {ziel}).", prog, ziel, "gemerkt")
            z = (ziel or "").lower()
            for w in ziele:
                if (z == w or z.endswith("." + w) or ip == w) and self._einmal(("gemerkt", "z", w, prog), jetzt, 3600):
                    self._melden(conn, "gemerkt", "Gemerktes Ziel kontaktiert",
                                 f"{namen.get(prog, '?')} → {ziel} {proto.upper()}/{port}", prog, ziel, "gemerkt")

    def _toast_schleife(self):
        while True:
            time.sleep(10)
            with self._lock:
                liste, self._warteschlange = self._warteschlange, []
            if not liste or not self.toasts:
                continue
            try:
                if len(liste) == 1:
                    toast("NetzMonitor: " + liste[0][0], liste[0][1], self.url + "#meldungen")
                else:
                    toast(f"NetzMonitor: {len(liste)} neue Meldungen", liste[0][1] + " …", self.url + "#meldungen")
            except OSError:
                pass
