"""Gezieltes Sperren einzelner Ziele eines Programms über die Windows-Firewall.

Die Windows-Firewall kennt nur IP-Adressen. Für Domains trägt das Tool alle IPs
ein, die für die Domain gesehen wurden, und ergänzt die Regel automatisch, wenn
DNS später neue IPs liefert.
"""
import ipaddress
import subprocess
import threading
import time

from . import ablauf, datenbank

REGEL_PRAEFIX = "NetzMonitor #"
MAX_IPS = 1000
INTERNET = "@internet"   # Ziel „alles außer lokalem Netz“
# Öffentliche Adressen = alles außer privaten Netzen, Loopback, Link-Local und Multicast
INTERNET_BEREICHE = [
    "0.0.0.0-9.255.255.255", "11.0.0.0-126.255.255.255", "128.0.0.0-169.253.255.255",
    "169.255.0.0-172.15.255.255", "172.32.0.0-192.167.255.255", "192.169.0.0-223.255.255.255",
    "2000::-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
]


def netsh(*argumente):
    erg = subprocess.run(["netsh", "advfirewall", "firewall", *argumente],
                         capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    text = (erg.stdout + erg.stderr).decode("cp850", "replace").strip()
    if erg.returncode != 0:
        raise RuntimeError(text or f"netsh Fehlercode {erg.returncode}")
    return text


def _ist_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _programm_argumente(schluessel):
    pfad, _, dienst = schluessel.partition("|")
    if pfad.startswith("Unbekannt") or pfad == "System Idle":
        raise ValueError("Für dieses Programm kann keine Regel angelegt werden.")
    if pfad == "System":
        return ["program=System"]  # Kernverkehr: Bereich ist nur eine Anzeige-Gruppe
    args = [f"program={pfad}"]
    if dienst and "," not in dienst:
        args.append(f"service={dienst}")
    return args


class Sperrverwaltung:
    def __init__(self, db_pfad):
        self.db_pfad = db_pfad
        self._lock = threading.Lock()
        self.unterwegs = lambda: False   # wird von den Netzprofilen gesetzt: gerade in einem fremden Netz?

    def _ips(self, conn, programm, ziel):
        if _ist_ip(ziel):
            return [ziel]
        ips = set(datenbank.ips_fuer_ziel(conn, ziel))
        ips.update(r[0] for r in conn.execute(
            """SELECT DISTINCT v.ip FROM verkehr v JOIN programme p ON p.id = v.programm
               WHERE p.schluessel = ? AND v.ziel = ?""", (programm, ziel)))
        return sorted(ips)[:MAX_IPS]

    def liste(self):
        conn = datenbank.verbinden(self.db_pfad)
        try:
            zeilen = [dict(r) for r in conn.execute("SELECT * FROM sperren ORDER BY id DESC")]
        finally:
            conn.close()
        for z in zeilen:
            z["anzahl_ips"] = len(z["ips"].split(",")) if z["ips"] else 0
        return zeilen

    def anlegen(self, programm, ziel, port=None, proto=None, richtung="aus", aktion="block", dauer=None,
                nur_unterwegs=False, herkunft=None):
        """richtung: aus (ausgehend), ein (eingehend) oder beide. aktion: block oder allow.
        ziel '*' = alle Adressen, '@internet' = alle außer lokalem Netz;
        port ist bei 'aus' der entfernte, bei 'ein' der eigene Port.
        dauer: None (dauerhaft), '1h', '30m', '1d' oder 'neustart'.
        nur_unterwegs: Regel nur in nicht vertrauten Netzen einschalten (Netzprofile).
        herkunft: None (von Hand), 'kontingent' oder 'frage' – zur Anzeige und zum Aufräumen."""
        if richtung not in ("aus", "ein", "beide"):
            raise ValueError("Ungültige Richtung")
        if aktion not in ("block", "allow"):
            raise ValueError("Ungültige Aktion")
        bis, bis_neustart = ablauf.dauer_auswerten(dauer)
        if port is not None and proto not in ("TCP", "UDP"):
            raise ValueError("Für einen Port muss TCP oder UDP angegeben sein.")
        prog_args = _programm_argumente(programm)
        an = not nur_unterwegs or self.unterwegs()
        with self._lock:
            conn = datenbank.verbinden(self.db_pfad)
            try:
                if ziel == "*":
                    ips = []
                elif ziel == INTERNET:
                    ips = INTERNET_BEREICHE
                else:
                    ips = self._ips(conn, programm, ziel)
                    if not ips:
                        raise ValueError("Für dieses Ziel sind noch keine IP-Adressen bekannt.")
                cur = conn.execute(
                    """INSERT INTO sperren(programm, ziel, port, proto, ips, erstellt, richtung, aktion, bis, bis_neustart,
                                          aktiv, nur_unterwegs, herkunft)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (programm, ziel, port, proto, ",".join(ips), int(time.time()), richtung, aktion, bis, bis_neustart,
                     int(an), int(bool(nur_unterwegs)), herkunft))
                sperr_id = cur.lastrowid
                richtungen = {"aus": ["out"], "ein": ["in"], "beide": ["out", "in"]}[richtung]
                try:
                    for r in richtungen:
                        args = ["add", "rule", f"name={REGEL_PRAEFIX}{sperr_id}", f"dir={r}", f"action={aktion}",
                                f"enable={'yes' if an else 'no'}", *prog_args, f"description=NetzMonitor: {ziel}"]
                        if ips:
                            args.append(f"remoteip={','.join(ips)}")
                        if proto:
                            args.append(f"protocol={proto}")
                        if port is not None:
                            args.append(f"{'remoteport' if r == 'out' else 'localport'}={port}")
                        netsh(*args)
                    if bis or bis_neustart:
                        ablauf.aufgabe_anlegen(f"Ablauf {sperr_id}", "netsh.exe",
                                               f'advfirewall firewall delete rule name="{REGEL_PRAEFIX}{sperr_id}"',
                                               bis, bis_neustart)
                except Exception:
                    conn.rollback()
                    try:  # halb angelegte Regeln wieder entfernen
                        netsh("delete", "rule", f"name={REGEL_PRAEFIX}{sperr_id}")
                    except RuntimeError:
                        pass
                    raise
                conn.commit()
                return sperr_id
            finally:
                conn.close()

    def entfernen(self, sperr_id):
        with self._lock:
            conn = datenbank.verbinden(self.db_pfad)
            try:
                try:
                    netsh("delete", "rule", f"name={REGEL_PRAEFIX}{sperr_id}")
                except RuntimeError as fehler:
                    # Regel bereits von Hand gelöscht? Dann trotzdem austragen.
                    text = str(fehler).lower()
                    if "keine regel" not in text and "no rules" not in text:
                        raise
                conn.execute("DELETE FROM sperren WHERE id = ?", (sperr_id,))
                conn.commit()
            finally:
                conn.close()
        ablauf.aufgabe_loeschen(f"Ablauf {sperr_id}")

    def abgleichen(self, waechter=None):
        """Abgelaufene befristete Sperren entfernen, befristet ausgeschaltete fremde Regeln wieder einschalten,
        übrig gebliebene Ablauf-Aufgaben löschen. Läuft beim Start und jede Minute."""
        from . import fremdregeln
        jetzt = time.time()
        conn = datenbank.verbinden(self.db_pfad)
        try:
            faellig = [r["id"] for r in conn.execute("SELECT id, bis, bis_neustart FROM sperren")
                       if (r["bis"] and r["bis"] <= jetzt) or ablauf.neu_gestartet(r["bis_neustart"])]
            aus = [dict(r) for r in conn.execute("SELECT * FROM befristet_aus")]
            alle_ids = {r[0] for r in conn.execute("SELECT id FROM sperren")}
        finally:
            conn.close()
        for sperr_id in faellig:
            try:
                self.entfernen(sperr_id)
            except RuntimeError as fehler:
                print("Ablauf: Sperre", sperr_id, "nicht entfernt:", fehler)
        for r in aus:
            if (r["bis"] and r["bis"] <= jetzt) or ablauf.neu_gestartet(r["bis_neustart"]):
                if waechter:
                    waechter.ignorieren(r["regel_id"])
                try:
                    fremdregeln.umschalten(r["regel_id"], True)
                except (ValueError, RuntimeError):
                    pass  # Regel gibt es nicht mehr oder Aufgabe war schneller
                conn = datenbank.verbinden(self.db_pfad)
                try:
                    conn.execute("DELETE FROM befristet_aus WHERE regel_id = ?", (r["regel_id"],))
                    conn.commit()
                finally:
                    conn.close()
                ablauf.aufgabe_loeschen(fremdregeln.aufgaben_name(r["regel_id"]))
        # Aufgaben, zu denen es nichts mehr gibt
        try:
            aufgaben = ablauf.aufgaben()
        except OSError:
            return
        conn = datenbank.verbinden(self.db_pfad)
        try:
            aus_namen = {fremdregeln.aufgaben_name(r[0]) for r in conn.execute("SELECT regel_id FROM befristet_aus")}
            alle_ids = {r[0] for r in conn.execute("SELECT id FROM sperren")}
        finally:
            conn.close()
        for name in aufgaben:
            if name.startswith("Ablauf ") and name[7:].isdigit() and int(name[7:]) not in alle_ids:
                ablauf.aufgabe_loeschen(name)
            elif name.startswith("Einschalten ") and name not in aus_namen:
                ablauf.aufgabe_loeschen(name)

    def hintergrund_starten(self, stop, waechter=None):
        def schleife():
            while True:
                try:
                    self.abgleichen(waechter)
                except Exception as fehler:  # noqa: BLE001
                    print("Ablauf-Abgleich:", fehler)
                if stop.wait(60):
                    return
        threading.Thread(target=schleife, name="ablauf", daemon=True).start()

    def umschalten(self, sperr_id, an):
        """Regel ein- oder ausschalten (bleibt erhalten)."""
        with self._lock:
            netsh("set", "rule", f"name={REGEL_PRAEFIX}{sperr_id}", "new", f"enable={'yes' if an else 'no'}")
            conn = datenbank.verbinden(self.db_pfad)
            try:
                conn.execute("UPDATE sperren SET aktiv = ? WHERE id = ?", (int(bool(an)), sperr_id))
                conn.commit()
            finally:
                conn.close()

    def dns_aktualisiert(self, paare):
        """Neue (domain, ip)-Paare aus DNS: betroffene Regeln um neue IPs ergänzen."""
        neu_je_ziel = {}
        for ziel, ip in paare:
            neu_je_ziel.setdefault(ziel, set()).add(ip)
        with self._lock:
            conn = datenbank.verbinden(self.db_pfad)
            try:
                for z in conn.execute("SELECT id, ziel, ips FROM sperren").fetchall():
                    neue = neu_je_ziel.get(z["ziel"])
                    if not neue:
                        continue
                    alte = set(z["ips"].split(",")) if z["ips"] else set()
                    if neue <= alte:
                        continue
                    alle = sorted(alte | neue)[:MAX_IPS]
                    try:
                        netsh("set", "rule", f"name={REGEL_PRAEFIX}{z['id']}", "new",
                               f"remoteip={','.join(alle)}")
                        conn.execute("UPDATE sperren SET ips = ?, fehler = NULL WHERE id = ?",
                                     (",".join(alle), z["id"]))
                    except RuntimeError as fehler:
                        conn.execute("UPDATE sperren SET fehler = ? WHERE id = ?",
                                     (str(fehler)[:300], z["id"]))
                conn.commit()
            finally:
                conn.close()
