"""SQLite-Speicher: Verkehr je Minute, Programm, Ziel und Port."""
import json
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS programme(
    id INTEGER PRIMARY KEY,
    schluessel TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verkehr(
    minute INTEGER NOT NULL,          -- Unix-Zeit / 60
    programm INTEGER NOT NULL,
    ziel TEXT NOT NULL,               -- Domain (aus DNS) oder IP
    port INTEGER NOT NULL,
    proto TEXT NOT NULL,              -- tcp / udp
    ip TEXT NOT NULL,                 -- zuletzt gesehene IP
    lokal INTEGER NOT NULL DEFAULT 0, -- 1 = privates Netz
    raus INTEGER NOT NULL DEFAULT 0,
    rein INTEGER NOT NULL DEFAULT 0,
    verbindungen INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(minute, programm, ziel, port, proto)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_verkehr_prog ON verkehr(programm, ziel, minute);
CREATE TABLE IF NOT EXISTS ptr(ip TEXT PRIMARY KEY, name TEXT, zeit INTEGER);
CREATE TABLE IF NOT EXISTS dns(
    ziel TEXT NOT NULL, ip TEXT NOT NULL, zeit INTEGER NOT NULL,
    PRIMARY KEY(ziel, ip)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sperren(
    id INTEGER PRIMARY KEY,
    programm TEXT NOT NULL,           -- Programmschlüssel (Pfad|Dienst)
    ziel TEXT NOT NULL,               -- Domain oder IP
    port INTEGER,                     -- NULL = alle Ports
    proto TEXT,                       -- TCP / UDP / NULL = beide
    ips TEXT NOT NULL DEFAULT '',     -- in der Firewall-Regel eingetragene IPs
    erstellt INTEGER NOT NULL,
    fehler TEXT
);
CREATE TABLE IF NOT EXISTS meta(schluessel TEXT PRIMARY KEY, wert TEXT);
CREATE TABLE IF NOT EXISTS tage(               -- Tagessummen, werden nie gelöscht
    tag TEXT NOT NULL, programm INTEGER NOT NULL,
    raus INTEGER NOT NULL DEFAULT 0, rein INTEGER NOT NULL DEFAULT 0,
    raus_lokal INTEGER NOT NULL DEFAULT 0, rein_lokal INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(tag, programm)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meldungen(
    id INTEGER PRIMARY KEY, zeit INTEGER NOT NULL, art TEXT NOT NULL,
    titel TEXT NOT NULL, text TEXT NOT NULL, programm INTEGER, ziel TEXT,
    gelesen INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS signaturen(
    pfad TEXT PRIMARY KEY, groesse INTEGER, mtime REAL, status TEXT, signierer TEXT, zeit INTEGER
);
-- Integritätsprüfung: letzter bekannter Stand jeder Programmdatei
CREATE TABLE IF NOT EXISTS dateien(
    pfad TEXT PRIMARY KEY, groesse INTEGER, mtime REAL, sha256 TEXT, sha1 TEXT, md5 TEXT,
    signatur TEXT, signierer TEXT, erstmals INTEGER, geprueft INTEGER, geaendert INTEGER
);
-- Ergebnisse der Abfragen bei Hash-Datenbanken (je Prüfsumme)
CREATE TABLE IF NOT EXISTS hash_pruefungen(
    sha256 TEXT PRIMARY KEY, zeit INTEGER, urteil TEXT, details TEXT
);
-- Regelwächter: letzter bekannter Stand jeder Firewall-Regel (Registry-Wert) und festgestellte Änderungen
CREATE TABLE IF NOT EXISTS regel_stand(id TEXT PRIMARY KEY, wert TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS regel_aenderungen(
    id INTEGER PRIMARY KEY, zeit INTEGER NOT NULL, art TEXT NOT NULL,   -- neu / geaendert / geloescht
    regel_id TEXT NOT NULL, name TEXT, alt TEXT, neu TEXT, windows INTEGER NOT NULL DEFAULT 0,
    bewertung TEXT, erledigt TEXT
);
-- Befristet ausgeschaltete fremde Regeln (werden automatisch wieder eingeschaltet)
CREATE TABLE IF NOT EXISTS befristet_aus(regel_id TEXT PRIMARY KEY, name TEXT, bis INTEGER, bis_neustart INTEGER);
-- Von der Firewall blockierte Verbindungen (Sicherheitsprotokoll, Ereignis 5157), je Minute zusammengefasst
CREATE TABLE IF NOT EXISTS blockiert(
    minute INTEGER NOT NULL, programm TEXT NOT NULL, regel TEXT NOT NULL, art TEXT NOT NULL,
    richtung TEXT NOT NULL, ip TEXT NOT NULL, port INTEGER NOT NULL, proto TEXT NOT NULL, anzahl INTEGER NOT NULL,
    PRIMARY KEY(minute, programm, regel, richtung, ip, port, proto)
) WITHOUT ROWID;
-- Beobachtet gestartete Programme (Sitzungen) und ihr Netzverkehr
CREATE TABLE IF NOT EXISTS sitzungen(
    id INTEGER PRIMARY KEY, start INTEGER NOT NULL, ende INTEGER, pfad TEXT NOT NULL, argumente TEXT,
    modus TEXT NOT NULL, admin INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, fehler TEXT, prozesse TEXT
);
CREATE TABLE IF NOT EXISTS sitzung_daten(
    sitzung INTEGER NOT NULL, art TEXT NOT NULL, prozess TEXT NOT NULL, ziel TEXT NOT NULL, ip TEXT NOT NULL,
    port INTEGER NOT NULL, proto TEXT NOT NULL, raus INTEGER, rein INTEGER, anzahl INTEGER,
    erstes INTEGER, letztes INTEGER, lokal INTEGER,
    PRIMARY KEY(sitzung, art, prozess, ziel, ip, port, proto)
) WITHOUT ROWID;
-- Geräte im Heimnetz: zuletzt bekannte MAC-Adresse und gefundener Name
CREATE TABLE IF NOT EXISTS geraete(ip TEXT PRIMARY KEY, mac TEXT, name TEXT, quelle TEXT, geprueft INTEGER, zuletzt_gesehen INTEGER);
CREATE TABLE IF NOT EXISTS regel_treffer(regel TEXT PRIMARY KEY, anzahl INTEGER NOT NULL, zuletzt INTEGER NOT NULL) WITHOUT ROWID;
-- Jede festgestellte Änderung einer Programmdatei
CREATE TABLE IF NOT EXISTS datei_historie(
    id INTEGER PRIMARY KEY, pfad TEXT, zeit INTEGER, alt_sha256 TEXT, neu_sha256 TEXT,
    alt_signierer TEXT, neu_signierer TEXT, neu_signatur TEXT, urteil TEXT, gruende TEXT
);
-- Datenkontingent: Internetverkehr (raus + rein) je Monat, Netz ('' = alle Netze) und Programm
CREATE TABLE IF NOT EXISTS kontingent(
    monat TEXT NOT NULL, netz TEXT NOT NULL, programm INTEGER NOT NULL, bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(monat, netz, programm)
) WITHOUT ROWID;
-- Upload-Drosselungen (Windows-QoS-Richtlinien „NetzMonitor Drossel <id>“)
CREATE TABLE IF NOT EXISTS drosseln(
    id INTEGER PRIMARY KEY, programm TEXT NOT NULL, datei TEXT NOT NULL, kbit INTEGER NOT NULL,
    erstellt INTEGER NOT NULL
);
-- Frage-Modus: neue Programme, die erst nach Freigabe ins Netz dürfen
CREATE TABLE IF NOT EXISTS fragen(
    pfad TEXT PRIMARY KEY, name TEXT, sperr_id INTEGER, zeit INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'offen'
);
"""

MIGRATIONEN = [
    "ALTER TABLE sperren ADD COLUMN richtung TEXT NOT NULL DEFAULT 'aus'",
    "ALTER TABLE sperren ADD COLUMN aktiv INTEGER NOT NULL DEFAULT 1",
    "ALTER TABLE sperren ADD COLUMN aktion TEXT NOT NULL DEFAULT 'block'",   # block / allow
    "ALTER TABLE sperren ADD COLUMN bis INTEGER",  # befristet bis (Unixzeit)
    "ALTER TABLE sperren ADD COLUMN bis_neustart INTEGER",  # Startzeit des PCs, bis zu dessen Neustart
    "ALTER TABLE meldungen ADD COLUMN daten TEXT",  # JSON für Aktionen
    "ALTER TABLE sitzungen ADD COLUMN ort TEXT NOT NULL DEFAULT 'pc'",  # pc / sandbox
    "ALTER TABLE sitzungen ADD COLUMN aufrufe TEXT",  # JSON: angesprochene andere Programme (RPC/COM)
    "ALTER TABLE sperren ADD COLUMN nur_unterwegs INTEGER NOT NULL DEFAULT 0",  # nur in fremden Netzen aktiv
    "ALTER TABLE sperren ADD COLUMN herkunft TEXT",  # NULL = von Hand, sonst kontingent / frage
]


def verbinden(pfad):
    conn = sqlite3.connect(pfad, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def anlegen(pfad):
    conn = verbinden(pfad)
    conn.executescript(SCHEMA)
    for befehl in MIGRATIONEN:
        try:
            conn.execute(befehl)
        except sqlite3.OperationalError:
            pass  # schon vorhanden
    # Tagessummen einmalig aus vorhandenen Daten nachtragen
    if not conn.execute("SELECT 1 FROM tage LIMIT 1").fetchone():
        conn.execute("""INSERT INTO tage(tag, programm, raus, rein, raus_lokal, rein_lokal)
            SELECT date(minute*60, 'unixepoch', 'localtime'), programm,
                   SUM(CASE WHEN lokal=0 THEN raus ELSE 0 END), SUM(CASE WHEN lokal=0 THEN rein ELSE 0 END),
                   SUM(CASE WHEN lokal=1 THEN raus ELSE 0 END), SUM(CASE WHEN lokal=1 THEN rein ELSE 0 END)
            FROM verkehr GROUP BY 1, 2""")
    conn.commit()
    return conn


def jetzt_minute():
    return int(time.time()) // 60


# ---------------------------------------------------------------- Schreiben

class Schreiber:
    def __init__(self, conn):
        self.conn = conn
        self._prog_ids = {}
        self.neue_programme = []  # (id, schluessel) seit dem letzten Abholen

    def programm_id(self, schluessel, name):
        pid = self._prog_ids.get(schluessel)
        if pid is None:
            cur = self.conn.execute("INSERT OR IGNORE INTO programme(schluessel, name) VALUES(?,?)",
                                    (schluessel, name))
            pid = self.conn.execute("SELECT id FROM programme WHERE schluessel=?",
                                    (schluessel,)).fetchone()[0]
            if cur.rowcount:
                self.neue_programme.append((pid, schluessel))
            self._prog_ids[schluessel] = pid
        return pid

    def verkehr(self, zeilen):
        """zeilen: [(minute, prog_id, ziel, port, proto, ip, lokal, raus, rein, verb)]"""
        tage = {}
        for minute, prog, _z, _p, _pr, _ip, lokal, raus, rein, _v in zeilen:
            tag = time.strftime("%Y-%m-%d", time.localtime(minute * 60))
            e = tage.setdefault((tag, prog), [0, 0, 0, 0])
            e[2 * lokal] += raus
            e[2 * lokal + 1] += rein
        self.conn.executemany(
            """INSERT INTO tage(tag, programm, raus, rein, raus_lokal, rein_lokal) VALUES(?,?,?,?,?,?)
               ON CONFLICT(tag, programm) DO UPDATE SET raus=raus+excluded.raus, rein=rein+excluded.rein,
                 raus_lokal=raus_lokal+excluded.raus_lokal, rein_lokal=rein_lokal+excluded.rein_lokal""",
            [(t, p, *w) for (t, p), w in tage.items()])
        self.conn.executemany(
            """INSERT INTO verkehr(minute, programm, ziel, port, proto, ip, lokal, raus, rein, verbindungen)
               VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(minute, programm, ziel, port, proto) DO UPDATE SET
                 ip=excluded.ip, raus=raus+excluded.raus, rein=rein+excluded.rein,
                 verbindungen=verbindungen+excluded.verbindungen""", zeilen)

    def dns(self, eintraege):
        """eintraege: [(ziel, ip, zeit)]"""
        self.conn.executemany(
            """INSERT INTO dns(ziel, ip, zeit) VALUES(?,?,?)
               ON CONFLICT(ziel, ip) DO UPDATE SET zeit=excluded.zeit""", eintraege)

    def ptr(self, ip, name):
        self.conn.execute("INSERT OR REPLACE INTO ptr(ip, name, zeit) VALUES(?,?,?)",
                          (ip, name, int(time.time())))

    def commit(self):
        self.conn.commit()


def aufraeumen(conn, tage=30, verdichten_ab_tagen=3):
    """Löscht alte Daten und fasst ältere Minutenwerte zu 10-Minuten-Blöcken zusammen."""
    jetzt = jetzt_minute()
    conn.execute("DELETE FROM verkehr WHERE minute < ?", (jetzt - tage * 1440,))
    conn.execute("DELETE FROM dns WHERE zeit < ?", (int(time.time()) - tage * 86400,))

    grenze = (jetzt - verdichten_ab_tagen * 1440) // 10 * 10
    zeile = conn.execute("SELECT wert FROM meta WHERE schluessel='verdichtet_bis'").fetchone()
    von = int(zeile[0]) if zeile else 0
    if grenze > von:
        spalten = "minute, programm, ziel, port, proto, ip, lokal, raus, rein, verbindungen"
        conn.execute(f"CREATE TEMP TABLE IF NOT EXISTS _v AS SELECT {spalten} FROM verkehr WHERE 0")
        conn.execute("DELETE FROM _v")
        conn.execute(f"""INSERT INTO _v({spalten})
            SELECT (minute/10)*10, programm, ziel, port, proto, MAX(ip), MAX(lokal),
                   SUM(raus), SUM(rein), SUM(verbindungen)
            FROM verkehr WHERE minute >= ? AND minute < ?
            GROUP BY (minute/10)*10, programm, ziel, port, proto""", (von, grenze))
        conn.execute("DELETE FROM verkehr WHERE minute >= ? AND minute < ?", (von, grenze))
        conn.execute(f"INSERT INTO verkehr({spalten}) SELECT {spalten} FROM _v")
        conn.execute("INSERT OR REPLACE INTO meta(schluessel, wert) VALUES('verdichtet_bis', ?)",
                     (str(grenze),))
    conn.commit()


# ---------------------------------------------------------------- Lesen

def _filter(stunden, lokal):
    bedingung = "v.minute >= ?"
    werte = [jetzt_minute() - int(stunden * 60)]
    if not lokal:
        bedingung += " AND v.lokal = 0"
    return bedingung, werte


def programme(conn, stunden, lokal):
    bed, werte = _filter(stunden, lokal)
    return [dict(r) for r in conn.execute(f"""
        SELECT p.id, p.name, p.schluessel, SUM(v.raus) AS raus, SUM(v.rein) AS rein,
               SUM(v.verbindungen) AS verbindungen, COUNT(DISTINCT v.ziel) AS ziele,
               MAX(v.minute) AS zuletzt
        FROM verkehr v JOIN programme p ON p.id = v.programm
        WHERE {bed}
        GROUP BY p.id ORDER BY SUM(v.raus) + SUM(v.rein) DESC""", werte)]


def ziele(conn, programm_id, stunden, lokal):
    bed, werte = _filter(stunden, lokal)
    zeilen = [dict(r) for r in conn.execute(f"""
        SELECT v.ziel, GROUP_CONCAT(DISTINCT v.proto || '/' || v.port) AS ports,
               MAX(v.ip) AS ip, SUM(v.raus) AS raus, SUM(v.rein) AS rein,
               SUM(v.verbindungen) AS verbindungen, MAX(v.minute) AS zuletzt,
               MAX(v.lokal) AS lokal
        FROM verkehr v WHERE v.programm = ? AND {bed}
        GROUP BY v.ziel ORDER BY SUM(v.raus) + SUM(v.rein) DESC""", [programm_id] + werte)]
    erstmals = dict(conn.execute(
        "SELECT ziel, MIN(minute) FROM verkehr WHERE programm = ? GROUP BY ziel",
        (programm_id,)).fetchall())
    for z in zeilen:
        z["erstmals"] = erstmals.get(z["ziel"])
    return zeilen


def aktive_minuten(conn, stunden, lokal, programm_id=None):
    """{(programm_id, ziel): [minute, ...]} aufsteigend."""
    bed, werte = _filter(stunden, lokal)
    if programm_id is not None:
        bed += " AND v.programm = ?"
        werte.append(programm_id)
    erg = {}
    for prog, ziel, minute in conn.execute(f"""
            SELECT DISTINCT v.programm, v.ziel, v.minute FROM verkehr v
            WHERE {bed} ORDER BY v.programm, v.ziel, v.minute""", werte):
        erg.setdefault((prog, ziel), []).append(minute)
    return erg


def summen_je_paar(conn, stunden, lokal):
    bed, werte = _filter(stunden, lokal)
    return {(r[0], r[1]): r for r in conn.execute(f"""
        SELECT v.programm, v.ziel, SUM(v.raus), SUM(v.rein), MAX(v.minute),
               GROUP_CONCAT(DISTINCT v.proto || '/' || v.port), MAX(v.ip)
        FROM verkehr v WHERE {bed} GROUP BY v.programm, v.ziel""", werte)}


def verlauf(conn, programm_id, ziel, stunden):
    werte = [programm_id, jetzt_minute() - int(stunden * 60)]
    zusatz = ""
    if ziel:
        zusatz = " AND ziel = ?"
        werte.append(ziel)
    return [list(r) for r in conn.execute(f"""
        SELECT minute, SUM(raus), SUM(rein) FROM verkehr
        WHERE programm = ? AND minute >= ?{zusatz}
        GROUP BY minute ORDER BY minute""", werte)]


def ptr_namen(conn, ips):
    if not ips:
        return {}
    platz = ",".join("?" * len(ips))
    return dict(conn.execute(f"SELECT ip, name FROM ptr WHERE ip IN ({platz})", list(ips)))


def ips_fuer_ziel(conn, ziel):
    return [r[0] for r in conn.execute("SELECT ip FROM dns WHERE ziel = ?", (ziel,))]


# ---------------------------------------------------------------- Statistik

def monate(conn):
    return [r[0] for r in conn.execute("SELECT DISTINCT substr(tag, 1, 7) FROM tage ORDER BY 1 DESC")]


def statistik(conn, monat, lokal):
    """Tages- und Programmsummen eines Monats (YYYY-MM)."""
    raus = "raus + raus_lokal" if lokal else "raus"
    rein = "rein + rein_lokal" if lokal else "rein"
    tage = [list(r) for r in conn.execute(f"""
        SELECT tag, SUM({raus}), SUM({rein}) FROM tage WHERE tag LIKE ? GROUP BY tag ORDER BY tag""",
        (monat + "-%",))]
    progs = [dict(r) for r in conn.execute(f"""
        SELECT p.id, p.name, p.schluessel, SUM({raus}) AS raus, SUM({rein}) AS rein
        FROM tage t JOIN programme p ON p.id = t.programm WHERE t.tag LIKE ?
        GROUP BY p.id HAVING SUM({raus}) + SUM({rein}) > 0
        ORDER BY SUM({raus}) + SUM({rein}) DESC""", (monat + "-%",))]
    return {"monat": monat, "tage": tage, "programme": progs}


# ---------------------------------------------------------------- Meldungen

def meldung(conn, art, titel, text, programm=None, ziel=None, daten=None):
    conn.execute("INSERT INTO meldungen(zeit, art, titel, text, programm, ziel, daten) VALUES(?,?,?,?,?,?,?)",
                 (int(time.time()), art, titel, text, programm, ziel,
                  json.dumps(daten, ensure_ascii=False) if daten is not None else None))


def meldungen(conn, anzahl=300):
    return [dict(r) for r in conn.execute("""
        SELECT m.*, p.schluessel, p.name FROM meldungen m LEFT JOIN programme p ON p.id = m.programm
        ORDER BY m.id DESC LIMIT ?""", (anzahl,))]
