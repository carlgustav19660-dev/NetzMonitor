"""Verbindungen durchsuchen: alles Aufgezeichnete nach Text, Programm, Port und Zeitraum filtern – und eine
einzelne Verbindung (Programm + Ziel + Port) im Detail ansehen."""
import time

MAX_TREFFER = 500


def suchen(conn, text="", stunden=24, programm=0, port=0, lokal=0):
    """Zusammengefasst je Programm, Ziel, Port und Protokoll. lokal: 0 = nur Internet, 1 = auch lokales Netz,
    2 = nur lokales Netz. Gibt (treffer, gesamt) zurück – treffer höchstens MAX_TREFFER, neueste zuerst."""
    ab = int(time.time() // 60 - stunden * 60)
    bed, werte = ["v.minute >= ?"], [ab]
    text = (text or "").strip()
    if text:
        muster = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        bed.append("(v.ziel LIKE ? ESCAPE '\\' OR v.ip LIKE ? ESCAPE '\\' OR p.name LIKE ? ESCAPE '\\' "
                   "OR p.schluessel LIKE ? ESCAPE '\\')")
        werte += [muster] * 4
    if programm:
        bed.append("v.programm = ?")
        werte.append(programm)
    if port:
        bed.append("v.port = ?")
        werte.append(port)
    if lokal == 0:
        bed.append("v.lokal = 0")
    elif lokal == 2:
        bed.append("v.lokal = 1")
    sql = f"""SELECT v.programm, p.schluessel, p.name, v.ziel, v.port, v.proto, MAX(v.ip) AS ip, MAX(v.lokal) AS lokal,
                     SUM(v.raus) AS raus, SUM(v.rein) AS rein, SUM(v.verbindungen) AS verbindungen,
                     COUNT(*) AS minuten, MIN(v.minute) AS erstmals, MAX(v.minute) AS zuletzt
              FROM verkehr v JOIN programme p ON p.id = v.programm
              WHERE {' AND '.join(bed)}
              GROUP BY v.programm, v.ziel, v.port, v.proto
              ORDER BY zuletzt DESC"""
    zeilen = [dict(r) for r in conn.execute(sql, werte)]
    return zeilen[:MAX_TREFFER], len(zeilen)


def verbindung(conn, programm, ziel, port=None, proto=None, stunden=24 * 7):
    """Details einer Verbindung: Aktivität je Minute, benutzte IP-Adressen, DNS-Zuordnungen, Namen."""
    ab = int(time.time() // 60 - stunden * 60)
    bed, werte = ["programm = ?", "ziel = ?", "minute >= ?"], [programm, ziel, ab]
    if port:
        bed.append("port = ?")
        werte.append(port)
    if proto:
        bed.append("proto = ?")
        werte.append(proto)
    wo = " AND ".join(bed)
    minuten = [list(r) for r in conn.execute(
        f"SELECT minute, SUM(raus), SUM(rein) FROM verkehr WHERE {wo} GROUP BY minute ORDER BY minute", werte)]
    ips = [dict(r) for r in conn.execute(
        f"""SELECT ip, MIN(minute) AS erstmals, MAX(minute) AS zuletzt, SUM(raus) AS raus, SUM(rein) AS rein
            FROM verkehr WHERE {wo} GROUP BY ip ORDER BY zuletzt DESC""", werte)]
    ports = [dict(r) for r in conn.execute(
        """SELECT port, proto, SUM(raus) AS raus, SUM(rein) AS rein, MAX(minute) AS zuletzt FROM verkehr
           WHERE programm = ? AND ziel = ? AND minute >= ? GROUP BY port, proto ORDER BY zuletzt DESC""",
        (programm, ziel, ab))]
    andere = [dict(r) for r in conn.execute(
        """SELECT p.id AS programm, p.name, p.schluessel, SUM(v.raus) AS raus, SUM(v.rein) AS rein, MAX(v.minute) AS zuletzt
           FROM verkehr v JOIN programme p ON p.id = v.programm
           WHERE v.ziel = ? AND v.programm != ? AND v.minute >= ? GROUP BY p.id ORDER BY zuletzt DESC LIMIT 20""",
        (ziel, programm, ab))]
    dns = [dict(r) for r in conn.execute(
        "SELECT ziel, ip, zeit FROM dns WHERE ziel = ? ORDER BY zeit DESC LIMIT 50", (ziel,))]
    if ips:
        platz = ",".join("?" * len(ips))
        namen_fuer_ip = [dict(r) for r in conn.execute(
            f"SELECT DISTINCT ziel, ip FROM dns WHERE ip IN ({platz}) AND ziel != ? LIMIT 30",
            [i["ip"] for i in ips] + [ziel])]
    else:
        namen_fuer_ip = []
    prog = conn.execute("SELECT id, name, schluessel FROM programme WHERE id = ?", (programm,)).fetchone()
    return {"programm": dict(prog) if prog else None, "ziel": ziel, "port": port, "proto": proto,
            "minuten": minuten, "ips": ips, "ports": ports, "andere_programme": andere, "dns": dns,
            "weitere_namen": namen_fuer_ip}
