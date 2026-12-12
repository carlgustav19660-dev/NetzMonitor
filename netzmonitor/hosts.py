"""Hosts-Datei (C:\\Windows\\System32\\drivers\\etc\\hosts) lesen und bearbeiten.

Ein Eintrag `0.0.0.0 domain` sperrt eine Domain für alle Programme (sie wird ins Leere aufgelöst).
Ausgeschaltete Einträge bleiben als Kommentar mit der Markierung `#[NetzMonitor aus] ` erhalten
und lassen sich wieder einschalten. Alles andere in der Datei (Kommentare, Leerzeilen) bleibt unverändert.
"""
import ctypes
import hashlib
import ipaddress
import os
import re
import shutil
import stat
import threading

PFAD = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
AUS = "#[NetzMonitor aus] "
SPERR_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1", "0:0:0:0:0:0:0:0"}
DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9_-]{1,63}(?<!-)(\.(?!-)[a-z0-9_-]{1,63}(?<!-))*\.?$", re.I)
_lock = threading.Lock()


def ist_domain(text):
    return bool(DOMAIN.match(text or "")) and not _ist_ip(text)


def _ist_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _zeile_lesen(zeile):
    """Eintrag aus einer Zeile: (aktiv, ip, [namen], kommentar) oder None für Kommentar/Leerzeile."""
    aktiv = True
    text = zeile.rstrip("\r\n")
    if text.startswith(AUS):
        aktiv, text = False, text[len(AUS):]
    elif text.lstrip().startswith("#"):
        return None
    inhalt, _, kommentar = text.partition("#")
    teile = inhalt.split()
    if len(teile) < 2 or not _ist_ip(teile[0]):
        return None
    return aktiv, teile[0], teile[1:], kommentar.strip()


def _id(nr, zeile):
    return f"{nr}:{hashlib.sha1(zeile.rstrip(chr(13) + chr(10)).encode('utf-8')).hexdigest()[:10]}"


def lesen(pfad=PFAD):
    with open(pfad, "r", encoding="utf-8", errors="replace", newline="") as f:
        return f.read().splitlines(keepends=True)


def eintraege(pfad=PFAD):
    """Alle Einträge (aktive und von NetzMonitor ausgeschaltete)."""
    try:
        zeilen = lesen(pfad)
    except OSError:
        return []
    erg = []
    for nr, zeile in enumerate(zeilen):
        e = _zeile_lesen(zeile)
        if not e:
            continue
        aktiv, ip, namen, kommentar = e
        erg.append({"id": _id(nr, zeile), "aktiv": aktiv, "ip": ip, "namen": namen, "kommentar": kommentar,
                    "sperre": ip in SPERR_IPS, "von_netzmonitor": "NetzMonitor" in kommentar})
    return erg


def gesperrte_domains(pfad=PFAD):
    """Menge aktiv per Hosts-Datei gesperrter Domains (kleingeschrieben)."""
    return {n.lower().rstrip(".") for e in eintraege(pfad) if e["aktiv"] and e["sperre"] for n in e["namen"]}


def zuordnungen(pfad=PFAD):
    """{ip: name} für aktive Einträge, die auf echte Adressen zeigen (für die Anzeige)."""
    erg = {}
    for e in eintraege(pfad):
        if e["aktiv"] and not e["sperre"]:
            erg.setdefault(e["ip"], e["namen"][0].lower())
    return erg


# ---------------------------------------------------------------- Schreiben

def _dns_leeren():
    try:
        ctypes.windll.dnsapi.DnsFlushResolverCache()
    except (OSError, AttributeError):
        pass


def _schreiben(zeilen, pfad, sicherung_ordner):
    if sicherung_ordner:
        sicherung = os.path.join(sicherung_ordner, "hosts.sicherung")
        if not os.path.exists(sicherung):  # einmalige Sicherung des Originals
            os.makedirs(sicherung_ordner, exist_ok=True)
            shutil.copy2(pfad, sicherung)
    attribute = os.stat(pfad).st_file_attributes if hasattr(os.stat(pfad), "st_file_attributes") else 0
    schreibgeschuetzt = bool(attribute & stat.FILE_ATTRIBUTE_READONLY)
    if schreibgeschuetzt:
        os.chmod(pfad, stat.S_IWRITE | stat.S_IREAD)
    try:
        with open(pfad, "w", encoding="utf-8", newline="") as f:
            f.write("".join(zeilen))
    except PermissionError as fehler:
        raise RuntimeError("Hosts-Datei kann nicht geschrieben werden (Administratorrechte nötig, "
                           "oder ein Virenscanner schützt sie).") from fehler
    finally:
        if schreibgeschuetzt:
            os.chmod(pfad, stat.S_IREAD)
    _dns_leeren()


def _finden(zeilen, eintrag_id):
    nr_text, _, _ = eintrag_id.partition(":")
    try:
        nr = int(nr_text)
    except ValueError:
        raise ValueError("Ungültiger Eintrag") from None
    if nr >= len(zeilen) or _id(nr, zeilen[nr]) != eintrag_id:
        raise ValueError("Die Hosts-Datei wurde inzwischen geändert – bitte neu laden.")
    return nr


def _zeilenende(zeilen):
    return "\r\n" if not zeilen or zeilen[0].endswith("\r\n") else "\n"


def umschalten(eintrag_id, an, pfad=PFAD, sicherung_ordner=None):
    with _lock:
        zeilen = lesen(pfad)
        nr = _finden(zeilen, eintrag_id)
        z = zeilen[nr]
        if an and z.startswith(AUS):
            zeilen[nr] = z[len(AUS):]
        elif not an and not z.startswith(AUS):
            zeilen[nr] = AUS + z
        else:
            return
        _schreiben(zeilen, pfad, sicherung_ordner)


def entfernen(eintrag_id, pfad=PFAD, sicherung_ordner=None):
    with _lock:
        zeilen = lesen(pfad)
        del zeilen[_finden(zeilen, eintrag_id)]
        _schreiben(zeilen, pfad, sicherung_ordner)


def hinzufuegen(domains, ip="0.0.0.0", pfad=PFAD, sicherung_ordner=None, kommentar="NetzMonitor"):
    """Domains eintragen (Standard 0.0.0.0 = sperren). Bereits vorhandene werden übersprungen,
    ausgeschaltete gleiche Einträge wieder eingeschaltet. Gibt die neu eingetragenen Domains zurück."""
    if not _ist_ip(ip):
        raise ValueError("Ungültige IP-Adresse")
    domains = list(dict.fromkeys(d.strip().lower().rstrip(".") for d in domains if d and d.strip()))
    for d in domains:
        if not ist_domain(d):
            raise ValueError(f"Ungültiger Domainname: {d}")
    with _lock:
        zeilen = lesen(pfad)
        vorhanden = {}
        for nr, z in enumerate(zeilen):
            e = _zeile_lesen(z)
            if e:
                for n in e[2]:
                    vorhanden.setdefault(n.lower().rstrip("."), (nr, e))
        neu, geaendert = [], False
        ende = _zeilenende(zeilen)
        for d in domains:
            if d in vorhanden:
                nr, (aktiv, alt_ip, namen, _k) = vorhanden[d]
                if not aktiv and alt_ip == ip and len(namen) == 1:
                    zeilen[nr] = zeilen[nr][len(AUS):]
                    geaendert = True
                    neu.append(d)
                continue
            if zeilen and not zeilen[-1].endswith(("\n", "\r")):
                zeilen[-1] += ende
            zeilen.append(f"{ip}\t{d}\t# {kommentar}{ende}")
            neu.append(d)
            geaendert = True
        if geaendert:
            _schreiben(zeilen, pfad, sicherung_ordner)
        return neu
