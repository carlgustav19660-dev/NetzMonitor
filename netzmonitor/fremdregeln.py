"""Firewall-Regeln, die nicht von NetzMonitor und nicht von Windows selbst stammen.

Dazu gehören Regeln, die man von Hand angelegt hat, Regeln anderer Programme (VPN, Spiele)
und die Regeln aus der Windows-Rückfrage „Zugriff zulassen?“. Die Windows-eigenen Regeln
erkennt man an ihrer Gruppe (EmbedCtxt) – die bleiben außen vor.

Gelesen wird direkt aus der Registry (schnell, ohne Adminrechte). Geändert wird über
PowerShell (Set-/Remove-NetFirewallRule) anhand der eindeutigen Regel-ID.
"""
import ctypes
import hashlib
import json
import os
import subprocess
import time
import winreg

SCHLUESSEL = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
PROTOKOLLE = {"6": "TCP", "17": "UDP", "1": "ICMPv4", "58": "ICMPv6"}
PROFILE = {"Domain": "Domäne", "Private": "Privat", "Public": "Öffentlich"}


def _text(wert):
    """'@datei.dll,-123'-Verweise in lesbaren Text auflösen."""
    if not wert or not wert.startswith("@"):
        return wert
    puffer = ctypes.create_unicode_buffer(512)
    try:
        if ctypes.windll.shlwapi.SHLoadIndirectString(wert, puffer, 512, None) == 0:
            return puffer.value
    except OSError:
        pass
    return wert


def regel_lesen(regel_id, wert):
    """Registry-Wert ('v2.33|Action=Block|…') in ein Wörterbuch umwandeln."""
    felder = {}
    for teil in wert.split("|")[1:]:
        if "=" in teil:
            k, _, v = teil.partition("=")
            felder.setdefault(k, []).append(v)
    eins = lambda k: (felder.get(k) or [None])[0]  # noqa: E731
    adressen = felder.get("RA4", []) + felder.get("RA6", [])
    ports = felder.get("RPort", []) + [f"lokal {p}" for p in felder.get("LPort", [])]
    return {
        "id": regel_id,
        "name": _text(eins("Name")) or regel_id,
        "beschreibung": _text(eins("Desc")) or "",
        "aktion": "sperren" if eins("Action") == "Block" else "erlauben",
        "richtung": "aus" if eins("Dir") == "Out" else "ein",
        "aktiv": eins("Active") == "TRUE",
        "programm": eins("App") or "",
        "dienst": eins("Svc") or "",
        "protokoll": PROTOKOLLE.get(eins("Protocol") or "", eins("Protocol") or ""),
        "ports": ports,
        "adressen": adressen,
        "profile": [PROFILE.get(p, p) for p in felder.get("Profile", [])],
        "rueckfrage": "Query User" in regel_id,  # beim Windows-Dialog „Zugriff zulassen?“ entstanden
        "windows": "EmbedCtxt" in felder,
    }


def alle_werte():
    """{regel_id: registry-wert} aller Firewall-Regeln (auch Windows-eigene)."""
    erg = {}
    try:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SCHLUESSEL)
    except OSError:
        return erg
    with k:
        i = 0
        while True:
            try:
                regel_id, wert, _typ = winreg.EnumValue(k, i)
            except OSError:
                break
            i += 1
            if isinstance(wert, str):
                erg[regel_id] = wert
    return erg


def ids_zum_namen(name):
    """Regel-IDs mit diesem Anzeigenamen (Namen sind nicht eindeutig)."""
    return [rid for rid, wert in alle_werte().items() if regel_lesen(rid, wert)["name"] == name]


def aufgaben_name(regel_id):
    return "Einschalten " + hashlib.sha1(regel_id.encode("utf-8")).hexdigest()[:12]


def liste(praefix="NetzMonitor"):
    """Alle Regeln ohne Windows-Gruppe, ohne NetzMonitor-Regeln. Sperren zuerst."""
    erg = []
    try:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SCHLUESSEL)
    except OSError:
        return erg
    with k:
        i = 0
        while True:
            try:
                regel_id, wert, _typ = winreg.EnumValue(k, i)
            except OSError:
                break
            i += 1
            if not isinstance(wert, str):
                continue
            r = regel_lesen(regel_id, wert)
            if r["windows"] or r["name"].startswith(praefix):
                continue
            erg.append(r)
    erg.sort(key=lambda r: (r["aktion"] != "sperren", r["name"].lower(), r["richtung"]))
    return erg


def _powershell(befehl, regel_id):
    """Regel-ID über eine Umgebungsvariable übergeben (keine Probleme mit Anführungszeichen)."""
    umgebung = dict(os.environ, NM_REGEL=regel_id)
    skript = ("$ErrorActionPreference='Stop'; $n=[System.Management.Automation.WildcardPattern]::Escape($env:NM_REGEL); "
              f"$r=Get-NetFirewallRule -Name $n; if (@($r).Count -ne 1) {{ throw 'Regel nicht gefunden' }}; {befehl}")
    erg = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", skript],
                         capture_output=True, env=umgebung, creationflags=subprocess.CREATE_NO_WINDOW, timeout=60)
    if erg.returncode != 0:
        text = erg.stderr.decode("cp850", "replace").strip().splitlines()
        raise RuntimeError(text[0] if text else "PowerShell-Fehler")


def _pruefen(regel_id, praefix="NetzMonitor"):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SCHLUESSEL) as k:
            wert, _ = winreg.QueryValueEx(k, regel_id)
    except OSError:
        raise ValueError("Regel nicht gefunden – bitte neu laden.") from None
    r = regel_lesen(regel_id, wert)
    if r["windows"]:
        raise ValueError("Windows-eigene Regeln werden hier nicht geändert.")
    if r["name"].startswith(praefix):
        raise ValueError("NetzMonitor-Regeln bitte über ihre eigene Zeile ändern.")
    return wert


def umschalten(regel_id, an):
    _pruefen(regel_id)
    _powershell(f"$r | Set-NetFirewallRule -Enabled {'True' if an else 'False'}", regel_id)


def befristet_ausschalten(regel_id, dauer, db_pfad):
    """Regel ausschalten und nach Ablauf (oder beim Neustart) automatisch wieder einschalten."""
    from . import ablauf, datenbank
    bis, bis_neustart = ablauf.dauer_auswerten(dauer)
    if not (bis or bis_neustart):
        raise ValueError("Dauer fehlt")
    wert = _pruefen(regel_id)
    umschalten(regel_id, False)
    befehl = ("$n=[System.Management.Automation.WildcardPattern]::Escape('" + regel_id.replace("'", "''") +
              "'); Set-NetFirewallRule -Name $n -Enabled True")
    ablauf.aufgabe_anlegen(aufgaben_name(regel_id), "powershell.exe",
                           "-NoProfile -NonInteractive -Command \"" + befehl.replace('"', '\\"') + "\"",
                           bis, bis_neustart)
    conn = datenbank.verbinden(db_pfad)
    try:
        conn.execute("INSERT OR REPLACE INTO befristet_aus VALUES(?,?,?,?)",
                     (regel_id, regel_lesen(regel_id, wert)["name"], bis, bis_neustart))
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------- Wiederherstellen (Regelwächter)

_EINFACH = {"Name": "DisplayName", "Desc": "Description", "EmbedCtxt": "Group", "App": "Program", "Svc": "Service",
            "LUOwn": "Owner", "LUAuth": "LocalUser", "RMauth": "RemoteMachine", "AppPkgId": "Package"}
_LISTEN = {"LPort": "LocalPort", "LPort2_10": "LocalPort", "RPort": "RemotePort", "RPort2_10": "RemotePort",
           "LA4": "LocalAddress", "LA6": "LocalAddress", "RA4": "RemoteAddress", "RA6": "RemoteAddress",
           "ICMP4": "IcmpType", "ICMP6": "IcmpType", "Profile": "Profile", "IFType": "InterfaceType"}
_OHNE_WIRKUNG = {"Platform", "Platform2", "PCross", "PFN", "TTK", "TTK2_22", "TTK2_27", "TTK2_28", "Security"}


def parameter_aus_wert(regel_id, wert):
    """Registry-Wert → Parameter für New-NetFirewallRule (gleiche Regel-ID)."""
    p = {"Name": regel_id, "Enabled": "False", "Profile": []}
    for teil in wert.split("|")[1:]:
        if "=" not in teil:
            continue
        k, _, v = teil.partition("=")
        if k == "Action":
            p["Action"] = "Block" if v == "Block" else "Allow"
        elif k == "Active":
            p["Enabled"] = "True" if v == "TRUE" else "False"
        elif k == "Dir":
            p["Direction"] = "Outbound" if v == "Out" else "Inbound"
        elif k == "Protocol":
            p["Protocol"] = v
        elif k == "Edge":
            p["EdgeTraversalPolicy"] = "Allow" if v == "TRUE" else "Block"
        elif k == "Defer":
            p["EdgeTraversalPolicy"] = "DeferToApp" if v == "App" else "DeferToUser"
        elif k in _EINFACH:
            p[_EINFACH[k]] = _text(v) if k in ("Name", "Desc") else v
        elif k in _LISTEN:
            p.setdefault(_LISTEN[k], []).append(v)
        elif k in ("RA42", "RA62", "LA42", "LA62", "LPort2_20", "RPort2_20"):  # neuere Schlüsselwörter (Play To)
            ziel = {"R": "RemoteAddress", "L": "LocalAddress"}[k[0]] if "A" in k[:2] else                 ("LocalPort" if k[0] == "L" else "RemotePort")
            p.setdefault(ziel, []).append({"Ply2Renders": "PlayToDevice", "Ply2Disc": "PlayToDiscovery"}.get(v, v))
        elif k in _OHNE_WIRKUNG:
            continue
        else:
            raise ValueError(f"Die Regel enthält eine Einstellung ({k}), die NetzMonitor nicht wiederherstellen kann.")
    if not p["Profile"]:
        p["Profile"] = ["Any"]
    return p


def wiederherstellen(regel_id, wert):
    """Regel aus dem gespeicherten Registry-Wert neu anlegen (nach Löschen oder Änderung)."""
    p = parameter_aus_wert(regel_id, wert)
    umgebung = dict(os.environ, NM_P=json.dumps(p, ensure_ascii=False), NM_REGEL=regel_id)
    skript = ("$ErrorActionPreference='Stop'; $h=@{}; ($env:NM_P | ConvertFrom-Json).psobject.properties | "
              "ForEach-Object { $h[$_.Name] = $_.Value }; "
              "$n=[System.Management.Automation.WildcardPattern]::Escape($env:NM_REGEL); "
              "Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue | Remove-NetFirewallRule; "
              "New-NetFirewallRule @h | Out-Null")
    erg = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", skript],
                         capture_output=True, env=umgebung, creationflags=subprocess.CREATE_NO_WINDOW, timeout=60)
    if erg.returncode != 0:
        text = erg.stderr.decode("cp850", "replace").strip().splitlines()
        raise RuntimeError(text[0] if text else "PowerShell-Fehler")


def loeschen_ohne_pruefung(regel_id):
    """Für den Regelwächter: neu aufgetauchte Regel entfernen (auch Windows-Gruppen-Regeln)."""
    _powershell("$r | Remove-NetFirewallRule", regel_id)


def entfernen(regel_id, protokoll_ordner=None):
    """Regel löschen. Der Registry-Wert wird vorher in daten/geloeschte_regeln.txt notiert."""
    wert = _pruefen(regel_id)
    if protokoll_ordner:
        os.makedirs(protokoll_ordner, exist_ok=True)
        with open(os.path.join(protokoll_ordner, "geloeschte_regeln.txt"), "a", encoding="utf-8") as f:
            f.write(json.dumps({"zeit": time.strftime("%Y-%m-%d %H:%M:%S"), "id": regel_id, "wert": wert},
                               ensure_ascii=False) + "\n")
    _powershell("$r | Remove-NetFirewallRule", regel_id)
