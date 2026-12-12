"""Offene Ports: welche Programme nehmen eingehende Verbindungen an, und lässt die
Windows-Firewall sie durch?"""
import ctypes
import ctypes.wintypes as wt
import json
import os
import socket
import subprocess
import threading
import time

from .prozesse import ProzessAufloeser, httpsys_ports, system_bereich

iphlpapi = ctypes.WinDLL("iphlpapi")
iphlpapi.GetExtendedTcpTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.DWORD), wt.BOOL, wt.ULONG,
                                         ctypes.c_int, wt.ULONG]
iphlpapi.GetExtendedUdpTable.argtypes = iphlpapi.GetExtendedTcpTable.argtypes

TCP_TABLE_OWNER_PID_LISTENER = 3
UDP_TABLE_OWNER_PID = 1
AF_INET, AF_INET6 = 2, 23


def _tabelle(funktion, familie, klasse):
    groesse = wt.DWORD(0)
    funktion(None, ctypes.byref(groesse), False, familie, klasse, 0)
    for _ in range(3):
        puffer = ctypes.create_string_buffer(groesse.value + 4096)
        groesse = wt.DWORD(len(puffer))
        if funktion(puffer, ctypes.byref(groesse), False, familie, klasse, 0) == 0:
            return puffer.raw
    return b""


def _port(dw):
    return socket.ntohs(dw & 0xFFFF)


def lauschende_sockets():
    """[(proto, adresse, port, pid)] für TCP-Listener und UDP-Endpunkte (IPv4 + IPv6)."""
    import struct
    erg = []
    for familie in (AF_INET, AF_INET6):
        roh = _tabelle(iphlpapi.GetExtendedTcpTable, familie, TCP_TABLE_OWNER_PID_LISTENER)
        if roh:
            n = struct.unpack_from("<I", roh)[0]
            if familie == AF_INET:  # dwState, LocalAddr, LocalPort, RemoteAddr, RemotePort, Pid
                for i in range(n):
                    _s, addr, port, _ra, _rp, pid = struct.unpack_from("<6I", roh, 4 + i * 24)
                    erg.append(("tcp", socket.inet_ntoa(struct.pack("<I", addr)), _port(port), pid))
            else:  # LocalAddr[16], ScopeId, LocalPort, RemoteAddr[16], RemoteScope, RemotePort, State, Pid
                for i in range(n):
                    o = 4 + i * 56
                    addr = socket.inet_ntop(socket.AF_INET6, roh[o:o + 16])
                    port, = struct.unpack_from("<I", roh, o + 20)
                    pid, = struct.unpack_from("<I", roh, o + 52)
                    erg.append(("tcp", addr, _port(port), pid))
        roh = _tabelle(iphlpapi.GetExtendedUdpTable, familie, UDP_TABLE_OWNER_PID)
        if roh:
            n = struct.unpack_from("<I", roh)[0]
            if familie == AF_INET:  # LocalAddr, LocalPort, Pid
                for i in range(n):
                    addr, port, pid = struct.unpack_from("<3I", roh, 4 + i * 12)
                    erg.append(("udp", socket.inet_ntoa(struct.pack("<I", addr)), _port(port), pid))
            else:  # LocalAddr[16], ScopeId, LocalPort, Pid
                for i in range(n):
                    o = 4 + i * 28
                    addr = socket.inet_ntop(socket.AF_INET6, roh[o:o + 16])
                    port, pid = struct.unpack_from("<2I", roh, o + 20)
                    erg.append(("udp", addr, _port(port), pid))
    return erg


# ---------------------------------------------------------------- Firewall-Regeln lesen

FIREWALL_SKRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$fw = New-Object -ComObject HNetCfg.FwPolicy2
$aktuell = $fw.CurrentProfileTypes
$profile = @()
foreach ($p in 1, 2, 4) {
  $profile += [pscustomobject]@{ typ = $p; aktuell = [bool]($aktuell -band $p);
    an = [bool]$fw.FirewallEnabled($p); eingehend = [int]$fw.DefaultInboundAction($p);
    alles_blocken = [bool]$fw.BlockAllInboundTraffic($p) }
}
$voll = $true
$app = @{}; foreach ($f in Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -All) { $app[$f.InstanceID] = $f }
$svc = @{}; foreach ($f in Get-NetFirewallServiceFilter -PolicyStore ActiveStore -All) { $svc[$f.InstanceID] = $f }
$port = @{}; $adr = @{}
try {  # ohne Adminrechte verweigert Windows diese beiden Abfragen
  $ErrorActionPreference = 'Stop'
  foreach ($f in Get-NetFirewallPortFilter -PolicyStore ActiveStore -All) { $port[$f.InstanceID] = $f }
  foreach ($f in Get-NetFirewallAddressFilter -PolicyStore ActiveStore -All) { $adr[$f.InstanceID] = $f }
} catch { $voll = $false }
$ErrorActionPreference = 'SilentlyContinue'
$regeln = foreach ($r in Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True) {
  $id = $r.Name; $a = $app[$id]; $s = $svc[$id]; $p = $port[$id]; $d = $adr[$id]
  [pscustomobject]@{ n = $r.DisplayName; a = [string]$r.Action; prof = [int]$r.Profile; owner = [bool]$r.Owner;
    app = [string]$a.Program; pkg = [string]$a.Package; svc = [string]$s.Service;
    p = [string]$p.Protocol; lp = (@($p.LocalPort) -join ','); ra = (@($d.RemoteAddress) -join ',') }
}
[pscustomobject]@{ profile = $profile; regeln = @($regeln); voll = $voll } | ConvertTo-Json -Depth 3 -Compress
"""


def firewall_lesen():
    erg = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", FIREWALL_SKRIPT],
                         capture_output=True, timeout=120, creationflags=subprocess.CREATE_NO_WINDOW)
    return json.loads(erg.stdout.decode("utf-8", "replace") or "{}")


def _port_passt(lp, port):
    if not lp or lp in ("*", "Any"):
        return True
    for teil in str(lp).split(","):
        teil = teil.strip()
        if "-" in teil:
            a, _, b = teil.partition("-")
            if a.isdigit() and b.isdigit() and int(a) <= port <= int(b):
                return True
        elif teil.isdigit() and int(teil) == port:
            return True
    return False


def bewerten(regeln, profil_maske, pfad, dienst, proto, port):
    """Ergebnis der Firewall für eine eingehende Verbindung: (erlaubt, regelname, entfernte_adressen)."""
    """regeln aus firewall_lesen (NetSecurity-Werte: Action Allow/Block, Program 'Any' …)."""
    pfad_klein = (pfad or "").lower()
    dienste = [d.lower() for d in (dienst or "").split(",") if d]
    passend_block, passend_erlaubt = None, None
    for r in regeln:
        if not ((r.get("prof") or 7) & profil_maske):
            continue
        if r.get("owner") or (r.get("pkg") or "") not in ("", "Any"):
            continue  # Regel gilt nur für eine bestimmte Store-App
        p = (r.get("p") or "Any").upper()
        if p not in ("ANY", proto.upper(), "6" if proto == "tcp" else "17"):
            continue
        app = r.get("app") or "Any"
        if app != "Any" and os.path.expandvars(app).lower() != pfad_klein:
            continue
        svc = r.get("svc") or "Any"
        if svc == "*" and not dienste:
            continue
        if svc not in ("Any", "*") and svc.lower() not in dienste:
            continue
        if p != "ANY" and not _port_passt(r.get("lp"), port):
            continue
        ra = r.get("ra") or "Any"
        if r.get("a") == "Block" and passend_block is None:
            # Sperren nur für bestimmte Gegenstellen blockieren nicht alles
            if ra in ("Any", "*"):
                passend_block = r
        elif r.get("a") == "Allow" and passend_erlaubt is None:
            passend_erlaubt = r
    if passend_block:
        return False, passend_block.get("n"), None
    if passend_erlaubt:
        ra = passend_erlaubt.get("ra") or "Any"
        return True, passend_erlaubt.get("n"), "*" if ra == "Any" else ra
    return False, None, None


class OffenePorts:
    def __init__(self):
        self._prozesse = ProzessAufloeser()
        self._fw = None
        self._fw_zeit = 0
        self._lock = threading.Lock()

    def _firewall(self):
        with self._lock:
            if self._fw is None or time.time() - self._fw_zeit > 60:
                self._fw = firewall_lesen()
                self._fw_zeit = time.time()
            return self._fw

    def liste(self, alle=False):
        httpsys = httpsys_ports()
        gruppen = {}
        for proto, adresse, port, pid in lauschende_sockets():
            nur_lokal = adresse in ("127.0.0.1", "::1") or adresse.startswith("127.")
            if not alle and (nur_lokal or (proto == "udp" and port >= 49152)):
                continue
            if pid == 4:
                schluessel = "System|" + system_bereich(port, 0, httpsys)
            else:
                schluessel = self._prozesse.programm(pid, unbekannt=f"Unbekannt (PID {pid})")
            g = gruppen.setdefault((schluessel, proto, port), {"schluessel": schluessel, "proto": proto,
                                                               "port": port, "adressen": [], "pid": pid})
            if adresse not in g["adressen"]:
                g["adressen"].append(adresse)
        fw = self._firewall()
        profile = fw.get("profile", [])
        for p in profile:
            p["name"] = {1: "Domäne", 2: "Privat", 4: "Öffentlich"}.get(p.get("typ"), str(p.get("typ")))
        maske = sum(p["typ"] for p in profile if p.get("aktuell")) or 7
        aus = any(p.get("aktuell") and not p.get("an") for p in profile)
        alles_zu = any(p.get("aktuell") and p.get("alles_blocken") for p in profile)
        regeln = fw.get("regeln", [])
        erg = []
        for g in gruppen.values():
            pfad, _, dienst = g["schluessel"].partition("|")
            nur_lokal = all(a in ("127.0.0.1", "::1") or a.startswith("127.") for a in g["adressen"])
            if pfad == "System":
                pfad, dienst = "System", None
            erlaubt, regel, von = bewerten(regeln, maske, pfad, dienst, g["proto"], g["port"])
            if not fw.get("voll") and not aus:
                zustand, text = ("lokal", "nur von diesem PC erreichbar") if nur_lokal else \
                    ("unbekannt", "Firewall-Bewertung nur mit Administratorrechten möglich")
            elif aus:
                zustand, text = "offen", "Firewall ist AUS – von außen erreichbar"
            elif nur_lokal:
                zustand, text = "lokal", "nur von diesem PC erreichbar"
            elif alles_zu:
                zustand, text = "zu", "blockiert (alle eingehenden Verbindungen gesperrt)"
            elif erlaubt:
                bereich = {"*": "von überall", "LocalSubnet": "nur aus dem lokalen Netz"}.get(von, f"von {von}")
                zustand, text = ("lokalnetz" if von == "LocalSubnet" else "offen"), f"erlaubt {bereich} (Regel „{regel}“)"
            elif regel:
                zustand, text = "zu", f"blockiert (Regel „{regel}“)"
            else:
                zustand, text = "zu", "blockiert (keine Freigabe)"
            g.update(zustand=zustand, firewall=text, nur_lokal=nur_lokal)
            erg.append(g)
        rang = {"offen": 0, "lokalnetz": 1, "unbekannt": 2, "zu": 3, "lokal": 4}
        erg.sort(key=lambda g: (rang[g["zustand"]], g["schluessel"].lower(), g["port"]))
        return {"ports": erg, "profile": profile, "firewall_aus": aus, "voll": bool(fw.get("voll"))}
