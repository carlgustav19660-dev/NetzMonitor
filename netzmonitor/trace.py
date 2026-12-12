"""Schneller Traceroute: IPv4 über die Windows-ICMP-API (alle Hops parallel, ohne Adminrechte),
IPv6 über tracert."""
import ctypes
import ctypes.wintypes as wt
import ipaddress
import re
import socket
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)

IP_SUCCESS = 0
IP_DEST_HOST_UNREACHABLE = 11003
IP_DEST_PORT_UNREACHABLE = 11005
IP_TTL_EXPIRED_TRANSIT = 11013
ANTWORT_STATUS = {IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT, IP_DEST_HOST_UNREACHABLE, IP_DEST_PORT_UNREACHABLE}


class IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p)]


class ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [("Address", ctypes.c_uint32), ("Status", wt.ULONG), ("RoundTripTime", wt.ULONG),
                ("DataSize", wt.USHORT), ("Reserved", wt.USHORT), ("Data", ctypes.c_void_p),
                ("Options", IP_OPTION_INFORMATION)]


iphlpapi.IcmpCreateFile.restype = wt.HANDLE
iphlpapi.IcmpCloseHandle.argtypes = [wt.HANDLE]
iphlpapi.IcmpSendEcho.argtypes = [wt.HANDLE, ctypes.c_uint32, ctypes.c_void_p, wt.WORD,
                                  ctypes.POINTER(IP_OPTION_INFORMATION), ctypes.c_void_p,
                                  wt.DWORD, wt.DWORD]
iphlpapi.IcmpSendEcho.restype = wt.DWORD

NUTZDATEN = b"NetzMonitor-Trace-0123456789abcdef"


def _sonde(ziel, ttl, timeout_ms):
    """Ein ICMP-Echo mit gegebener TTL. Liefert (antwort_ip, status, ms) oder None."""
    h = iphlpapi.IcmpCreateFile()
    if not h or h == wt.HANDLE(-1).value:
        raise OSError("IcmpCreateFile fehlgeschlagen")
    try:
        optionen = IP_OPTION_INFORMATION(Ttl=ttl)
        puffer = ctypes.create_string_buffer(ctypes.sizeof(ICMP_ECHO_REPLY) + len(NUTZDATEN) + 128)
        ziel_int = struct.unpack("<I", socket.inet_aton(ziel))[0]
        t0 = time.perf_counter()
        iphlpapi.IcmpSendEcho(h, ziel_int, NUTZDATEN, len(NUTZDATEN), ctypes.byref(optionen),
                              puffer, len(puffer), timeout_ms)
        ms = (time.perf_counter() - t0) * 1000
        antwort = ICMP_ECHO_REPLY.from_buffer(puffer)
        # Auch bei Rückgabe 0 (TTL abgelaufen) steht die Antwort ggf. im Puffer.
        if antwort.Address and antwort.Status in ANTWORT_STATUS:
            ip = socket.inet_ntoa(struct.pack("<I", antwort.Address))
            return ip, antwort.Status, round(antwort.RoundTripTime if antwort.Status == IP_SUCCESS else ms, 1)
        return None
    finally:
        iphlpapi.IcmpCloseHandle(h)


def _trace_v4(ziel, max_hops, timeout_ms):
    ergebnisse = {}

    def runde(ttls):
        with ThreadPoolExecutor(max_workers=len(ttls)) as pool:
            futures = {}
            for ttl in ttls:
                futures[ttl] = pool.submit(_sonde, ziel, ttl, timeout_ms)
                time.sleep(0.015)  # Router begrenzen ICMP-Antworten; leicht staffeln
            for ttl, f in futures.items():
                r = f.result()
                if r:
                    ergebnisse[ttl] = r

    runde(list(range(1, max_hops + 1)))
    ende = min((t for t, r in ergebnisse.items() if r[0] == ziel), default=None)
    # Zweiter Versuch nur für Lücken bis kurz hinter den letzten antwortenden Hop
    obergrenze = ende or min(max_hops, max(ergebnisse, default=0) + 2)
    fehlend = [t for t in range(1, obergrenze + 1) if t not in ergebnisse]
    if fehlend:
        runde(fehlend)  # zweiter Versuch für stumme Hops
        ende = min((t for t, r in ergebnisse.items() if r[0] == ziel), default=ende)

    letzter = ende or max((t for t in ergebnisse), default=0)
    hops = []
    for ttl in range(1, letzter + 1):
        r = ergebnisse.get(ttl)
        hops.append({"hop": ttl, "ip": r[0] if r else None, "ms": r[2] if r else None})
    return hops, ende is not None


def _trace_v6(ziel, max_hops):
    erg = subprocess.run(["tracert", "-d", "-6", "-h", str(max_hops), "-w", "800", ziel],
                         capture_output=True, timeout=120, creationflags=subprocess.CREATE_NO_WINDOW)
    text = erg.stdout.decode("cp850", "replace")
    hops = []
    for zeile in text.splitlines():
        m = re.match(r"\s*(\d+)\s+(.*)$", zeile)
        if not m:
            continue
        teile = m.group(2).split()
        ip = teile[-1] if teile and ":" in teile[-1] else None
        zeiten = [int(z) for z in re.findall(r"(\d+)\s*ms", m.group(2))]
        hops.append({"hop": int(m.group(1)), "ip": ip, "ms": min(zeiten) if zeiten else None})
    erreicht = bool(hops) and hops[-1]["ip"] == ziel
    return hops, erreicht


def trace(ziel, max_hops=30, timeout_ms=1200):
    """Liefert {'ziel', 'erreicht', 'hops': [{'hop','ip','ms'}]}"""
    adresse = ipaddress.ip_address(ziel)
    if adresse.version == 4:
        hops, erreicht = _trace_v4(str(adresse), max_hops, timeout_ms)
    else:
        hops, erreicht = _trace_v6(str(adresse), max_hops)
    return {"ziel": str(adresse), "erreicht": erreicht, "hops": hops}
