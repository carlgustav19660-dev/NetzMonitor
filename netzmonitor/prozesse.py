"""Prozess-ID → Programm (Pfad, Anzeigename, ggf. Windows-Dienst)."""
import ctypes
import ctypes.wintypes as wt
import os
import time

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
kernel32.QueryFullProcessImageNameW.restype = wt.BOOL
kernel32.CloseHandle.argtypes = [wt.HANDLE]


class SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [(n, wt.DWORD) for n in (
        "dwServiceType", "dwCurrentState", "dwControlsAccepted", "dwWin32ExitCode",
        "dwServiceSpecificExitCode", "dwCheckPoint", "dwWaitHint", "dwProcessId",
        "dwServiceFlags")]


class ENUM_SERVICE_STATUS_PROCESSW(ctypes.Structure):
    _fields_ = [("lpServiceName", ctypes.c_wchar_p), ("lpDisplayName", ctypes.c_wchar_p),
                ("ServiceStatusProcess", SERVICE_STATUS_PROCESS)]


advapi32.OpenSCManagerW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD]
advapi32.OpenSCManagerW.restype = wt.HANDLE
advapi32.EnumServicesStatusExW.argtypes = [wt.HANDLE, ctypes.c_int, wt.DWORD, wt.DWORD,
                                           ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD),
                                           ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD),
                                           wt.LPCWSTR]
advapi32.EnumServicesStatusExW.restype = wt.BOOL
advapi32.CloseServiceHandle.argtypes = [wt.HANDLE]


def prozess_pfad(pid):
    if pid == 0:
        return "System Idle"
    if pid == 4:
        return "System"
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        puffer = ctypes.create_unicode_buffer(1024)
        groesse = wt.DWORD(1024)
        if kernel32.QueryFullProcessImageNameW(h, 0, puffer, ctypes.byref(groesse)):
            return puffer.value
        return None
    finally:
        kernel32.CloseHandle(h)


def dienste_je_pid():
    """{pid: [dienstname, ...]} für alle laufenden Win32-Dienste."""
    erg = {}
    scm = advapi32.OpenSCManagerW(None, None, 0x0004)  # SC_MANAGER_ENUMERATE_SERVICE
    if not scm:
        return erg
    try:
        benoetigt, anzahl, fortsetzen = wt.DWORD(0), wt.DWORD(0), wt.DWORD(0)
        advapi32.EnumServicesStatusExW(scm, 0, 0x30, 1, None, 0, ctypes.byref(benoetigt),
                                       ctypes.byref(anzahl), ctypes.byref(fortsetzen), None)
        groesse = benoetigt.value + 8192
        puffer = ctypes.create_string_buffer(groesse)
        fortsetzen = wt.DWORD(0)
        if not advapi32.EnumServicesStatusExW(scm, 0, 0x30, 1, puffer, groesse,
                                              ctypes.byref(benoetigt), ctypes.byref(anzahl),
                                              ctypes.byref(fortsetzen), None):
            return erg
        eintraege = ctypes.cast(puffer, ctypes.POINTER(ENUM_SERVICE_STATUS_PROCESSW))
        for i in range(anzahl.value):
            e = eintraege[i]
            pid = e.ServiceStatusProcess.dwProcessId
            if pid:
                erg.setdefault(pid, []).append(e.lpServiceName)
    finally:
        advapi32.CloseServiceHandle(scm)
    return erg


class ProzessAufloeser:
    """Zwischenspeicher pid → Programmschlüssel.

    Der Schlüssel ist der Pfad; bei svchost.exe wird der Dienst angehängt
    ("C:\\Windows\\System32\\svchost.exe|DiagTrack"), weil sonst alle Dienste
    gleich aussähen.
    """

    GUELTIG_S = 30

    def __init__(self):
        self._cache = {}
        self._dienste = {}
        self._dienste_zeit = 0.0

    def _dienst(self, pid):
        jetzt = time.monotonic()
        if pid not in self._dienste and jetzt - self._dienste_zeit > 5:
            self._dienste = dienste_je_pid()
            self._dienste_zeit = jetzt
        namen = self._dienste.get(pid)
        return ",".join(sorted(namen)) if namen else None

    def programm(self, pid, unbekannt="Unbekannt (beendet)"):
        jetzt = time.monotonic()
        eintrag = self._cache.get(pid)
        if eintrag and jetzt - eintrag[1] < self.GUELTIG_S:
            return eintrag[0]
        pfad = prozess_pfad(pid)
        if pfad is None and self._dienst(pid):
            # Dienstprozess ohne Zugriffsrecht (ohne Adminrechte): als svchost-Dienst benennen
            pfad = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "svchost.exe")
        if pfad is None:
            # Prozess schon beendet: alten Eintrag weiterverwenden, falls vorhanden
            schluessel = eintrag[0] if eintrag else unbekannt
        elif os.path.basename(pfad).lower() == "svchost.exe":
            dienst = self._dienst(pid)
            schluessel = f"{pfad}|{dienst}" if dienst else pfad
        else:
            schluessel = pfad
        self._cache[pid] = (schluessel, jetzt)
        if len(self._cache) > 5000:
            for alt in list(self._cache)[:1000]:
                del self._cache[alt]
        return schluessel


def httpsys_ports():
    """{port: name} für Adressen, die Programme beim Windows-Webserver-Treiber HTTP.sys
    registriert haben (Verkehr läuft sonst unter 'System')."""
    import re
    import subprocess
    try:
        erg = subprocess.run(["netsh", "http", "show", "servicestate", "view=requestq", "verbose=no"],
                             capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    text = erg.stdout.decode("cp850", "replace")
    ports = {}
    # Jede Warteschlange beginnt mit einer nicht eingerückten Zeile
    for block in re.split(r"\n(?=\S)", text):
        pids = [int(p) for p in re.findall(r"\bID:\s*(\d+)", block)]
        dienste = re.findall(r"^\s+(?:Dienste|Services):\s*(.+?)\s*$", block, re.M)
        if dienste:
            name = dienste[0]
        elif pids:
            pfad = prozess_pfad(pids[0])
            name = os.path.basename(pfad) if pfad else f"PID {pids[0]}"
        else:
            continue
        for port in re.findall(r"(?i)https?://[^\s/]*:(\d+)", block):
            ports.setdefault(int(port), name)
    return ports


# Bekannte Ports von Diensten, die im Windows-Kern laufen und daher als 'System' erscheinen
SYSTEM_PORTS = {
    445: "Dateifreigabe (SMB)", 139: "NetBIOS-Sitzungen", 137: "NetBIOS-Namen",
    138: "NetBIOS-Datagramme", 5357: "Geräteerkennung (WSD)", 5358: "Geräteerkennung (WSD)",
    3702: "Geräteerkennung (WS-Discovery)", 2869: "UPnP-Gerätehost", 1900: "UPnP/SSDP",
    5985: "Fernverwaltung (WinRM)", 5986: "Fernverwaltung (WinRM)", 47001: "Fernverwaltung (WinRM)",
    3389: "Remotedesktop", 2049: "NFS", 111: "NFS-Portmapper", 500: "IPsec/VPN (IKE)",
    4500: "IPsec/VPN (IKE)", 1701: "VPN (L2TP)", 1723: "VPN (PPTP)", 53: "DNS", 123: "Zeitabgleich (NTP)",
    9100: "Drucken (RAW)", 515: "Drucken (LPD)", 631: "Drucken (IPP)",
    80: "Webserver HTTP.sys", 443: "Webserver HTTP.sys",
}


def system_bereich(lokaler_port, entfernter_port, httpsys):
    """Ordnet Kernel-Verkehr (PID 4) einem Bereich zu – zuerst nach dem eigenen Port
    (eingehende Dienste), dann nach dem Port der Gegenstelle."""
    if lokaler_port in httpsys:
        return f"HTTP.sys: {httpsys[lokaler_port]}"
    for port in (lokaler_port, entfernter_port):
        if port in SYSTEM_PORTS:
            return SYSTEM_PORTS[port]
    if lokaler_port < 49152:
        return f"Dienst auf Port {lokaler_port}"
    if entfernter_port < 49152:
        return f"Verbindungen zu Port {entfernter_port}"
    return "Sonstiges"


WINDIR = os.environ.get("SystemRoot", r"C:\Windows").rstrip("\\").lower() + "\\"


def ist_windows(schluessel):
    """Gehört der Verkehr zu Windows selbst (Kern, svchost-Dienste, Programme aus dem Windows-Ordner)?"""
    s = schluessel or ""
    return s in ("System", "System Idle") or s.startswith("System|") or s.lower().startswith(WINDIR)


def anzeigename(schluessel):
    """'C:\\...\\svchost.exe|DiagTrack' → 'svchost.exe (DiagTrack)'."""
    pfad, _, dienst = schluessel.partition("|")
    name = os.path.basename(pfad) or pfad
    return f"{name} ({dienst})" if dienst else name
