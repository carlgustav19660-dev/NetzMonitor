"""Notfall-Sperre: ein Klick sperrt allen ausgehenden Verkehr – bis auf Heimnetz, DNS und Ausnahmen.

Technik: Die Windows-Firewall wird für alle Profile auf „ausgehend blockieren“ gestellt (der alte Wert
wird gemerkt). Dazu kommen Erlauben-Regeln der Gruppe „NetzMonitor Notfall“ für
- das lokale Netz (private Adressen, Link-Local, Multicast, Broadcast),
- DNS (Port 53), damit Namensauflösung und VPN-Verbindungsaufbau funktionieren,
- Fernzugriff und VPN: laufende Programme wie Claude, AnyDesk, TeamViewer, RustDesk, Surfshark … und alle
  Programme in deren Installationsordner, dazu der Windows-Kern auf den üblichen VPN-Ports (WireGuard, IKEv2),
- eigene Ausnahmen aus den Einstellungen.

Grenze: Vorhandene Erlauben-Regeln anderer Programme (z. B. von Windows selbst) bleiben wirksam – die
Windows-Firewall lässt sich nicht „über alles“ sperren, ohne diese Regeln anzufassen.

Befristete Sperren legen zusätzlich eine Aufgabe in der Aufgabenplanung an, die den alten Zustand
wiederherstellt – auch wenn NetzMonitor bis dahin abstürzt oder beendet wurde.
"""
import ctypes
import ctypes.wintypes as wt
import glob
import json
import os
import subprocess
import threading
import time

from . import ablauf

GRUPPE = "NetzMonitor Notfall"
AUFGABE = "Notfall-Sperre aufheben"

# Prozessnamen (klein, ohne .exe am Ende verglichen per Anfang) von Fernzugriff und VPN
FERNZUGRIFF = ("claude", "anydesk", "teamviewer", "rustdesk", "remoting_host", "remote_assistance_host",
               "parsecd", "splashtop", "srservice", "nomachine", "nxservice", "tailscale", "zerotier",
               "surfshark", "wireguard", "openvpn", "nordvpn", "protonvpn", "mullvad", "expressvpn", "windscribe",
               "cyberghost", "pia-", "hotspotshield", "vpnui", "vpnagent", "forticlient", "globalprotect", "pangps")
MAX_ORDNER_PROGRAMME = 40

LAN = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
       "224.0.0.0/4", "255.255.255.255", "fe80::/10", "fc00::/7", "ff00::/8"]
VPN_PORTE_SYSTEM = ["51820", "500", "4500"]   # WireGuard (WireGuardNT läuft im Kern), IKEv2

SKRIPT_EIN = r"""
$ErrorActionPreference = 'Stop'
$g = $env:NM_GRUPPE
Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$n = 0
foreach ($r in ($env:NM_REGELN | ConvertFrom-Json)) {
  $n++
  $p = @{ DisplayName = "NetzMonitor Notfall $n"; Group = $g; Direction = 'Outbound'; Action = 'Allow';
          Description = $r.text }
  if ($r.programm) { $p.Program = $r.programm }
  if ($r.adressen) { $p.RemoteAddress = @($r.adressen) }
  if ($r.proto) { $p.Protocol = $r.proto }
  if ($r.ports) { $p.RemotePort = @($r.ports) }
  New-NetFirewallRule @p | Out-Null
}
Set-NetFirewallProfile -All -DefaultOutboundAction Block
"""

SKRIPT_AUS = r"""
$ErrorActionPreference = 'Continue'
foreach ($e in ($env:NM_VORHER | ConvertFrom-Json).PSObject.Properties) {
  Set-NetFirewallProfile -Name $e.Name -DefaultOutboundAction $e.Value
}
Get-NetFirewallRule -Group $env:NM_GRUPPE -ErrorAction SilentlyContinue | Remove-NetFirewallRule
"""

SKRIPT_STAND = r"""
$h = @{}
Get-NetFirewallProfile | ForEach-Object { $h[$_.Name] = [string]$_.DefaultOutboundAction }
$h | ConvertTo-Json -Compress
"""


def powershell(skript, umgebung=None, timeout=120):
    erg = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", skript],
                         env=dict(os.environ, **(umgebung or {})), capture_output=True,
                         creationflags=subprocess.CREATE_NO_WINDOW, timeout=timeout)
    if erg.returncode != 0:
        zeilen = erg.stderr.decode("cp850", "replace").strip().splitlines()
        raise RuntimeError(zeilen[0] if zeilen else f"PowerShell Fehlercode {erg.returncode}")
    return erg.stdout.decode("utf-8", "replace").strip()


def laufende_programme():
    """Pfade aller laufenden Prozesse, die wir lesen dürfen."""
    from .prozesse import prozess_pfad
    psapi = ctypes.WinDLL("psapi")
    pids = (wt.DWORD * 8192)()
    groesse = wt.DWORD()
    if not psapi.EnumProcesses(pids, ctypes.sizeof(pids), ctypes.byref(groesse)):
        return set()
    pfade = set()
    for pid in pids[:groesse.value // ctypes.sizeof(wt.DWORD)]:
        if pid > 4:
            p = prozess_pfad(pid)
            if p and os.path.isabs(p):
                pfade.add(p)
    return pfade


def ist_fernzugriff(pfad):
    name = os.path.basename(pfad).lower()
    return any(name.startswith(n) for n in FERNZUGRIFF)


def fernzugriff_programme(laufend=None):
    """Laufende Fernzugriffs-/VPN-Programme und die übrigen Programme in deren Ordnern.
    → {pfad: anzeigename des auslösenden Programms}"""
    laufend = laufende_programme() if laufend is None else laufend
    ergebnis = {}
    for pfad in sorted(laufend):
        if not ist_fernzugriff(pfad):
            continue
        name = os.path.basename(pfad)
        ergebnis.setdefault(pfad, name)
        ordner = os.path.dirname(pfad)
        if ordner.lower().startswith(os.environ.get("SystemRoot", r"C:\Windows").lower()):
            continue
        weitere = glob.glob(os.path.join(glob.escape(ordner), "*.exe")) + \
            glob.glob(os.path.join(glob.escape(ordner), "*", "*.exe"))
        for w in sorted(weitere)[:MAX_ORDNER_PROGRAMME]:
            ergebnis.setdefault(w, name)
    return ergebnis


def ausnahme_regeln(eigene=(), laufend=None):
    """Liste der Erlauben-Regeln für die Notfall-Sperre (als dicts für das PowerShell-Skript)."""
    regeln = [{"text": "Heimnetz", "adressen": LAN},
              {"text": "DNS", "proto": "UDP", "ports": ["53"]},
              {"text": "DNS", "proto": "TCP", "ports": ["53"]},
              {"text": "VPN (Windows-Kern)", "programm": "System", "proto": "UDP", "ports": VPN_PORTE_SYSTEM}]
    gesehen = set()
    for pfad, ausloeser in fernzugriff_programme(laufend).items():
        if pfad.lower() not in gesehen:
            gesehen.add(pfad.lower())
            regeln.append({"text": f"Fernzugriff/VPN: {ausloeser}", "programm": pfad})
    for pfad in eigene:
        if pfad and pfad.lower() not in gesehen:
            gesehen.add(pfad.lower())
            regeln.append({"text": "Eigene Ausnahme", "programm": pfad})
    return regeln


class Notfall:
    """Zustand liegt in einstellungen["notfall"]:
    aktiv, art (notfall/kontingent), seit, bis, bis_neustart, vorher {Profil: Aktion}, ausnahmen [Pfade]."""

    def __init__(self, einstellungen, ps=powershell, aufgaben=ablauf):
        self.einstellungen = einstellungen
        self._ps = ps
        self._aufgaben = aufgaben
        self._lock = threading.Lock()

    def _stand(self):
        return self.einstellungen.get("notfall") or {}

    def status(self):
        s = self._stand()
        return {"aktiv": bool(s.get("aktiv")), "art": s.get("art") or "notfall", "seit": s.get("seit"),
                "bis": s.get("bis"), "bis_neustart": bool(s.get("bis_neustart")),
                "ausnahmen": s.get("ausnahmen") or [], "regeln": s.get("regeln") or []}

    def vorschau(self):
        """Was offen bliebe – für die Rückfrage vor dem Einschalten."""
        regeln = ausnahme_regeln(self._stand().get("ausnahmen") or [])
        return [{"text": r["text"], "programm": r.get("programm")} for r in regeln]

    def einschalten(self, dauer=None, art="notfall", bis=None):
        """dauer wie bei Sperren ('15m', '1h', 'neustart', None = bis zum Ausschalten) oder bis (Unixzeit)."""
        with self._lock:
            s = self._stand()
            if s.get("aktiv"):
                raise ValueError("Die Notfall-Sperre ist schon eingeschaltet.")
            if bis is None:
                bis, bis_neustart = ablauf.dauer_auswerten(dauer)
            else:
                bis_neustart = None
            vorher = json.loads(self._ps(SKRIPT_STAND) or "{}")
            # schon „Block“ (z. B. von Hand) → beim Aufheben trotzdem auf „zulassen“ zurück, sonst bliebe alles zu
            vorher = {k: (v if v in ("Allow", "NotConfigured") else "NotConfigured") for k, v in vorher.items()}
            if not vorher:
                vorher = {"Domain": "NotConfigured", "Private": "NotConfigured", "Public": "NotConfigured"}
            regeln = ausnahme_regeln(s.get("ausnahmen") or [])
            umgebung = {"NM_GRUPPE": GRUPPE, "NM_VORHER": json.dumps(vorher)}
            # Zuerst die Aufheben-Aufgabe: Schlägt sie fehl, wird gar nicht erst gesperrt.
            if bis or bis_neustart:
                self._aufgabe_anlegen(vorher, bis, bis_neustart)
            try:
                self._ps(SKRIPT_EIN, dict(umgebung, NM_REGELN=json.dumps(regeln)))
            except Exception:
                try:
                    self._ps(SKRIPT_AUS, umgebung)
                finally:
                    self._aufgaben.aufgabe_loeschen(AUFGABE)
                raise
            neu = dict(s, aktiv=True, art=art, seit=int(time.time()), bis=bis, bis_neustart=bis_neustart,
                       vorher=vorher, regeln=[{"text": r["text"], "programm": r.get("programm")} for r in regeln])
            self.einstellungen.mehrere_setzen("notfall", neu)
            return self.status()

    def _aufgabe_anlegen(self, vorher, bis, bis_neustart):
        befehle = "; ".join(f"Set-NetFirewallProfile -Name {k} -DefaultOutboundAction {v}" for k, v in vorher.items())
        befehle += f"; Get-NetFirewallRule -Group '{GRUPPE}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"
        self._aufgaben.aufgabe_anlegen(AUFGABE, "powershell.exe",
                                       f'-NoProfile -NonInteractive -Command "{befehle}"', bis, bis_neustart)

    def ausschalten(self):
        with self._lock:
            s = self._stand()
            vorher = s.get("vorher") or {"Domain": "NotConfigured", "Private": "NotConfigured",
                                         "Public": "NotConfigured"}
            self._ps(SKRIPT_AUS, {"NM_GRUPPE": GRUPPE, "NM_VORHER": json.dumps(vorher)})
            self._aufgaben.aufgabe_loeschen(AUFGABE)
            self.einstellungen.mehrere_setzen("notfall", {k: None for k in (
                "aktiv", "art", "seit", "bis", "bis_neustart", "vorher", "regeln")})
            return self.status()

    def ausnahmen_setzen(self, pfade):
        pfade = [str(p).strip().strip('"') for p in pfade if str(p).strip()]
        for p in pfade:
            if not os.path.isabs(p) or not p.lower().endswith(".exe"):
                raise ValueError(f"Kein vollständiger Pfad zu einer .exe-Datei: {p}")
        self.einstellungen.setzen("notfall", "ausnahmen", pfade[:50])
        return self.status()

    def abgleichen(self):
        """Abgelaufene Sperre aufheben (falls die Aufgabe nicht lief oder NetzMonitor schneller ist)."""
        s = self._stand()
        if not s.get("aktiv"):
            return
        if (s.get("bis") and s["bis"] <= time.time()) or ablauf.neu_gestartet(s.get("bis_neustart")):
            self.ausschalten()
