"""Profile je Netzwerk: in nicht vertrauten Netzen (Café, Hotel, Bahn) zusätzliche Sperren.

Windows ordnet Netze nur grob „Öffentlich“/„Privat“ zu – oft steht auch das Heimnetz auf „Öffentlich“.
Deshalb führt NetzMonitor eine eigene Liste vertrauter Netze (Name wie in Windows, z. B. der WLAN-Name).
Ist irgendein verbundenes Netz nicht vertraut, gilt „unterwegs“:
- Datei- und Druckerfreigabe (SMB 445/139, NetBIOS 137/138) in beide Richtungen gesperrt,
- Geräteerkennung (mDNS 5353, LLMNR 5355, SSDP 1900, WS-Discovery 3702) gesperrt,
- eingehende Verbindungen ganz zu (Windows: „eingehende Regeln nicht anwenden“),
- eigene Sperren mit „nur unterwegs“ eingeschaltet.
Zurück in einem vertrauten Netz wird alles wieder aufgehoben. Läuft NetzMonitor nicht, bleibt der letzte
Zustand bestehen.
"""
import json
import threading
import time

from . import datenbank
from .notfall import powershell

GRUPPE = "NetzMonitor Unterwegs"
PRUEF_S = 30          # Adressen vergleichen (billig)
NEU_LESEN_S = 300     # Netznamen spätestens so oft neu lesen

SKRIPT_NETZE = r"""
@(Get-NetConnectionProfile | ForEach-Object {
  [pscustomobject]@{ name = [string]$_.Name; adapter = [string]$_.InterfaceAlias; kategorie = [string]$_.NetworkCategory }
}) | ConvertTo-Json -Compress
"""

SKRIPT_EIN = r"""
$ErrorActionPreference = 'Stop'
$g = $env:NM_GRUPPE
Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$n = 0
foreach ($r in ($env:NM_REGELN | ConvertFrom-Json)) {
  foreach ($d in 'Inbound', 'Outbound') {
    $n++
    $p = @{ DisplayName = "NetzMonitor Unterwegs $n"; Group = $g; Direction = $d; Action = 'Block';
            Protocol = $r.proto; Description = $r.text }
    if ($d -eq 'Inbound') { $p.LocalPort = @($r.ports) } else { $p.RemotePort = @($r.ports) }
    New-NetFirewallRule @p | Out-Null
  }
}
if ($env:NM_EINGEHEND -eq '1') { Set-NetFirewallProfile -All -AllowInboundRules False }
"""

SKRIPT_AUS = r"""
$ErrorActionPreference = 'Continue'
Get-NetFirewallRule -Group $env:NM_GRUPPE -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if ($env:NM_VORHER) {
  foreach ($e in ($env:NM_VORHER | ConvertFrom-Json).PSObject.Properties) {
    Set-NetFirewallProfile -Name $e.Name -AllowInboundRules $e.Value
  }
}
"""

SKRIPT_EINGEHEND_STAND = r"""
$h = @{}
Get-NetFirewallProfile | ForEach-Object { $h[$_.Name] = [string]$_.AllowInboundRules }
$h | ConvertTo-Json -Compress
"""

FREIGABEN = [{"text": "Datei- und Druckerfreigabe", "proto": "TCP", "ports": ["445", "139"]},
             {"text": "NetBIOS", "proto": "UDP", "ports": ["137", "138"]}]
ERKENNUNG = [{"text": "Geräteerkennung (mDNS, LLMNR, SSDP, WS-Discovery)", "proto": "UDP",
              "ports": ["5353", "5355", "1900", "3702"]}]


def netze_lesen(ps=powershell):
    text = ps(SKRIPT_NETZE, timeout=30)
    try:
        daten = json.loads(text or "[]")
    except ValueError:
        return []
    if isinstance(daten, dict):
        daten = [daten]
    return [d for d in daten if isinstance(d, dict) and d.get("name")]


def ist_unterwegs(netze, vertraut):
    """Unterwegs, sobald ein verbundenes Netz nicht in der Liste der vertrauten steht (ohne Netz: nein)."""
    vertraut = {v.casefold() for v in vertraut}
    return any(n["name"].casefold() not in vertraut for n in netze)


class Netzprofile:
    """Zustand in einstellungen["netzprofile"]: aktiv, vertraut [Namen], freigaben/erkennung/eingehend (bool),
    angewendet (bool), vorher {Profil: AllowInboundRules}."""

    def __init__(self, db_pfad, einstellungen, sperren=None, ps=powershell, adressen=None):
        self.db_pfad = db_pfad
        self.einstellungen = einstellungen
        self.sperren = sperren
        self._ps = ps
        self._adressen = adressen      # Funktion → Kennung der eigenen Adressen (Netzwechsel erkennen)
        self._lock = threading.Lock()
        self.netze = []
        self._gelesen = 0.0
        self._letzte_adressen = None
        self.fehler = None
        if sperren is not None:
            sperren.unterwegs = self.unterwegs

    # ------------------------------------------------------------ Abfragen

    def _stand(self):
        return self.einstellungen.get("netzprofile") or {}

    def unterwegs(self):
        s = self._stand()
        return bool(s.get("aktiv")) and ist_unterwegs(self.netze, s.get("vertraut") or [])

    def netznamen(self):
        return [n["name"] for n in self.netze]

    def status(self):
        s = self._stand()
        vertraut = {v.casefold() for v in s.get("vertraut") or []}
        return {"aktiv": bool(s.get("aktiv")), "vertraut": s.get("vertraut") or [],
                "freigaben": s.get("freigaben", True), "erkennung": s.get("erkennung", True),
                "eingehend": s.get("eingehend", True), "unterwegs": self.unterwegs(),
                "angewendet": bool(s.get("angewendet")), "fehler": self.fehler,
                "netze": [dict(n, vertraut=n["name"].casefold() in vertraut) for n in self.netze]}

    # ------------------------------------------------------------ Einstellungen

    def setzen(self, d):
        werte = {}
        for k in ("aktiv", "freigaben", "erkennung", "eingehend"):
            if k in d:
                werte[k] = bool(d[k])
        if "vertraut" in d:
            liste = [str(v).strip() for v in d["vertraut"] if str(v).strip()]
            werte["vertraut"] = sorted(set(liste), key=str.casefold)[:50]
        self.einstellungen.mehrere_setzen("netzprofile", werte)
        # geänderte Regel-Auswahl: neu anwenden
        if self._stand().get("angewendet") and any(k in werte for k in ("freigaben", "erkennung", "eingehend")):
            self._aufheben()
        self.abgleichen(neu_lesen=False)
        return self.status()

    # ------------------------------------------------------------ Anwenden

    def abgleichen(self, neu_lesen=True):
        with self._lock:
            if neu_lesen:
                try:
                    self.netze = netze_lesen(self._ps)
                    self._gelesen = time.time()
                    self.fehler = None
                except Exception as fehler:  # noqa: BLE001
                    self.fehler = str(fehler)
                    return
            soll = self.unterwegs()
            ist = bool(self._stand().get("angewendet"))
            if soll and not ist:
                self._anwenden()
            elif not soll and ist:
                self._aufheben()

    def _anwenden(self):
        s = self._stand()
        regeln = (FREIGABEN if s.get("freigaben", True) else []) + (ERKENNUNG if s.get("erkennung", True) else [])
        eingehend = bool(s.get("eingehend", True))
        vorher = json.loads(self._ps(SKRIPT_EINGEHEND_STAND) or "{}") if eingehend else {}
        vorher = {k: v for k, v in vorher.items() if v in ("True", "False", "NotConfigured")}
        # erst merken, dann ändern – so lässt sich auch nach einem Absturz zurücksetzen
        self.einstellungen.mehrere_setzen("netzprofile", {"angewendet": True, "vorher": vorher})
        self._ps(SKRIPT_EIN, {"NM_GRUPPE": GRUPPE, "NM_REGELN": json.dumps(regeln),
                              "NM_EINGEHEND": "1" if eingehend else "0"})
        self._eigene_sperren(True)

    def _aufheben(self):
        s = self._stand()
        vorher = s.get("vorher") or {}
        self._ps(SKRIPT_AUS, {"NM_GRUPPE": GRUPPE, "NM_VORHER": json.dumps(vorher) if vorher else ""})
        self.einstellungen.mehrere_setzen("netzprofile", {"angewendet": None, "vorher": None})
        self._eigene_sperren(False)

    def _eigene_sperren(self, an):
        if not self.sperren:
            return
        conn = datenbank.verbinden(self.db_pfad)
        try:
            ids = [r[0] for r in conn.execute("SELECT id FROM sperren WHERE nur_unterwegs = 1 AND aktiv != ?",
                                              (int(an),))]
        finally:
            conn.close()
        for sperr_id in ids:
            try:
                self.sperren.umschalten(sperr_id, an)
            except RuntimeError as fehler:
                print("Netzprofil: Sperre", sperr_id, "nicht umgeschaltet:", fehler)

    def hintergrund_starten(self, stop):
        def schleife():
            while True:
                try:
                    adressen = self._adressen() if self._adressen else None
                    if adressen != self._letzte_adressen or time.time() - self._gelesen > NEU_LESEN_S:
                        self._letzte_adressen = adressen
                        self.abgleichen()
                except Exception as fehler:  # noqa: BLE001
                    print("Netzprofile:", fehler)
                if stop.wait(PRUEF_S):
                    return
        threading.Thread(target=schleife, name="netzprofile", daemon=True).start()
