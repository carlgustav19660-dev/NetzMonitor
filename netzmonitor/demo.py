"""Erzeugt eine Demo-Datenbank mit typischen Mustern (zum Ausprobieren ohne Adminrechte)."""
import os
import random
import time

from . import datenbank
from .prozesse import anzeigename


def erzeugen(pfad, stunden=72):
    if os.path.exists(pfad):
        os.remove(pfad)
    conn = datenbank.anlegen(pfad)
    s = datenbank.Schreiber(conn)
    jetzt = datenbank.jetzt_minute()
    rnd = random.Random(42)
    zeilen = []

    def prog(schluessel):
        return s.programm_id(schluessel, anzeigename(schluessel))

    def periodisch(p, ziel, ip, port, intervall, raus, rein, jitter=1, ausfall=0.05):
        m = jetzt - stunden * 60 + rnd.randint(0, intervall)
        while m <= jetzt:
            if rnd.random() > ausfall:
                zeilen.append((m, p, ziel, port, "tcp", ip, 0, int(raus * rnd.uniform(.8, 1.2)),
                               int(rein * rnd.uniform(.8, 1.2)), 1))
            m += intervall + rnd.randint(-jitter, jitter)

    diag = prog(r"C:\Windows\System32\svchost.exe|DiagTrack")
    periodisch(diag, "v10.events.data.microsoft.com", "20.42.65.85", 443, 15, 9000, 4000)
    periodisch(diag, "settings-win.data.microsoft.com", "51.104.15.252", 443, 240, 2000, 6000, 3)

    adobe = prog(r"C:\Program Files (x86)\Common Files\Adobe\ARM\1.0\AdobeARM.exe")
    periodisch(adobe, "armmf.adobe.com", "23.36.163.16", 443, 60, 1500, 30000, 2)

    onedrive = prog(r"C:\Users\demo\AppData\Local\Microsoft\OneDrive\OneDrive.exe")
    periodisch(onedrive, "skyapi.live.net", "13.107.42.12", 443, 5, 1200, 2500, 0, 0.1)

    tool = prog(r"C:\Program Files\Werkzeug\werkzeug.exe")
    periodisch(tool, "telemetry.werkzeug-hersteller.de", "185.199.110.10", 443, 30, 22000, 800, 1)
    periodisch(tool, "185.199.111.42", "185.199.111.42", 8443, 10, 600, 600, 0)

    spotify = prog(r"C:\Users\demo\AppData\Roaming\Spotify\Spotify.exe")
    for m in range(jetzt - 9 * 60, jetzt - 2 * 60):
        zeilen.append((m, spotify, "audio-ak.spotifycdn.com", 443, "tcp", "2.16.6.80", 0,
                       rnd.randint(2000, 9000), rnd.randint(200000, 900000), rnd.randint(0, 1)))

    chrome = prog(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    seiten = ["www.google.com", "www.youtube.com", "www.spiegel.de", "github.com", "www.heise.de",
              "fonts.gstatic.com", "www.wikipedia.org"]
    for _ in range(900):
        m = jetzt - rnd.randint(0, stunden * 60)
        if (m // 60) % 24 in range(1, 7):  # nachts kaum Browsen
            continue
        z = rnd.choice(seiten)
        zeilen.append((m, chrome, z, 443, "tcp", f"142.250.{rnd.randint(1, 250)}.{rnd.randint(1, 250)}", 0,
                       rnd.randint(2000, 60000), rnd.randint(20000, 3000000), rnd.randint(1, 6)))

    smb = prog("System|Dateifreigabe (SMB)")
    periodisch(smb, "192.168.178.20", "192.168.178.20", 445, 7, 4000, 90000, 2, 0.3)
    netbios = prog("System|NetBIOS-Namen")
    periodisch(netbios, "192.168.178.255", "192.168.178.255", 137, 12, 300, 0, 1)
    wmp = prog("System|HTTP.sys: WMPNetworkSvc")
    periodisch(wmp, "192.168.178.31", "192.168.178.31", 10243, 90, 800, 120000, 10, 0.4)
    update = prog(r"C:\Windows\System32\svchost.exe|wuauserv")
    periodisch(update, "fe2cr.update.microsoft.com", "20.54.24.69", 443, 180, 9000, 250000, 20, 0.2)
    dnscache = prog(r"C:\Windows\System32\svchost.exe|Dnscache")
    periodisch(dnscache, "192.168.178.1", "192.168.178.1", 53, 2, 900, 1400, 1, 0.3)

    drucker = prog(r"C:\Windows\System32\spoolsv.exe")
    periodisch(drucker, "192.168.178.40", "192.168.178.40", 9100, 20, 300, 300)
    # verdächtiges Programm mit Kontakt zu einer Adresse auf Spamhaus DROP (1.10.16.0/20)
    boese = prog(r"C:\Users\Demo\AppData\Local\Temp\upd_helper.exe")
    periodisch(boese, "1.10.16.5", "1.10.16.5", 8080, 30, 2500, 800, 1)
    jetzt_s = int(time.time())
    for alter, art, titel, text, p, ziel in (
            (7200, "programm", "Neues Programm im Netz", "upd_helper.exe nimmt erstmals Netzwerkverbindungen auf.", boese, None),
            (7100, "sperrliste", "Kontakt zu gelisteter Adresse",
             "upd_helper.exe → 1.10.16.5 TCP/8080 – steht auf: Spamhaus DROP", boese, "1.10.16.5"),
            (90000, "programm", "Neues Programm im Netz", "werkzeug.exe nimmt erstmals Netzwerkverbindungen auf.", None, None)):
        conn.execute("INSERT INTO meldungen(zeit, art, titel, text, programm, ziel, gelesen) VALUES(?,?,?,?,?,?,?)",
                     (jetzt_s - alter, art, titel, text, p, ziel, int(alter > 80000)))

    # LAN-Zeilen markieren
    zeilen = [z[:6] + (1 if z[5].startswith("192.168.") else 0,) + z[7:] for z in zeilen]

    # Zeilen mit gleichem Schlüssel zusammenfassen (wie beim echten Sammeln)
    s.verkehr(zeilen)
    s.dns([("v10.events.data.microsoft.com", "20.42.65.85", 0), ("armmf.adobe.com", "23.36.163.16", 0)])
    s.ptr("185.199.111.42", "cdn-111-42.werkzeug-hersteller.de")
    s.commit()
    conn.close()


# ------------------------------------------------------------ Modi in der Demo (ohne echte Systemänderungen)

class _DemoPowerShell:
    """Ersetzt PowerShell in der Demo: antwortet mit festen Werten und ändert nichts am System."""

    def __init__(self):
        self.aufrufe = []

    def __call__(self, skript, umgebung=None, timeout=None):
        self.aufrufe.append(skript)
        if "Get-NetConnectionProfile" in skript:
            return '[{"name":"Heimnetz","adapter":"WLAN","kategorie":"Public"},' \
                   '{"name":"VPN-Tunnel","adapter":"WireGuard","kategorie":"Public"}]'
        if "DefaultOutboundAction }" in skript or "AllowInboundRules }" in skript:
            return '{"Domain":"NotConfigured","Private":"NotConfigured","Public":"NotConfigured"}'
        return ""


def demo_live():
    """Live-Puffer mit erfundenem Verkehr (jede Sekunde neu) für die Live-Ansicht der Demo."""
    import threading
    from .live import LivePuffer
    puffer = LivePuffer()
    rnd = random.Random()
    progs = [(r"C:\Program Files\Google\Chrome\Application\chrome.exe", 40000, 900000),
             (r"C:\Users\demo\AppData\Local\Microsoft\OneDrive\OneDrive.exe", 600000, 20000),
             (r"C:\Users\demo\AppData\Roaming\Spotify\Spotify.exe", 5000, 300000),
             (r"C:\Windows\System32\svchost.exe|wuauserv", 3000, 150000)]

    def schleife():
        while True:
            for schluessel, raus, rein in progs:
                if rnd.random() < 0.8:
                    puffer.buchen(schluessel, "raus", int(raus * rnd.uniform(.3, 1.5)), False)
                    puffer.buchen(schluessel, "rein", int(rein * rnd.uniform(.3, 1.5)), False)
            time.sleep(1)
    threading.Thread(target=schleife, name="demo-live", daemon=True).start()
    return puffer


class _DemoAufgaben:
    @staticmethod
    def aufgabe_anlegen(*_a, **_k):
        pass

    @staticmethod
    def aufgabe_loeschen(*_a, **_k):
        pass


def modi(db_pfad, einstellungen):
    """Alle Modi mit Demo-PowerShell; Firewall-Sperren gibt es in der Demo nicht."""
    from .drossel import Drosselung
    from .fragemodus import Fragemodus
    from .kontingent import Kontingent
    from .netzprofile import Netzprofile
    from .notfall import Notfall
    ps = _DemoPowerShell()
    notfall = Notfall(einstellungen, ps=ps, aufgaben=_DemoAufgaben())
    netzprofile = Netzprofile(db_pfad, einstellungen, ps=ps)
    netzprofile.abgleichen()
    return {"live_puffer": demo_live(), "notfall": notfall, "netzprofile": netzprofile,
            "kontingent": Kontingent(db_pfad, einstellungen, notfall=notfall, netze=netzprofile.netznamen),
            "fragemodus": Fragemodus(db_pfad, einstellungen), "drossel": Drosselung(db_pfad, ps=ps)}


def modi_daten(pfad):
    """Beispieldaten für Kontingent, Frage-Modus und Drosselung."""
    from .kontingent import monat
    conn = datenbank.verbinden(pfad)
    try:
        ids = {r[1]: r[0] for r in conn.execute("SELECT id, schluessel FROM programme")}
        m = monat()
        for schluessel, mb in ((r"C:\Users\demo\AppData\Local\Microsoft\OneDrive\OneDrive.exe", 2300),
                               (r"C:\Program Files\Google\Chrome\Application\chrome.exe", 5100),
                               (r"C:\Users\demo\AppData\Roaming\Spotify\Spotify.exe", 900)):
            for netz, anteil in (("", 1.0), ("Heimnetz", 0.8)):
                conn.execute("INSERT OR REPLACE INTO kontingent VALUES(?,?,?,?)",
                             (m, netz, ids[schluessel], int(mb * anteil * 1048576)))
        jetzt = int(time.time())
        conn.execute("INSERT OR REPLACE INTO fragen(pfad, name, sperr_id, zeit, status) VALUES(?,?,?,?,?)",
                     (r"C:\Users\demo\Downloads\setup_tool.exe", "setup_tool.exe", None, jetzt - 600, "offen"))
        conn.execute("INSERT OR REPLACE INTO fragen(pfad, name, sperr_id, zeit, status) VALUES(?,?,?,?,?)",
                     (r"C:\Program Files\Notizen\notizen.exe", "notizen.exe", None, jetzt - 86400, "erlaubt"))
        conn.execute("INSERT INTO drosseln(programm, datei, kbit, erstellt) VALUES(?,?,?,?)",
                     (r"C:\Users\demo\AppData\Local\Microsoft\OneDrive\OneDrive.exe", "OneDrive.exe", 2000, jetzt))
        conn.commit()
    finally:
        conn.close()
