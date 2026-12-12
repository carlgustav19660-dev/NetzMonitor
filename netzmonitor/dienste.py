"""Welcher Dienst steckt hinter einem Port – und ist der Port verdächtig?

Namen kommen aus einer eigenen Liste gängiger Dienste und ergänzend aus der Windows-Datei
%WINDIR%\\System32\\drivers\\etc\\services. Die Liste verdächtiger Ports ist bewusst kurz und von Hand gepflegt:
Ports, die typische Hintertüren, Fernsteuerung, Mining oder Anonymisierung verraten. Gemeint ist immer der
Port der GEGENSTELLE (das Ziel einer ausgehenden Verbindung).
"""
import os
import re

# Gängige Dienste mit verständlichem Namen (Port → Name); gilt für TCP und UDP, wenn nicht anders angegeben
BEKANNT = {
    20: "FTP-Daten", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP (E-Mail-Versand)", 53: "DNS", 67: "DHCP", 68: "DHCP",
    69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3 (E-Mail)", 119: "Usenet (NNTP)", 123: "Zeit (NTP)",
    135: "Windows-RPC", 137: "NetBIOS-Namen", 138: "NetBIOS", 139: "Windows-Freigabe (NetBIOS)", 143: "IMAP (E-Mail)",
    161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "Windows-Freigabe (SMB)", 465: "SMTP verschlüsselt (E-Mail-Versand)",
    500: "VPN (IKE)", 514: "Syslog", 515: "Drucker (LPD)", 548: "Apple-Freigabe (AFP)", 554: "Video-Stream (RTSP)",
    587: "SMTP (E-Mail-Versand)", 631: "Drucker (IPP)", 636: "LDAP verschlüsselt", 853: "DNS verschlüsselt (DoT)",
    873: "rsync", 990: "FTP verschlüsselt", 993: "IMAP verschlüsselt (E-Mail)", 995: "POP3 verschlüsselt (E-Mail)",
    1194: "OpenVPN", 1433: "SQL Server", 1701: "VPN (L2TP)", 1723: "VPN (PPTP)", 1900: "UPnP/SSDP",
    1883: "MQTT (IoT)", 2049: "NFS", 3306: "MySQL", 3389: "Remotedesktop (RDP)", 3478: "STUN/TURN (Video-Anrufe)",
    3479: "STUN/TURN", 3480: "STUN/TURN", 3702: "Gerätesuche (WS-Discovery)", 4500: "VPN (IPsec NAT-T)",
    5060: "Internet-Telefonie (SIP)", 5061: "Internet-Telefonie (SIP, verschlüsselt)", 5222: "Chat (XMPP)",
    5223: "Apple-Push", 5228: "Google-Push (Play-Dienste)", 5353: "Gerätesuche (mDNS)", 5355: "Namensauflösung (LLMNR)",
    5432: "PostgreSQL", 5938: "TeamViewer", 6568: "AnyDesk", 7680: "Windows-Übermittlungsoptimierung",
    8080: "HTTP (alternativ)", 8443: "HTTPS (alternativ)", 8883: "MQTT verschlüsselt (IoT)", 9100: "Drucker (RAW)",
    51820: "WireGuard-VPN",
}
NUR_UDP = {443: "QUIC (HTTP/3)", 3544: "Teredo (IPv6-Tunnel)", 19302: "Google-STUN (Video-Anrufe)"}

# Verdächtige Ports: Stufe krit (rot), warn (gelb), info (nur Hinweis)
VERDACHT = {
    4444: ("krit", "Metasploit/Hintertür – Standard-Port von Angriffswerkzeugen"),
    1337: ("krit", "„Hacker-Port“ – häufig von Hintertüren genutzt"),
    31337: ("krit", "Back Orifice – klassischer Hintertür-Port"),
    12345: ("krit", "NetBus – Fernsteuerungs-Trojaner"),
    12346: ("krit", "NetBus – Fernsteuerungs-Trojaner"),
    20034: ("krit", "NetBus 2 – Fernsteuerungs-Trojaner"),
    27374: ("krit", "SubSeven – Fernsteuerungs-Trojaner"),
    3333: ("krit", "Krypto-Mining-Pool (Stratum) – heimliches Schürfen?"),
    14444: ("krit", "Krypto-Mining-Pool (Monero) – heimliches Schürfen?"),
    14433: ("krit", "Krypto-Mining-Pool (Monero, verschlüsselt)"),
    6666: ("warn", "IRC – oft Steuerkanal von Bot-Netzen"),
    6667: ("warn", "IRC – oft Steuerkanal von Bot-Netzen"),
    6668: ("warn", "IRC – oft Steuerkanal von Bot-Netzen"),
    6669: ("warn", "IRC – oft Steuerkanal von Bot-Netzen"),
    6697: ("warn", "IRC verschlüsselt – oft Steuerkanal von Bot-Netzen"),
    5555: ("warn", "Android-Debug (ADB) – Fernsteuerung von Android-Geräten"),
    9050: ("warn", "Tor (anonymisiertes Netz)"),
    9051: ("warn", "Tor-Steuerung"),
    9150: ("warn", "Tor-Browser"),
    9001: ("warn", "Tor-Knoten (anonymisiertes Netz)"),
    9030: ("warn", "Tor-Verzeichnis"),
    1080: ("warn", "SOCKS-Proxy – Verkehr wird umgeleitet"),
    23: ("warn", "Telnet – unverschlüsselt, heute sehr ungewöhnlich"),
    2323: ("warn", "Telnet (alternativ) – typisch für IoT-Schadsoftware"),
    3389: ("warn", "Remotedesktop zu einem Internet-Ziel"),
    5900: ("warn", "VNC-Fernsteuerung"), 5901: ("warn", "VNC-Fernsteuerung"), 5902: ("warn", "VNC-Fernsteuerung"),
    4899: ("warn", "Radmin-Fernsteuerung"),
    8333: ("warn", "Bitcoin-Netzwerk"),
    30303: ("warn", "Ethereum-Netzwerk"),
    25: ("warn", "E-Mail direkt an einen Mailserver – ungewöhnlich außer für Mail-Programme"),
    2525: ("warn", "E-Mail-Versand (alternativ)"),
    5938: ("info", "Fernwartung (TeamViewer)"),
    6568: ("info", "Fernwartung (AnyDesk)"),
    **{p: ("info", "BitTorrent (Tauschbörse)") for p in range(6881, 6890)},
}

_windows = None


def _windows_dienste():
    """Port/Proto → Name aus der Windows-services-Datei."""
    global _windows
    if _windows is None:
        _windows = {}
        pfad = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "drivers", "etc", "services")
        try:
            with open(pfad, encoding="latin-1") as f:
                for zeile in f:
                    m = re.match(r"^([A-Za-z0-9][\w.+-]*)\s+(\d+)/(tcp|udp)\b", zeile)
                    if m:
                        _windows.setdefault(f"{m.group(3)}/{m.group(2)}", m.group(1))
        except OSError:
            pass
    return _windows


def name(port, proto="tcp"):
    proto = (proto or "tcp").lower()
    if proto == "udp" and port in NUR_UDP:
        return NUR_UDP[port]
    return BEKANNT.get(port) or _windows_dienste().get(f"{proto}/{port}")


def verdacht(port):
    """(stufe, text) oder None."""
    return VERDACHT.get(port)


def tabelle():
    """Alles für die Oberfläche: Namen je 'proto/port' und verdächtige Ports."""
    namen = dict(_windows_dienste())
    for p, n in BEKANNT.items():
        namen[f"tcp/{p}"] = namen[f"udp/{p}"] = n
    for p, n in NUR_UDP.items():
        namen[f"udp/{p}"] = n
    return {"namen": namen, "verdacht": {str(p): list(v) for p, v in VERDACHT.items()}}
