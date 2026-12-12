# NetzMonitor 1.0.2

Zeichnet auf, welches Programm wann wohin Daten sendet, erkennt Programme, die
regelmäßig „nach Hause telefonieren“, und kann einzelne Ziele eines Programms
über die Windows-Firewall sperren. Der Rest des Programms bleibt dabei online.

## Installieren

Unter [Releases](https://github.com/carlgustav19660-dev/NetzMonitor/releases) liegt `NetzMonitor-Setup-<Version>.exe`
(Windows 10/11, 64 Bit, Python ist enthalten). Der Assistent fragt nach der Bandbreite der Leitung, nach Autostart
und – falls verfügbar – ob die Windows Sandbox eingeschaltet werden soll. Die Datei ist nicht signiert, daher warnt
Windows SmartScreen beim ersten Start („Weitere Informationen → Trotzdem ausführen“).

Ohne Installation: Python 3.14 installieren und `Start.bat` ausführen (siehe unten).

## Starten

- **Start.bat**: startet die Aufzeichnung (fragt nach Administratorrechten). Es gibt kein Konsolenfenster, dafür
  erscheint ein **Symbol im Infobereich** neben der Uhr. Die Oberfläche öffnet sich als eigenes App-Fenster
  (Edge im App-Modus, ohne Adressleiste und Tabs, mit normalen Benutzerrechten). Ausgaben stehen in `daten/netzmonitor.log`.
- **Selbsttest.bat**: prüft in etwa 10 Sekunden, ob die Aufzeichnung funktioniert. Das Ergebnis steht in `selbsttest.txt`.
- `python main.py --demo`: Oberfläche mit Beispieldaten, ohne Administratorrechte.
- `python main.py --nur-ansicht`: vorhandene Daten ansehen, ohne Aufzeichnung.

Weitere Optionen: `--port 8777`, `--tage 30` (Aufbewahrung), `--kein-browser`, `--hintergrund` (ohne Konsole, Ausgaben in `daten/netzmonitor.log`).

Läuft NetzMonitor schon, öffnet Start.bat nur das Fenster.

## Tray-Symbol

- **Linksklick**: Fenster öffnen
- **Rechtsklick**: Öffnen, Aufzeichnung pausieren/fortsetzen, Beenden
- **Farbe**: blau = läuft, rot = ungelesene Alarme (Sperrliste oder verdächtige Programmdatei), grau = pausiert

## Ansichten

| Ansicht | Inhalt |
|---|---|
| Telefoniert nach Hause | regelmäßige und ständige Verbindungen mit Rhythmus und Aktivitätsstreifen |
| Live | Datenrate pro Sekunde (1/5/10 Min.), Maus über die Kurve zeigt die Programme dieser Sekunde |
| Programme | alle Programme mit Datenmenge; svchost nach Diensten, System nach Bereichen aufklappbar |
| Verbindungen | alles Aufgezeichnete durchsuchen (Domain, IP, Programm, Port, Land, Zeitraum) mit Detailansicht |
| Heimnetz | Geräte im eigenen Netz mit Name, Hersteller und den Programmen, die mit ihnen reden |
| Offene Ports | wer auf eingehende Verbindungen wartet und ob die Firewall sie durchlässt |
| Sperren & Listen | eigene Sperren, Sperrlisten böser Adressen, Länder |
| Meldungen | neue Programme, Kontakte zu gelisteten Adressen (Zahl ungelesener im Reiter) |
| Statistik | Datenmenge je Tag und Programm pro Monat (Tageswerte bleiben dauerhaft) |
| Einstellungen | Autostart, Benachrichtigungen, Geodatenbank, Beenden |

Ziele zeigen ihr Land (z. B. `US`) und eine rote Marke **⚠ gelistet**, wenn die Adresse auf einer Sperrliste steht.
Programme zeigen ihre digitale Signatur: **✓ signiert**, **unsigniert** oder rot **⚠ verändert** (Signatur passt nicht zur Datei).

## Wie es funktioniert

- **Erfassung**: Windows-ETW (Microsoft-Windows-Kernel-Network). Jedes Senden, Empfangen und jeder
  Verbindungsaufbau kommt mit Prozess-ID, Ziel-IP und Port an, auch ganz kurze Verbindungen.
- **Domainnamen**: aus dem DNS-Client-ETW (welche Domain hat das Programm vorher abgefragt).
  Ohne DNS-Treffer wird die IP angezeigt, im Hintergrund ergänzt um den Reverse-DNS-Namen.
- **svchost.exe** wird nach Diensten aufgeteilt, z. B. `svchost.exe (DiagTrack)` für die Windows-Telemetrie.
- **Speicher**: `daten/netzmonitor.db` (SQLite), minutengenau. Daten älter als 3 Tage werden zu
  10-Minuten-Blöcken zusammengefasst, nach 30 Tagen gelöscht. Geschrieben wird alle 15 Sekunden.
- **Mustererkennung**: Aufeinanderfolgende aktive Minuten bilden einen „Kontakt“. Ab 5 Kontakten mit
  gleichmäßigem Abstand (±15 %) gilt die Verbindung als „regelmäßig“. Wer in mindestens 60 % der Zeit aktiv ist, gilt als „ständig aktiv“.

## Programm-Menü

**Sortieren:** Ein Klick auf eine Spaltenüberschrift sortiert jede Tabelle aufsteigend (▲), ein zweiter absteigend (▼), ein dritter stellt
die ursprüngliche Reihenfolge wieder her. Größen, Zahlen, Zeiten und IP-Adressen werden als Werte sortiert, nicht als Text. Unterzeilen
(z. B. die Dienste unter svchost.exe) bleiben bei ihrer Gruppe. Die Sortierung bleibt beim automatischen Aktualisieren erhalten.

Ein **Rechtsklick** auf einen Programmnamen (gepunktet unterstrichen) öffnet ein Menü. Ein Linksklick wählt wie gewohnt die Zeile aus:
- **Im Internet suchen**: Google-Suche; bei svchost nach dem Dienst, bei System nach dem Bereich.
- **Ordner öffnen**: Der Explorer öffnet sich mit der markierten Exe (bei System: `ntoskrnl.exe`).
- **Bei VirusTotal prüfen**: öffnet die Ergebnisseite zur lokal berechneten SHA-256-Prüfsumme. Dabei wird nichts hochgeladen.
- **Bei VirusTotal hochladen …**: öffnet die Upload-Seite und den Explorer mit der markierten Datei zum Hineinziehen.
  Hochgeladene Dateien können Sicherheitsfirmen einsehen.
- **Eingehende Verbindungen sperren**: Block-Regel für alles, was von außen zu diesem Programm will. Ausgehend bleibt erlaubt.
- **Programm komplett offline nehmen**: sperrt das Programm ein- und ausgehend für alle Adressen.

## Karte und Trace

Ein Klick auf ein Ziel (gepunktet unterstrichen) öffnet unten ein Panel:
- **Trace**: Route zum Ziel über ICMP (alle Hops parallel, etwa 2–3 Sekunden, ohne Adminrechte; IPv6 über `tracert`).
- **Karte**: Die Hops werden mit ihrem Standort eingezeichnet, das Ziel ist orange markiert. Ein Klick auf einen Hop in der Liste zoomt dorthin.
- **Standorte**: kommen offline aus der kostenlosen DB-IP-Lite-Datenbank (Stadt und Netzbetreiber). Beim ersten Mal
  erscheint der Knopf „Geodaten herunterladen“ (ca. 92 MB Download, lokal ca. 300 MB in `daten/geo.db`).
  Die nachgeschlagenen IPs verlassen den PC nicht. Nur die Kartenkacheln kommen von OpenStreetMap.
  Für eine Aktualisierung `daten/geo.db` löschen und neu herunterladen (DB-IP erscheint monatlich).

## Sperren

Ein Klick auf „Sperren …“ legt eine ausgehende Firewall-Regel `NetzMonitor #<Nr>` an, nur für dieses Programm
(bei svchost nur für den jeweiligen Dienst) und dieses Ziel, wahlweise für alle Ports oder nur einen.

- Die Windows-Firewall kennt nur IP-Adressen. Für Domains werden alle bekannten IPs eingetragen, und neue
  IPs aus späteren DNS-Antworten ergänzt das Tool automatisch, solange es läuft.
- Liegt eine Domain auf einem gemeinsam genutzten CDN, kann eine IP-Sperre auch andere Domains desselben
  Programms auf dieser IP treffen.
- Schon offene Verbindungen laufen unter Umständen weiter, bis das Programm neu verbindet.
- Die Regeln bleiben auch erhalten, wenn NetzMonitor nicht läuft. Aufheben unter „Sperren“ → „Entfernen“
  (oder in „Windows Defender Firewall mit erweiterter Sicherheit“).

### Firewall oder Hosts-Datei

Für Domains fragt der Sperr-Dialog, wie gesperrt werden soll:

| | Firewall | Hosts-Datei |
|---|---|---|
| gilt für | nur dieses Programm | alle Programme |
| sperrt | IP-Adressen (Domain → bekannte IPs) | den Domainnamen (`0.0.0.0 domain`) |
| Ports/Richtung wählbar | ja | nein |
| gut bei | einzelnen Programmen, IPs | CDNs mit wechselnden IPs, systemweiten Sperren |

Unter „Sperren & Listen“ stehen beide Arten in **einer** Tabelle. Jede Sperre lässt sich dort mit dem Schalter vorübergehend aus- und wieder
einschalten, ohne sie zu löschen. Ausgeschaltete Hosts-Einträge bleiben als `#[NetzMonitor aus] …` in der Datei. Über das Eingabefeld
kann man Domains direkt eintragen, auch mit eigener Ziel-IP (Umleitung statt Sperre). Einträge, die von Hand oder von anderer
Software stammen, werden ebenfalls angezeigt und lassen sich schalten. Vor der ersten Änderung sichert NetzMonitor die Original-Hosts-Datei
nach `daten/hosts.sicherung` und leert danach jeweils den DNS-Cache. Hosts-Namen, die auf echte IPs zeigen, erscheinen in den Tabellen als Zielname.

**Eigene Firewall-Regeln:** Die Tabelle zeigt auch Firewall-Regeln, die nicht von NetzMonitor stammen: von Hand angelegte,
von anderer Software (z. B. VPN) und solche aus der Windows-Rückfrage „Zugriff zulassen?“ (Filter „Eigene Regeln“).
Die Standardregeln von Windows (mit Regelgruppe) bleiben außen vor. Standardmäßig erscheinen nur Sperr-Regeln, auf Wunsch auch
Erlauben-Regeln. Sie lassen sich aus- und einschalten oder löschen; vor dem Löschen wird die Regel in `daten/geloeschte_regeln.txt`
notiert. Gelesen wird direkt aus der Registry, geändert per PowerShell (`Set-/Remove-NetFirewallRule`) über die Regel-ID.

**Befristete Sperren:** Im Sperr-Dialog lässt sich eine Dauer wählen (1 Stunde bis 7 Tage oder „bis zum Neustart“). Das Programm-Menü
bietet „Für 1 Stunde offline nehmen“. Damit eine Sperre auch endet, wenn NetzMonitor nicht läuft, legt NetzMonitor eine Aufgabe in der
Aufgabenplanung im Ordner `\NetzMonitor\` an (als SYSTEM, wird nachgeholt, falls der PC aus war). Eigene Regeln lassen sich über
„Pause …“ befristet ausschalten und werden danach automatisch wieder eingeschaltet.

**Nur lokales Netz:** Im Programm-Menü sperrt „Nur lokales Netz erlauben“ alle öffentlichen Adressen (IPv4 und IPv6) für das Programm,
ein- und ausgehend. Router, NAS, Drucker und andere Geräte im Heimnetz bleiben erreichbar.

**Regelwächter:** Alle 15 Sekunden vergleicht NetzMonitor sämtliche Firewall-Regeln (auch die von Windows) mit dem letzten Stand.
Neue, geänderte und gelöschte Regeln erscheinen unter „Sperren & Listen“ → Regelwächter und unter Meldungen. Was den Schutz lockert
(neue Freigabe, Sperre gelöscht oder ausgeschaltet), kommt zusätzlich als Windows-Benachrichtigung. „Rückgängig“ löscht eine neue Regel
bzw. stellt die alte Fassung mit derselben Regel-ID wieder her. Ab 10 Änderungen auf einmal (z. B. Windows-Update) gibt es eine Sammelmeldung.

**Blockier-Protokoll:** Auf Knopfdruck schaltet NetzMonitor die Windows-Überwachung „Filterplattformverbindung – Fehler“ ein
(`auditpol`; beim Ausschalten wird der alte Stand wiederhergestellt) und liest das Ereignis 5157 aus dem Sicherheitsprotokoll mit.
Über die WFP-Filter-ID wird jede Blockade der Regel zugeordnet, die sie verursacht hat. Daraus entstehen:
- die Spalte „blockiert“ (Anzahl, zuletzt) bei jeder Sperre,
- die Liste „Blockierte Verbindungen“ der letzten 24 Stunden,
- Meldungen „Verbindung blockiert“ mit Knöpfen: *1 Std. / dauerhaft erlauben* (Freigabe-Regel, wenn eingehend keine Freigabe besteht),
  *Regel 1 Std. aus / ausschalten* (bei eigenen Regeln) und *Nicht mehr melden*. Höchstens eine Meldung je Programm, Regel und Richtung
  am Tag, höchstens 10 je Stunde. Sperren von NetzMonitor selbst und von Sperrlisten werden nur gezählt, nicht gemeldet.

Grenzen der Hosts-Datei: Sie wirkt nur auf genau den eingetragenen Namen (keine Subdomains). Programme mit eigener DNS-Auflösung
(z. B. „Sicheres DNS“ im Browser) können sie umgehen. Der Windows Defender meldet Hosts-Einträge für Microsoft-Domains teils als Risiko und entfernt sie.

Unter **Offene Ports** sperrt „Eingehend sperren“ nur diesen einen Port des Programms.
Alle eigenen Sperren stehen unter „Sperren & Listen“ mit ihrer Richtung (ausgehend, eingehend, beide).

## Sperrlisten

Öffentliche Listen, täglich automatisch aktualisiert (in `daten/listen/`):

- **Spamhaus DROP**: gekaperte oder von Kriminellen betriebene Netze
- **FireHOL Level 1**: Sammelliste mit wenig Fehlalarmen
- **Emerging Threats – kompromittiert**: übernommene Rechner
- **CINS Army**: aktive Angreifer und Scanner (vor allem eingehend relevant)
- **abuse.ch Feodo Tracker**: Botnetz-Steuerserver (die Liste ist zurzeit fast leer, weil Feodo kaum noch aktive Server führt)

Je Liste gibt es zwei Schalter. **Melden** gleicht jede Verbindung ab und meldet Treffer, **Sperren** legt zusätzlich
Firewall-Regeln `NetzMonitor Liste <name>` für alle Programme an (ein- und ausgehend). Private Adressbereiche werden
nie gesperrt. URLhaus und ThreatFox von abuse.ch brauchen inzwischen einen kostenlosen API-Schlüssel und sind deshalb nicht enthalten.

**Länder** funktionieren genauso: Ein Land wird hinzugefügt, dann gemeldet und auf Wunsch gesperrt. Das braucht die Geodatenbank.
Die Länderzuordnung ist nicht immer genau, und Cloud- und CDN-Anbieter sitzen oft woanders als erwartet.

## Beobachten

In der Ansicht **Beobachten** (oder im Programm-Menü über „🔬 Beobachtet neu starten …“) startet NetzMonitor ein Programm
und verfolgt es mitsamt allen Kindprozessen. Ein Bericht zeigt live, welche Namen das Programm auflöst (DNS), wohin es
sich verbindet (Datenmenge, Land, Treffer auf Sperrlisten) und welche Prozesse es startet. Der Bericht lässt sich als
Text kopieren. Frühere Sitzungen bleiben gespeichert, bis man sie löscht. Die Liste zeigt die letzten 10, der Knopf
„Ältere anzeigen“ den Rest.

- **Online**: Das Programm läuft normal, es wird nur beobachtet.
- **Attrappe (offline)**: Für die Dauer der Sitzung sperrt die Firewall das Programm und jeden Kindprozess (Regeln
  `NetzMonitor Sitzung <id>`). DNS funktioniert weiter, denn das erledigt Windows selbst. Das Programm „sieht“ also noch
  Adressen, kommt aber nirgends hin. Jeder blockierte Versuch landet im Bericht. Dafür schaltet NetzMonitor das
  Blockier-Protokoll vorübergehend ein, falls es aus war, und stellt es danach wieder zurück.

Gestartet wird als normaler Benutzer, außer man setzt den Haken „mit Adminrechten“. Die Sitzung endet 5 Sekunden nach
dem letzten Prozess oder über „Stoppen“. Stürzt NetzMonitor mittendrin ab, räumt es die Sitzungsregeln beim nächsten
Start auf. Zusätzlich löscht eine Aufgabe sie spätestens nach 24 Stunden. Das ist keine echte Sandbox: Dateien und
Registry werden nicht abgeschirmt, nur der Netzverkehr.

**Kindprozesse:** NetzMonitor bekommt jeden Prozessstart sofort von Windows gemeldet (ETW,
Microsoft-Windows-Kernel-Process). Den Programmpfad liest es direkt aus der Meldung. Dadurch wird auch erfasst, was
ein Programm entpackt und startet, etwa aus dem Temp-Ordner, selbst wenn der Zwischenprozess sich sofort wieder
beendet. Zusätzlich schaut NetzMonitor zweimal pro Sekunde in die Prozessliste.

Grenzen auf dem PC:
- Was ein Programm über Umwege anstößt, gehört nicht zu seinem Prozessbaum: Dienste, geplante Aufgaben, WMI,
  eingeschleuster Code.
- Im Attrappe-Modus bekommt ein neuer Kindprozess seine Sperrregel erst nach seinem Start. Eine sehr schnelle erste
  Verbindung kann deshalb noch rausgehen. Lückenlos ist nur die Attrappe in der Sandbox.

### Angesprochene und angestoßene Programme

Ein Programm kann andere Programme benutzen, ohne sie selbst zu starten. Beispiele: Outlook per COM fernsteuern, um eine
Mail zu senden; eine geplante Aufgabe anlegen; einen Dienst einrichten; WMI nutzen. Dabei schickt es Windows einen
RPC-Aufruf. Während einer Beobachtung zeichnet NetzMonitor diese Aufrufe über ETW auf (Microsoft-Windows-RPC).
Ereignis 5 ist der Aufruf im Programm, Ereignis 6 der Empfang beim angesprochenen Prozess. Über den gemeinsamen
Endpunkt ordnet NetzMonitor jeden Aufruf dem angesprochenen Prozess zu (`netzmonitor/rpcwatch.py`). Die Aufzeichnung
läuft nur, solange beobachtet wird.

Der Bericht zeigt im Abschnitt „Angesprochene und angestoßene Programme“:
- **per COM ferngesteuerte Programme** außerhalb von Windows, z. B. OUTLOOK.EXE, Word oder Excel, mit Anzahl der Aufrufe;
- **Aufgabenplanung:** angelegt, gestartet, gelöscht;
- **Dienststeuerung:** angelegt, gestartet, geändert, gelöscht;
- **WMI-Aufrufe.**

Bloße Abfragen und übliche Windows-Schnittstellen (Anmeldung, Defender, Konsole …) stehen zugeklappt darunter.

Startet genau der Dienst, den das Programm gerade angesprochen hat, kurz danach einen Prozess, gilt dieser als
„angestoßen“ und wird mit beobachtet. Das gilt für die Aufgabenplanung, die Dienststeuerung (services.exe) und WMI.
Der Netzverkehr angestoßener Programme erscheint gesondert. Bei Outlook kann das auch dessen normaler Abgleich sein.

Hervorgehoben werden außerdem:
- ✉ **E-Mail:** ein angesprochenes Mailprogramm (Outlook, Thunderbird …), Verbindungen zu Mail-Ports (25, 465, 587,
  110, 995, 143, 993) und Namensauflösungen von smtp.-, imap.-, pop.- und mail.-Adressen;
- ⚠ **Systemwerkzeuge**, die das Programm startet: PowerShell, cmd, wscript, rundll32, regsvr32, schtasks, sc, reg,
  certutil, bitsadmin, curl …

### In der Windows Sandbox

Mit „Wo? → In der Windows Sandbox“ läuft das Programm in einem frischen Wegwerf-Windows. Was es dort anstellt, ist nach
dem Schließen der Sandbox weg. Voraussetzung ist das Windows-Feature „Windows-Sandbox“ (Windows Pro, einmal einschalten
und neu starten).

Ist die Sandbox nicht nutzbar, steht neben der Option der Grund. Wählt man sie trotzdem, erscheint ein Hinweis, und
„Starten“ bleibt gesperrt. Unterschieden werden:
- nicht eingeschaltet: Knopf „Windows Sandbox jetzt einschalten“. Er schaltet das Feature per DISM ein, dauert 1–3
  Minuten und startet den PC nicht neu.
- eingeschaltet, Neustart nötig.
- Windows Home: dort gibt es die Sandbox nicht.
- Virtualisierung im BIOS/UEFI aus.
- nicht vorhanden.

Die Prüfung (WMI, etwa 1 s) wird 5 Minuten zwischengespeichert.

Von außen sieht NetzMonitor nur den Verkehr der ganzen Sandbox, nicht welches Programm darin was tut. Deshalb läuft in
der Sandbox ein kleiner Wächter (`netzmonitor/sandbox_agent.py`). Er arbeitet mit derselben Technik wie auf dem PC und
schreibt jede Sekunde seinen Stand in einen freigegebenen Ordner. NetzMonitor liest diesen Stand und zeigt ihn im
gewohnten Bericht an, mit Ländern und Sperrlisten.

- Arbeitsordner je Lauf: `daten/sandbox/<sitzung>/` mit `sitzung.wsb`, einer Kopie des netzmonitor-Pakets (`nm/`) und
  `ergebnis/`. Letzterer enthält `auftrag.json`, `stand.json`, `stopp.json` und `agent.log`. Der Ordner wird beim
  nächsten Sandbox-Start gelöscht.
- In die Sandbox eingebunden werden **nur lesend** dein Python und der Programmordner, schreibbar nur der Ergebnisordner.
  Liegt die Exe in einem allgemeinen Ordner (Downloads, Desktop, Dokumente …) oder ist der Ordner sehr groß, kommt nur die
  Exe selbst mit. So kommt das Programm in der Sandbox nicht an deine übrigen Dateien. In der Sandbox wird der
  Programmordner nach `C:\Programm` kopiert, damit das Programm dort schreiben kann.
- Modi: **online**, **Attrappe** und **komplett offline** (die Sandbox hat gar kein Netz; zu sehen sind dann nur die
  gescheiterten Namensauflösungen).
- **Attrappe in der Sandbox** sperrt die ganze Sandbox nach außen, für jeden Prozess. Der Wächter legt dafür Sperrregeln
  für alle Adressen an. Frei bleiben nur Port 53 zum DNS-Server der Sandbox und Loopback. Die Grundeinstellung
  „ausgehend blockieren“ allein wirkt in der Sandbox nicht, das ist getestet. So kommt auch über Dienste oder
  eingeschleusten Code nichts raus, und jeder Versuch steht mit Ziel im Bericht.
- **Alles mitschreiben:** In der Sandbox zeichnet der Wächter den Verkehr *aller* Prozesse auf. Was nicht zum
  Prozessbaum des Programms gehört, steht im Bericht getrennt unter „Sonstiger Verkehr in der Sandbox“, mit der Liste
  der weiteren gestarteten Prozesse. Das ist meist Windows selbst (Defender, Updates, Anmeldung), es können aber auch
  Dienste oder Aufgaben sein, die das Programm angestoßen hat. In der Datenbank tragen diese Zeilen das Präfix `neben_`
  in der Spalte `art`.
- Zwischenablage, Drucker, Mikrofon und Kamera sind für die Sandbox abgeschaltet. Windows erlaubt nur eine Sandbox
  gleichzeitig.
- Die Sandbox bleibt nach dem Ende offen, damit man sich darin umsehen kann. „Sandbox schließen“ beendet sie samt
  Programm. Meldet sich der Wächter 20 Sekunden lang nicht mehr, gilt die Sitzung als abgebrochen (Sandbox geschlossen).

## Integritätsprüfung

NetzMonitor merkt sich Prüfsumme (SHA-256) und Signatur jeder Exe, die ins Netz geht. Alle 10 Minuten schaut es nach
Änderungen. Ist eine Datei neu oder geändert, gleicht es die Prüfsumme mit Hash-Datenbanken ab:

- **Team Cymru Malware Hash Registry** (per DNS, ohne Schlüssel): bekannte Schadsoftware
- **CIRCL hashlookup** (ohne Schlüssel): bekannte saubere Dateien, teils auch bekannte Schadsoftware
- **VirusTotal** (optional): mit eigenem kostenlosem API-Schlüssel unter Einstellungen

Übertragen werden nur Prüfsummen, nie die Dateien. Alarm gibt es bei einem Treffer in einer Datenbank, bei einer
kaputten Signatur, wenn eine vorher signierte Datei unsigniert ist oder wenn der Signierer gewechselt hat.
Dann erscheint eine rote Marke **⚠ Schadsoftware?** bzw. **⚠ verdächtig** am Programm, und Windows zeigt eine Benachrichtigung.
Normale Updates (gleicher Signierer, keine Treffer) stehen nur unter „Meldungen“. Das Ergebnis und die letzte Änderung zeigt
der Rechtsklick auf den Programmnamen. Dort lässt sich auch sofort neu abgleichen („Jetzt mit Hash-Datenbanken abgleichen“).

## Meldungen

Eine Meldung erscheint, wenn ein Programm zum ersten Mal ins Netz geht oder eine gelistete Adresse kontaktiert.
Optional meldet NetzMonitor auch jedes neue Ziel. Die Meldungen erscheinen in der Oberfläche und als
Windows-Benachrichtigung; ein Klick darauf öffnet die Meldungen-Ansicht. In den ersten 30 Minuten nach dem allerersten
Start lernt das Tool die vorhandenen Programme kennen und meldet nichts. Gleiche Treffer kommen höchstens einmal pro Stunde.

### Dienste und verdächtige Ports

Ports werden mit ihrem Dienst angezeigt, z. B. `TCP/993 IMAP verschlüsselt`. Die Namen stammen aus einer eigenen Liste
und der Windows-Datei `drivers\etc\services`. Ports, die typisch für Hintertüren, Krypto-Mining, Tor, IRC-Bots oder
Fernsteuerung sind, bekommen eine Marke: rot **⚠ verdächtiger Port** (z. B. 4444, 31337, Mining 3333/14444) oder gelb
**auffälliger Port** (z. B. IRC, Tor, Telnet, RDP ins Internet). Die Liste steht in `netzmonitor/dienste.py`. Eine Meldung
gibt es höchstens einmal am Tag je Programm und Port, eine Windows-Benachrichtigung nur bei den roten.
E-Mail-Programme auf SMTP-Ports werden nicht gemeldet.

### Eigene Alarme

Zu finden unter Einstellungen → Eigene Alarme.
- **Datenmenge:** Ein Programm schickt in X Minuten mehr als Y MB ins Internet. Das lokale Netz zählt nicht.
  Gemeldet wird höchstens einmal pro Stunde. Einzelne Programme lassen sich direkt aus der Meldung ausnehmen.
- **Gemerkte Programme und Ziele:** Meldung, sobald sie aktiv werden, höchstens einmal pro Stunde. Programme merkst du per
  Rechtsklick auf den Namen, Ziele unter „Verbindungen“ oder in den Einstellungen. Ein Ziel gilt auch für Subdomains.

### Live und Tray

Der Sammler hält die Bytes pro Sekunde der letzten 10 Minuten im Speicher (`netzmonitor/live.py`). Der Tooltip des
Tray-Symbols zeigt alle 2 Sekunden die aktuelle Internet-Datenrate (↑/↓).

### Heimnetz

- **Geräte:** alle, mit denen der PC im Zeitraum Daten ausgetauscht hat, und alle, die Windows aus der ARP-Tabelle kennt.
- **Namen:** Zuerst die Namen, die Geräte selbst per UPnP melden (Fernseher, Lautsprecher, Router: SSDP-Suche über jede
  eigene IPv4, damit ein VPN die Anfrage nicht schluckt), und die Windows-Druckerliste. Diese Namen werden später nicht
  überschrieben. Für die übrigen Geräte dann per Reverse-DNS, beim Router als DNS-Server, per NetBIOS, mDNS und SNMP
  („public“, nur lesen). Die Suche läuft im Hintergrund, mit 6 gleichzeitigen Abfragen, und wird höchstens alle
  6 Stunden je Gerät wiederholt.
- **Sandbox und frühere Netze:** Adressen aus Netzen, die es nicht mehr gibt, stehen in einer eingeklappten Gruppe,
  nur die letzten 10.
- **Hersteller:** aus der MAC-Adresse. Die IEEE-Liste wird einmal per Knopf geladen (`daten/oui.txt`, ca. 1,3 MB).
  Zufällige MAC-Adressen (Datenschutz-Funktion von Handys und Laptops) werden als solche angezeigt.
- **Adapter:** Unter der IP steht, über welchen Netzwerk-Adapter das Gerät erreichbar ist (WLAN, VPN …). Adressen aus
  Netzen, die es nicht mehr gibt (z. B. eine geschlossene Sandbox), sind entsprechend markiert.

## Modi

Der Abschnitt **Modi** oben auf der Seite **Einstellungen** bündelt fünf Schutzfunktionen (Adresse `#modi` führt dorthin). In der Demo ist PowerShell durch eine Attrappe ersetzt, dort ändert sich nichts am System.

- **Notfall-Sperre** (Knopf 🛑 in der Kopfzeile, `notfall.py`): Die Windows-Firewall blockiert für alle Profile allen ausgehenden Verkehr; der alte Wert wird gemerkt und beim Aufheben wiederhergestellt.
  - Offen bleiben Heimnetz (private Adressen, Multicast), DNS, der Windows-Kern auf VPN-Ports (WireGuard 51820, IKEv2 500/4500) und laufende Fernzugriffs-/VPN-Programme (Claude, AnyDesk, TeamViewer, RustDesk, Surfshark …) samt aller Programme in deren Ordner. Eigene Ausnahmen trägst du als Pfade ein.
  - Erlauben-Regeln anderer Programme bleiben wirksam (Grenze der Windows-Firewall).
  - Mit Dauer legt NetzMonitor zuerst eine Aufgabe im Aufgabenplanungs-Ordner „NetzMonitor“ an, die die Sperre auch nach einem Absturz aufhebt.
- **Frage-Modus** (`fragemodus.py`): Startet ein Programm, das nie im Verlauf war, entsteht sofort eine Sperre und eine Meldung mit „Erlauben“ / „Gesperrt lassen“. Windows, Fernzugriff/VPN und Programme aus dem Verlauf sind ausgenommen; Versionsnummern im Pfad zählen nicht. Die erste Verbindung kann durchrutschen.
- **Datenkontingent** (`kontingent.py`): Monatslimit für alle Programme und/oder je Programm, optional nur in einem bestimmten Netz (z. B. Hotspot). Gezählt wird Internetverkehr ab dem Einschalten (Tabelle `kontingent`). Warnung ab 80 %, bei 100 % Meldung oder Sperre bis Monatsende (je Programm per Firewall-Regel, für alles per Notfall-Sperre).
- **Profile je Netzwerk** (`netzprofile.py`): Eigene Liste vertrauter Netze (Windows stuft oft auch das Heimnetz als „Öffentlich“ ein). In jedem anderen Netz: SMB/NetBIOS und Geräteerkennung gesperrt (Regeln „NetzMonitor Unterwegs …“), eingehende Regeln abgeschaltet, Sperren mit „nur in fremden Netzen“ eingeschaltet. Geprüft wird alle 30 s.
- **Upload drosseln** (Rechtsklick auf ein Programm, `drossel.py`): Windows-QoS-Richtlinie „NetzMonitor Drossel N“. Nur Upload; Erkennung am Dateinamen; svchost.exe und ähnliche Sammelprozesse sind ausgeschlossen.
  - **Regler auf der Seite „Programme“** (Spalte „Upload-Limit“): ▲/▼ oder Pfeiltasten ändern die Grenze in 1-Mbit/s-Schritten, Bild auf/ab in 10er-Schritten; ∞ = keine Drosselung. Die Änderung wird nach 0,6 s übernommen (`POST /api/drossel/setzen`).
  - Den Bereich der Regler gibt **Einstellungen → Bandbreite deiner Leitung** vor (Download/Upload in Mbit/s, 1–10000).
  - **Download lässt sich je Programm nicht drosseln.** Dafür bräuchte es einen Kerneltreiber (z. B. WinDivert), und den meldet Microsoft Defender als unerwünschtes Programm. NetzMonitor verzichtet deshalb darauf.

**Kopfzeile:** Rechts oben stehen Notfall-Sperre, **!**, **?**, **i** und **⚙** (Einstellungen mit Modi, `#einstellungen`; ersetzt den früheren Reiter). Der Reiter „Meldungen“ ist durch das runde **!** ersetzt (rote Zahl = ungelesen, `#meldungen` bleibt gültig). Daneben öffnet **?** die Hilfe (`#hilfe`): Inhaltsübersicht mit Sprungknöpfen, Erste Schritte, Anleitungen (aufklappbar), Seiten, Bedienung, Begriffe, Häufige Fragen (aufklappbar), Datenschutz und Grenzen, Über – alle Texte als Daten in den `HILFE_*`-Konstanten in index.html, damit `tr()` jeden Satz übersetzt. Die Sprungknöpfe scrollen per JavaScript, weil die #-Adresse die Seitenwahl steuert. Das runde **i** zeigt Version und den Link zum GitHub-Projekt (`GITHUB_URL` in index.html).

**Programme + Live** (seit 06.12.2026 eine Seite, `#live` führt dorthin): oben die einklappbare Live-Kurve (1/5/10 Min.), darunter zwei Tabellen – **Gerade aktiv** (Verkehr in der letzten Minute) und **Zuletzt aktiv** (im gewählten Zeitraum, aber nicht in der letzten Minute) – mit Rate „jetzt“ (letzte 10 s), Summen im gewählten Zeitraum, Zielen, Rhythmus und Upload-Limit. Programme mit Verkehr stehen oben; umsortiert wird höchstens alle 5 s und nicht, solange die Maus über der Tabelle ist oder ein Regler den Fokus hat. Den früheren Umschalter Einfach/Experte gibt es nicht mehr.

## Windows-Dienste ausblenden

Der Schalter „Windows-Dienste ausblenden“ oben (in Muster, Programme, Live, Verbindungen und Heimnetz) blendet den
Verkehr von Windows selbst aus: System (Windows-Kern), svchost-Dienste und alle Programme aus dem Windows-Ordner. Die
Einstellung merkt sich der Browser.

## Sprache

Einstellungen → „Sprache“: Automatisch (wie Windows) oder Deutsch, English, Français, Español, Italiano, Nederlands,
Polski, Português, Svenska, Dansk, Čeština. Das gilt auch für das Tray-Menü und die Windows-Benachrichtigungen. Ist die
Windows-Sprache keine davon, wird Englisch verwendet.

- Der deutsche Text ist der Schlüssel. Je Sprache gibt es `netzmonitor/static/sprachen/<code>.json`; fehlt ein Eintrag,
  bleibt der deutsche Text stehen.
- Texte mit wechselnden Teilen sind Muster mit `{0}`, `{1}` … Die Oberfläche übersetzt fertige Texte im Browser
  (`tr()`/`trKern()` in `index.html`), Python dasselbe in `netzmonitor/i18n.py`.
- Die Übersetzungen sind maschinell erstellt und nicht muttersprachlich geprüft.

Nach Textänderungen im Code:

    python werkzeuge/texte_sammeln.py                      # schreibt sprachen/_schluessel.json neu
    python werkzeuge/uebersetzung_ergaenzen.py fr          # listet fehlende Schlüssel
    python werkzeuge/uebersetzung_ergaenzen.py fr neu.json # ergänzt {deutsch: übersetzung}
    python werkzeuge/uebersetzung_einlesen.py fr fr.txt    # „Nr<TAB>Text“ je Schlüssel, Platzhalter werden geprüft

## Installationsdatei

`python werkzeuge\installer_bauen.py` baut `dist\NetzMonitor-Setup-<Version>.exe` (Inno Setup 6, Skript
`installer\NetzMonitor.iss`). Mitgeliefert wird Python 3.14.11 in der „embeddable“-Fassung von python.org
(`installer\python-3.14.11-embed-amd64.zip`, nicht im Git; Prüfsumme wird beim Bauen geprüft) – der Ziel-PC
braucht kein Python.

- Installiert nach `C:\Program Files\NetzMonitor`, Daten in `C:\ProgramData\NetzMonitor` (Markierung
  `installiert.txt` neben main.py). Die Verknüpfung startet ohne Rechte; main.py fordert dann per UAC
  Adminrechte an (abgelehnt → nur Ansicht).
- Fragen im Assistenten: Upload/Download der Leitung (Mbit/s), Autostart, Windows Sandbox einschalten (nur wenn
  verfügbar und aus; danach Neustart), Desktop-Verknüpfung. Umgesetzt über `main.py --einrichten`
  (`netzmonitor/einrichtung.py`, Protokoll `einrichtung.log` im Datenordner).
- Deinstallation fragt, ob alles entfernt werden soll, was NetzMonitor in Windows angelegt hat
  (`main.py --aufraeumen`: Notfall-Sperre, Unterwegs-Profil, Blockier-Protokoll, Firewall-Regeln „NetzMonitor…“,
  QoS-Drosselungen, Aufgaben unter `\NetzMonitor\`, Autostart) und ob die Daten gelöscht werden sollen.
- Still: `NetzMonitor-Setup-1.0.exe /VERYSILENT /UPLOAD=40 /DOWNLOAD=100 /TASKS="autostart,desktopicon"`,
  `unins000.exe /VERYSILENT [/AUFRAEUMEN=nein] [/DATEN=loeschen]`.
- Die Setup-Datei ist nicht signiert: Windows SmartScreen warnt beim ersten Start auf fremden PCs.

## Autostart (optional)

Standardmäßig startet NetzMonitor nur, wenn man es braucht. Wer es dauerhaft möchte: Einstellungen → „Automatisch mit Windows
starten“ legt eine Aufgabe in der Aufgabenplanung an. Sie startet das Tool bei der Anmeldung unsichtbar mit Adminrechten, ohne UAC-Abfrage.

## Tests

    python -m unittest discover -s tests

`tests/admintest.py` (als Administrator) prüft Firewall-Regeln, Listen-Sperren, die Auswertung der offenen Ports
und den Autostart und räumt danach alles wieder auf. Das Ergebnis steht in `tests/admintest.txt`.

## Lizenz

GNU General Public License v3.0 – siehe [LICENSE](LICENSE).
