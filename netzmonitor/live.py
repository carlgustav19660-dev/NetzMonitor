"""Live-Verkehr: Bytes pro Sekunde der letzten Minuten (nur im Speicher), je Sekunde mit den Programmen dahinter."""
import collections
import threading
import time

from .prozesse import anzeigename, ist_windows

LIVE_S = 600          # so viele Sekunden werden vorgehalten (10 Minuten)
TOP = 3               # Programme je Sekunde im Tooltip


class LivePuffer:
    """Wird aus dem ETW-Rückruf gefüllt (muss schnell sein) und von der Oberfläche/dem Tray gelesen."""

    def __init__(self, sekunden=LIVE_S, uhr=time.time):
        self._uhr = uhr
        self._lock = threading.Lock()
        self._fertig = collections.deque(maxlen=sekunden)   # [sek, raus, rein, raus_lokal, rein_lokal, {schluessel: [4]}]
        self._akt = None

    def buchen(self, schluessel, richtung, groesse, lokal):
        if richtung not in ("raus", "rein"):
            return
        i = (0 if richtung == "raus" else 1) + (2 if lokal else 0)
        sek = int(self._uhr())
        with self._lock:
            a = self._akt
            if a is None or a[0] != sek:
                if a is not None:
                    self._fertig.append(a)
                a = self._akt = [sek, 0, 0, 0, 0, {}]
            a[1 + i] += groesse
            p = a[5].get(schluessel)
            if p is None:
                p = a[5][schluessel] = [0, 0, 0, 0]
            p[i] += groesse

    def _sekunden(self):
        with self._lock:
            liste = list(self._fertig)
            if self._akt is not None:
                liste.append(self._akt)
        return {e[0]: e for e in liste}

    def verlauf(self, sekunden=300, lokal=False, ohne_windows=False):
        """Lückenlos die letzten `sekunden` abgeschlossenen Sekunden: [[sek, raus, rein, [[name, raus, rein], …]], …].
        lokal=False: nur Internet-Verkehr; True: Internet + lokales Netz.
        ohne_windows: Verkehr von Windows selbst (System, svchost-Dienste …) weglassen, auch in den Summen."""
        sekunden = max(10, min(int(sekunden), LIVE_S))
        nach_sek = self._sekunden()
        ende = int(self._uhr()) - 1           # die laufende Sekunde ist noch nicht vollständig
        # Summen je Programm: letzte 10 Sekunden („gerade aktiv“) und ganzes Fenster
        summen = {}
        for sek in range(ende - sekunden + 1, ende + 1):
            e = nach_sek.get(sek)
            if not e:
                continue
            for schluessel, p in e[5].items():
                r, ei = p[0] + (p[2] if lokal else 0), p[1] + (p[3] if lokal else 0)
                if not (r or ei) or (ohne_windows and ist_windows(schluessel)):
                    continue
                s = summen.setdefault(schluessel, [0, 0, 0, 0, 0])   # raus, rein, raus_10s, rein_10s, zuletzt
                s[0] += r
                s[1] += ei
                if sek > ende - 10:
                    s[2] += r
                    s[3] += ei
                s[4] = sek
        programme = sorted(({"schluessel": k, "name": anzeigename(k), "raus": v[0], "rein": v[1], "raus_10s": v[2],
                             "rein_10s": v[3], "zuletzt": v[4]} for k, v in summen.items()),
                           key=lambda p: (-(p["raus_10s"] + p["rein_10s"]), -(p["raus"] + p["rein"])))
        punkte = []
        for sek in range(ende - sekunden + 1, ende + 1):
            e = nach_sek.get(sek)
            if not e:
                punkte.append([sek, 0, 0, []])
                continue
            raus, rein = e[1] + (e[3] if lokal else 0), e[2] + (e[4] if lokal else 0)
            progs = []
            for schluessel, p in e[5].items():
                r, ei = p[0] + (p[2] if lokal else 0), p[1] + (p[3] if lokal else 0)
                if ohne_windows and ist_windows(schluessel):
                    raus -= r
                    rein -= ei
                elif r or ei:
                    progs.append([anzeigename(schluessel), r, ei])
            progs.sort(key=lambda x: -(x[1] + x[2]))
            punkte.append([sek, raus, rein, progs[:TOP]])
        return {"jetzt": ende, "punkte": punkte, "programme": programme[:30]}

    def rate(self, sekunden=3, lokal=False):
        """Mittlere Bytes/s (raus, rein) der letzten abgeschlossenen Sekunden."""
        nach_sek = self._sekunden()
        ende = int(self._uhr()) - 1
        raus = rein = 0
        for sek in range(ende - sekunden + 1, ende + 1):
            e = nach_sek.get(sek)
            if e:
                raus += e[1] + (e[3] if lokal else 0)
                rein += e[2] + (e[4] if lokal else 0)
        return raus / sekunden, rein / sekunden


def rate_text(bps):
    """1536 → '1,5 KB/s'"""
    for einheit in ("B", "KB", "MB", "GB"):
        if bps < 1024 or einheit == "GB":
            zahl = f"{bps:.1f}" if einheit != "B" and bps < 10 else f"{bps:.0f}"
            return zahl.replace(".", ",") + f" {einheit}/s"
        bps /= 1024
