"""Live-Test „Beobachten in der Windows Sandbox“ über die API des laufenden NetzMonitor.

Startet curl.exe (gibt es in der Sandbox schon) im gewählten Modus, wartet auf das Ende und gibt den
Bericht sowie das Ende von agent.log aus. Aufruf:  python tests/sandbox_livetest.py [attrappe|online|offline]
"""
import json
import os
import sys
import time
import urllib.request

URL = "http://127.0.0.1:8777"
BASIS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CURL = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "curl.exe")
ARGS = os.environ.get("NM_ARGS") or "-s -o NUL --retry 3 --retry-delay 1 --retry-all-errors --connect-timeout 3 https://example.com"


def api(pfad, daten=None):
    anfrage = urllib.request.Request(URL + pfad, data=json.dumps(daten).encode() if daten is not None else None,
                                     headers={"Content-Type": "application/json", "X-NetzMonitor": "1"})
    try:
        with urllib.request.urlopen(anfrage, timeout=60) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {"FEHLER": e.code, "text": e.read().decode("utf-8", "replace")}


def main(modus):
    info = api("/api/beobachtung")
    print("Sandbox verfügbar:", info.get("sandbox"))
    r = api("/api/beobachtung/start", {"pfad": CURL, "argumente": ARGS, "modus": modus, "sandbox": True})
    print("Start:", r)
    if "id" not in r:
        return 1
    sid, t0, letzter = r["id"], time.time(), None
    while time.time() - t0 < 360:
        time.sleep(2)
        a = api("/api/beobachtung")["aktiv"]
        zeile = (a["status"], a["summe"]["dns"], a["summe"]["versuche"], a["summe"]["ziele"], len(a["prozesse"]))
        if zeile != letzter:
            print(f"{time.time() - t0:5.0f}s status={zeile[0]} dns={zeile[1]} versuche={zeile[2]} ziele={zeile[3]} prozesse={zeile[4]}")
            letzter = zeile
        if a["status"] not in ("startet", "laeuft"):
            break
    b = api(f"/api/beobachtung/bericht?id={sid}")
    print("Status:", b["status"], "| Fehler:", b["fehler"], "| Summe:", b["summe"])
    for d in b["daten"]:
        print("  ", d["art"], d["ziel"], d["ip"], d["proto"], d["port"], "x", d["anzahl"], d.get("land"),
              os.path.basename(d["prozess"]))
    log = os.path.join(BASIS, "daten", "sandbox", str(sid), "ergebnis", "agent.log")
    if os.path.isfile(log):
        print("--- agent.log ---")
        print(open(log, encoding="utf-8", errors="replace").read()[-1500:])
    return 0 if b["status"] == "beendet" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "attrappe"))
