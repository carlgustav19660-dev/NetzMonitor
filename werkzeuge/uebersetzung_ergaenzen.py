"""Ergänzt eine Sprachdatei um Einträge aus einer JSON-Datei {deutsch: übersetzung} (prüft die Platzhalter).

Aufruf:  python werkzeuge/uebersetzung_ergaenzen.py <code> <datei.json>
Ohne Datei: listet die Schlüssel aus _schluessel.json, die in <code>.json noch fehlen.
"""
import json
import os
import re
import sys

ORDNER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "netzmonitor", "static", "sprachen")


def main(code, datei=None):
    pfad = os.path.join(ORDNER, f"{code}.json")
    vorhanden = {}
    if os.path.exists(pfad):
        with open(pfad, encoding="utf-8") as f:
            vorhanden = json.load(f)
    if not datei:
        with open(os.path.join(ORDNER, "_schluessel.json"), encoding="utf-8") as f:
            fehlt = [k for k in json.load(f) if k not in vorhanden]
        sys.stdout.reconfigure(encoding="utf-8")
        print("\n".join(fehlt))
        return
    with open(datei, encoding="utf-8") as f:
        neu = json.load(f)
    fehler = [k for k, v in neu.items() if sorted(re.findall(r"\{\d\}", k)) != sorted(re.findall(r"\{\d\}", v))]
    if fehler:
        sys.exit("Platzhalter passen nicht: " + "; ".join(fehler))
    vorhanden.update(neu)
    with open(pfad, "w", encoding="utf-8") as f:
        json.dump(dict(sorted(vorhanden.items(), key=lambda x: x[0].lower())), f, ensure_ascii=False, indent=0)
    print(f"{code}: {len(neu)} ergänzt, {len(vorhanden)} gesamt")


if __name__ == "__main__":
    main(*sys.argv[1:3])
