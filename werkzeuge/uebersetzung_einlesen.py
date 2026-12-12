"""Liest eine zeilenweise Übersetzung ein und schreibt netzmonitor/static/sprachen/<code>.json.

Aufruf:  python werkzeuge/uebersetzung_einlesen.py <code> <datei.txt>
Die Textdatei hat genau eine Zeile je Schlüssel in der Reihenfolge von _schluessel.json.
Geprüft wird: Zeilenzahl und dass jede Zeile dieselben Platzhalter {0}, {1} … hat wie ihr Schlüssel.
Vorhandene Einträge der Sprachdatei (z. B. für Schlüssel, die es nicht mehr gibt) bleiben erhalten.
"""
import json
import os
import re
import sys

BASIS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORDNER = os.path.join(BASIS, "netzmonitor", "static", "sprachen")


def main(code, *dateien):
    with open(os.path.join(ORDNER, "_schluessel.json"), encoding="utf-8") as f:
        schluessel = json.load(f)
    zeilen = []
    for datei in dateien:
        with open(datei, encoding="utf-8") as f:
            zeilen += [z for z in f.read().split("\n") if z.strip()]
    # Format „Nummer<Tab>Text“: Nummern müssen lückenlos 1..N sein
    if zeilen and re.match(r"^\d+\t", zeilen[0]):
        nach_nr = {}
        for z in zeilen:
            m = re.match(r"^(\d+)\t(.*)$", z)
            if not m:
                sys.exit(f"{code}: Zeile ohne Nummer: {z[:60]}")
            if int(m.group(1)) in nach_nr:
                sys.exit(f"{code}: Nummer doppelt: {m.group(1)}")
            nach_nr[int(m.group(1))] = m.group(2)
        fehlt = [n for n in range(1, len(schluessel) + 1) if n not in nach_nr]
        if fehlt or len(nach_nr) != len(schluessel):
            sys.exit(f"{code}: fehlende Nummern {fehlt[:20]}, {len(nach_nr)} statt {len(schluessel)}")
        zeilen = [nach_nr[n] for n in range(1, len(schluessel) + 1)]
    if len(zeilen) != len(schluessel):
        sys.exit(f"{code}: {len(zeilen)} Zeilen, erwartet {len(schluessel)}")
    fehler = []
    for nr, (k, v) in enumerate(zip(schluessel, zeilen), 1):
        if sorted(re.findall(r"\{\d\}", k)) != sorted(re.findall(r"\{\d\}", v)):
            fehler.append(f"Zeile {nr}: Platzhalter passen nicht\n  {k}\n  {v}")
    if fehler:
        sys.exit("\n".join(fehler[:20]))
    pfad = os.path.join(ORDNER, f"{code}.json")
    alt = {}
    if os.path.exists(pfad):
        with open(pfad, encoding="utf-8") as f:
            alt = json.load(f)
    alt.update({k: v.strip() for k, v in zip(schluessel, zeilen) if v.strip()})
    with open(pfad, "w", encoding="utf-8") as f:
        json.dump(dict(sorted(alt.items(), key=lambda x: x[0].lower())), f, ensure_ascii=False, indent=0)
    print(f"{code}: {len(zeilen)} Übersetzungen eingelesen")


if __name__ == "__main__":
    main(sys.argv[1], *sys.argv[2:])
