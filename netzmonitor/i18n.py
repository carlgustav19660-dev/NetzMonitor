"""Sprachen der Oberfläche.

Der deutsche Text ist der Schlüssel. Je Sprache gibt es static/sprachen/<code>.json mit {deutsch: übersetzung}.
Schlüssel mit {0}, {1} … sind Muster für Texte mit wechselnden Teilen (Zahlen, Namen).
Fehlt eine Übersetzung, bleibt der deutsche Text stehen.
"""
import ctypes
import json
import os
import re
import threading

ORDNER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "sprachen")

# Code → Name in der eigenen Sprache (Reihenfolge = Auswahlliste)
SPRACHEN = {"de": "Deutsch", "en": "English", "fr": "Français", "es": "Español", "it": "Italiano",
            "nl": "Nederlands", "pl": "Polski", "pt": "Português", "sv": "Svenska", "da": "Dansk", "cs": "Čeština"}
# Gebietsschema für Datum und Zahlen
GEBIET = {"de": "de-DE", "en": "en-GB", "fr": "fr-FR", "es": "es-ES", "it": "it-IT", "nl": "nl-NL", "pl": "pl-PL",
          "pt": "pt-PT", "sv": "sv-SE", "da": "da-DK", "cs": "cs-CZ"}
# Windows-Sprachkennung (primäre LANGID) → Code
_LANGID = {0x07: "de", 0x09: "en", 0x0C: "fr", 0x0A: "es", 0x10: "it", 0x13: "nl", 0x15: "pl", 0x16: "pt",
           0x1D: "sv", 0x06: "da", 0x05: "cs"}


def windows_sprache():
    """Anzeigesprache von Windows als Code; unbekannte Sprachen → Englisch."""
    try:
        langid = ctypes.windll.kernel32.GetUserDefaultUILanguage()
    except (AttributeError, OSError):
        return "de"
    return _LANGID.get(langid & 0x3FF, "en")


def code_pruefen(code):
    if code in (None, "", "auto"):
        return "auto"
    if code not in SPRACHEN:
        raise ValueError("Unbekannte Sprache")
    return code


def wirksam(einstellung):
    """'auto' → Windows-Sprache, sonst der gewählte Code."""
    return windows_sprache() if code_pruefen(einstellung) == "auto" else einstellung


def laden(code):
    """{deutsch: übersetzung} einer Sprache (leer für Deutsch oder wenn die Datei fehlt)."""
    if code == "de":
        return {}
    try:
        with open(os.path.join(ORDNER, f"{code}.json"), encoding="utf-8") as f:
            daten = json.load(f)
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in daten.items() if isinstance(v, str) and v and not k.startswith("_")}


def muster_bauen(woerter):
    """Platzhalter-Schlüssel → [(regex, ziel)], die spezifischsten (meister fester Text) zuerst."""
    liste = []
    for k, v in woerter.items():
        if "{0}" not in k:
            continue
        teile = re.split(r"\{(\d)\}", k)
        rx = "".join(re.escape(t) if i % 2 == 0 else "(.*?)" for i, t in enumerate(teile))
        fest = sum(len(t) for i, t in enumerate(teile) if i % 2 == 0)
        liste.append((fest, re.compile("^" + rx + "$", re.S), v))
    liste.sort(key=lambda x: -x[0])
    return [(rx, v) for _, rx, v in liste]


class Uebersetzer:
    def __init__(self, code="de"):
        self._lock = threading.Lock()
        self.setzen(code)

    def setzen(self, code):
        woerter = laden(code)
        with self._lock:
            self.code = code
            self.woerter = woerter
            self.muster = muster_bauen(woerter)

    def tr(self, text, tiefe=0):
        if not self.woerter or not isinstance(text, str) or not text.strip():
            return text
        m = re.match(r"^(\s*)(.*?)(\s*)$", text, re.S)
        ziel = self._kern(re.sub(r"\s+", " ", m.group(2)), tiefe)
        return text if ziel is None else m.group(1) + ziel + m.group(3)

    def _kern(self, kern, tiefe):
        """Übersetzung eines getrimmten Textes oder None – gleiche Reihenfolge wie trKern() in index.html."""
        ziel = self.woerter.get(kern)
        if ziel is not None or tiefe > 3 or not kern:
            return ziel
        # reine Symbole vorn („⟳ alle ~3 Std.“) zuerst abtrennen – sonst greift ein allgemeines Muster wie „{0} Std.“
        s = re.match(r"^([^\w]+)([^\W\d_].*)$", kern, re.S)
        if s:
            rest = self._kern(s.group(2), tiefe + 1)
            if rest is not None:
                return s.group(1) + rest
        for rx, vorlage in self.muster:
            r = rx.match(kern)
            if r:
                werte = r.groups()
                return re.sub(r"\{(\d)\}", lambda x: self.tr(werte[int(x.group(1))], tiefe + 1)
                              if int(x.group(1)) < len(werte) else x.group(0), vorlage)
        for trenner in (" · ", " – "):           # zusammengesetzte Texte teilweise übersetzen
            if trenner in kern:
                teile = kern.split(trenner)
                neu = [self.tr(t, tiefe + 1) for t in teile]
                if neu != teile:
                    return trenner.join(neu)
        if ", " in kern:                        # Aufzählung nur, wenn jeder Teil bekannt ist
            neu = [self._kern(t, tiefe + 1) for t in kern.split(", ")]
            if all(t is not None for t in neu):
                return ", ".join(neu)
        p = re.match(r"^([\W\d_]+)([^\W\d_].*)$", kern, re.S)   # führende Zeichen/Zahl
        if p:
            rest = self._kern(p.group(2), tiefe + 1)
            if rest is not None:
                return p.group(1) + rest
        return None


aktuell = Uebersetzer("de")


def tr(text):
    """Übersetzt einen fertigen deutschen Text in die eingestellte Sprache."""
    return aktuell.tr(text)


def einstellen(einstellung):
    aktuell.setzen(wirksam(einstellung))
    return aktuell.code
