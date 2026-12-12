"""Sammelt die deutschen Oberflächentexte aus static/index.html und den Python-Meldungen als Übersetzungsschlüssel.

Aufruf:  python werkzeuge/texte_sammeln.py   → netzmonitor/static/sprachen/_schluessel.json
Dynamische Teile (${…} bzw. {…} in f-Strings) werden zu Platzhaltern {0}, {1}, …
Die Oberfläche übersetzt fertige Textknoten: zuerst exakt, dann über die Platzhalter-Muster. Liefert ein
${…}-Ausdruck HTML, ist der Text dort in mehrere Knoten geteilt – dann wird auch der Schlüssel dort geteilt.
"""
import ast
import json
import os
import re
import sys

BASIS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML = os.path.join(BASIS, "netzmonitor", "static", "index.html")
ZIEL = os.path.join(BASIS, "netzmonitor", "static", "sprachen", "_schluessel.json")
PY_DATEIEN = ["meldungen.py", "sandbox.py", "beobachtung.py", "dienste.py", "webui.py", "tray.py", "integritaet.py",
              "sperrlisten.py", "regelwaechter.py", "heimnetz.py", "fremdregeln.py", "eingehend.py", "blockiert.py",
              "firewall.py", "ablauf.py", "prozesse.py", "trace.py", "autostart.py", "geo.py", "signaturen.py",
              "hosts.py", "rpcwatch.py", "notfall.py", "kontingent.py", "netzprofile.py", "fragemodus.py", "drossel.py"]
# Python-Texte, die nie in der Oberfläche erscheinen
PY_MUELL = re.compile(r"\b(SELECT|INSERT|UPDATE|CREATE|DELETE|WHERE|PRAGMA|powershell|netsh|schtasks|auditpol|"
                      r"Get-\w+|New-\w+|Set-\w+|Remove-\w+|description=|M-SEARCH|HTTP/1\.1|SOFTWARE\\|<\?xml|\$\w+)")
BUCHSTABEN = re.compile(r"[A-Za-zÄÖÜäöüß]{2}")
DEUTSCH = re.compile(r"[äöüÄÖÜß]|\b(der|die|das|und|oder|nicht|nur|mit|ein|eine|ist|wird|kein|keine|alle|auf|für|von|"
                     r"zu|im|bei|nach|aus|noch|wenn|seit|bis|vor|Std|Min|Tage|Programm\w*|Ziel\w*|Verbindung\w*|"
                     r"Sperr\w*|Netz\w*|Gerät\w*|Regel\w*|Meldung\w*|Liste\w*|Dienst\w*|Datei\w*|Integrität)\b")


def text_ok(t):
    """Text aus HTML bzw. zwischen Tags: alles mit Buchstaben, was nicht nach Code aussieht."""
    t = t.strip()
    if not BUCHSTABEN.search(t):
        return False
    if re.search(r"(=>|===|var\(--|;\s*$|^\s*[\w-]+\s*:\s*[\w#-]+;|\bfunction\b)", t):
        return False
    if t in ("NetzMonitor",) or re.fullmatch(r"[A-Z0-9/._:-]+", t):   # Abkürzungen, Protokolle (TCP, DNS, SHA-256:)
        return False
    return True


def literal_ok(t):
    """Text aus einem JS-Stringliteral ohne HTML: nur, was nach deutschem Oberflächentext aussieht."""
    t = re.sub(r"^[^\w(„{]+", "", t.strip())       # führende Symbole (⚠, ⟳, ·) zählen nicht
    if not text_ok(t) or t.startswith(("/api/", "http", "#", ".", "data-", "input[", "tr[", "nm", "[")):
        return False
    if re.fullmatch(r"[a-z_][\w-]*", t):              # Bezeichner (klein)
        return False
    if " " not in t:
        return bool(re.fullmatch(r"[A-ZÄÖÜ][a-zäöüß]+(-[A-ZÄÖÜ]?[a-zäöüß]+)*[.:…]?", t)) or bool(DEUTSCH.search(t))
    return bool(DEUTSCH.search(t)) or t[:1].isupper()


def ausdruck_ende(s, i):
    tiefe, n = 1, len(s)
    while i < n and tiefe:
        c = s[i]
        if c in "\"'`":
            i = literal_ende(s, i)
            continue
        if c == "{":
            tiefe += 1
        elif c == "}":
            tiefe -= 1
        i += 1
    return i


def literal_ende(s, i):
    q, i, n = s[i], i + 1, len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if q == "`" and s.startswith("${", i):
            i = ausdruck_ende(s, i + 2)
            continue
        if c == q:
            return i + 1
        i += 1
    return n


HTML_FUNKTIONEN = set()


def html_funktionen_finden(code):
    """Funktionen, deren Ergebnis HTML enthält (Rückgabe mit '<')."""
    for m in re.finditer(r"(?:function\s+(\w+)\s*\(|const\s+(\w+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>)", code):
        name = m.group(1) or m.group(2)
        rumpf = code[m.end():m.end() + 1500]
        ende = re.search(r"\n(function |const |async function |/\* )", rumpf)
        rumpf = rumpf[:ende.start()] if ende else rumpf
        if re.search(r"[`\"']\s*<[a-zA-Z/]", rumpf):
            HTML_FUNKTIONEN.add(name)


def liefert_html(ausdruck):
    if re.search(r"[`\"']\s*<|<[a-zA-Z/][^>]*>", ausdruck):
        return True
    return any(re.search(r"\b" + re.escape(f) + r"\s*\(", ausdruck) for f in HTML_FUNKTIONEN)


def zerlegen(inhalt):
    """Template-Inhalt → Segmente zwischen Tags: Listen aus ("t", text) | ("x", ausdruck); dazu alle Ausdrücke."""
    segmente, akt, i, n, innere = [], [], 0, len(inhalt), []
    while i < n:
        if inhalt.startswith("${", i):
            e = ausdruck_ende(inhalt, i + 2)
            innere.append(inhalt[i + 2:e - 1])
            akt.append(("x", inhalt[i + 2:e - 1]))
            i = e
        elif inhalt[i] == "<" and re.match(r"</?[a-zA-Z!]", inhalt[i:i + 3]):
            e = i
            while e < n and inhalt[e] != ">":
                if inhalt.startswith("${", e):
                    e2 = ausdruck_ende(inhalt, e + 2)
                    innere.append(inhalt[e + 2:e2 - 1])
                    e = e2
                    continue
                e += 1
            for attr in re.findall(r'(?:title|placeholder|aria-label)="((?:[^"$]|\$\{[^}]*\})*)"', inhalt[i:e + 1]):
                zaehler = iter(range(10))
                k = norm(re.sub(r"\$\{[^}]*\}", lambda _m: "{%d}" % next(zaehler), attr))
                if text_ok(re.sub(r"\{\d\}", "", k)):
                    SCHLUESSEL.add(k)
            segmente.append(akt)
            akt = []
            i = e + 1
        else:
            if akt and akt[-1][0] == "t":
                akt[-1] = ("t", akt[-1][1] + inhalt[i])
            else:
                akt.append(("t", inhalt[i]))
            i += 1
    segmente.append(akt)
    return segmente, innere


def norm(t):
    t = t.replace("\\n", " ").replace('\\"', '"').replace("\\'", "'").replace("\\\\", "\\").replace("&amp;", "&")
    t = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), t)
    return re.sub(r"\s+", " ", t).strip()


def segment_auswerten(seg):
    """An HTML liefernden Ausdrücken teilen; jeder Teil wird zu einem Schlüssel (mit {n} für die übrigen Ausdrücke)."""
    teile, akt = [], []
    for art, wert in seg:
        if art == "x" and liefert_html(wert):
            teile.append(akt)
            akt = []
        else:
            akt.append((art, wert))
    teile.append(akt)
    for teil in teile:
        k, nr = "", 0
        for art, wert in teil:
            if art == "t":
                k += wert.replace("{", "{{").replace("}", "}}") if False else wert
            else:
                k += "{%d}" % nr
                nr += 1
        k = norm(k)
        # Platzhalter am Rand abschneiden ist falsch (sie gehören zum Textknoten) – nur ganz leere Teile verwerfen
        if text_ok(re.sub(r"\{\d\}", "", k)):
            SCHLUESSEL.add(k)


def aus_js(code):
    i, n = 0, len(code)
    while i < n:
        c = code[i]
        if code.startswith("//", i):
            e = code.find("\n", i)
            i = n if e < 0 else e
            continue
        if code.startswith("/*", i):
            e = code.find("*/", i)
            i = n if e < 0 else e + 2
            continue
        if c in "\"'`":
            e = literal_ende(code, i)
            inhalt = code[i + 1:e - 1]
            if c == "`" or re.search(r"<[a-zA-Z/]", inhalt):
                segmente, innere = zerlegen(inhalt)
                for seg in segmente:
                    segment_auswerten(seg)
                for x in innere:
                    aus_js(x)
            elif literal_ok(norm(inhalt)):
                SCHLUESSEL.add(norm(inhalt))
            for attr in re.findall(r'title="([^"$]+)"', inhalt.replace('\\"', '"')):
                if text_ok(norm(attr)):
                    SCHLUESSEL.add(norm(attr))
            i = e
            continue
        if c == "/" and re.search(r"[(,=:!&|?{};\[]\s*$", code[max(0, i - 20):i]):   # Regex-Literal überspringen
            j = i + 1
            while j < n and code[j] not in "/\n":
                j += 2 if code[j] == "\\" else 1
            i = j + 1
            continue
        i += 1


def aus_html(html):
    for t in re.findall(r">([^<>]+)<", html):
        if text_ok(norm(t)):
            SCHLUESSEL.add(norm(t))
    for t in re.findall(r'(?:title|placeholder|aria-label)="([^"]+)"', html):
        if text_ok(norm(t)):
            SCHLUESSEL.add(norm(t))


def aus_python(pfad):
    with open(pfad, encoding="utf-8") as f:
        baum = ast.parse(f.read())
    doc = set()
    for k in ast.walk(baum):
        if isinstance(k, (ast.FunctionDef, ast.ClassDef, ast.Module, ast.AsyncFunctionDef)) and k.body \
                and isinstance(k.body[0], ast.Expr) and isinstance(getattr(k.body[0], "value", None), ast.Constant):
            doc.add(id(k.body[0].value))
    im_fstring = set()
    for k in ast.walk(baum):
        if isinstance(k, ast.JoinedStr):
            teile, nr = [], 0
            for w in k.values:
                if isinstance(w, ast.Constant):
                    im_fstring.add(id(w))
                    teile.append(str(w.value))
                else:
                    teile.append("{%d}" % nr)
                    nr += 1
            t = norm("".join(teile))
            if literal_ok(re.sub(r"\{\d\}", "x", t)) and DEUTSCH.search(t) and not PY_MUELL.search(t):
                SCHLUESSEL.add(t)
    for k in ast.walk(baum):
        if isinstance(k, ast.Constant) and isinstance(k.value, str) and id(k) not in doc and id(k) not in im_fstring:
            t = norm(k.value)
            if literal_ok(t) and not PY_MUELL.search(t) and (" " in t or DEUTSCH.search(t)):
                SCHLUESSEL.add(t)


SCHLUESSEL = set()
# Texte, die der Sammler nicht findet (zusammengesetzt im Code)
EXTRA = ["1 Alarm", "{0} Alarme", "Automatisch (wie Windows)", "Privat", "{0} (alle)", "Klicken: Standort und Route anzeigen",
         "⚠ verdächtig", "NetzMonitor-Sperre", "NetzMonitor: {0} neue Meldungen",
         "{0} soll {1} nicht mehr erreichen dürfen. Der Rest des Programms bleibt online.",
         "{0} wird für alle Programme gesperrt.", "Fernzugriff/VPN: {0}", "Wie viel darf {0} höchstens hochladen?"]


def main():
    with open(HTML, encoding="utf-8") as f:
        text = f.read()
    stil_ende = text.index("</style>")
    skript = text.index("<script>", stil_ende)
    js = text[skript + 8:text.rindex("</script>")]
    html_funktionen_finden(js)
    aus_html(text[stil_ende:skript])
    aus_js(js)
    SCHLUESSEL.update(EXTRA)
    for name in PY_DATEIEN:
        p = os.path.join(BASIS, "netzmonitor", name)
        if os.path.exists(p):
            aus_python(p)
    muell = re.compile(r'(=["{]|\[data-|/api/|--\w|^(Content-Type|Escape|Valid|Query User|svchost\.exe|System|ms|Min)$|'
                       r'^[\w.]+\.(exe|py)$|^NetzMonitor (#|Liste|RPC|Sitzung)$|^[#\\^<-]|^NetzMonitor[\w.:-]*$|^X-|'
                       r'Data Name=|-NoProfile)')
    schluessel = sorted((s for s in SCHLUESSEL if s and len(s) < 600 and not muell.search(s)), key=str.lower)
    os.makedirs(os.path.dirname(ZIEL), exist_ok=True)
    with open(ZIEL, "w", encoding="utf-8") as f:
        json.dump(schluessel, f, ensure_ascii=False, indent=0)
    print(len(schluessel), "Texte,", sum(len(s) for s in schluessel), "Zeichen;",
          len(HTML_FUNKTIONEN), "HTML-Funktionen", file=sys.stderr)


if __name__ == "__main__":
    main()
