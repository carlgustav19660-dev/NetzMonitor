"""Baut die Installationsdatei dist\\NetzMonitor-Setup-<Version>.exe.

Ablauf:
1. build\\NetzMonitor zusammenstellen: main.py, README.md, Paket netzmonitor (ohne __pycache__), Programmsymbol,
   Markierung installiert.txt (Daten dann in %ProgramData%\\NetzMonitor).
2. Python für Windows in der „embeddable“-Fassung nach build\\NetzMonitor\\python entpacken – Prüfsumme wird
   gegen den Wert von python.org geprüft. In python314._pth wird „..“ ergänzt, damit main.py das Paket findet.
3. Inno Setup (ISCC.exe) mit installer\\NetzMonitor.iss aufrufen.

Aufruf:  python werkzeuge\\installer_bauen.py [Pfad\\zur\\python-3.14.11-embed-amd64.zip]
Ohne Pfad wird installer\\python-3.14.11-embed-amd64.zip verwendet (nicht im Git, 12,7 MB).
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import zipfile

PROJEKT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PYTHON_ZIP = "python-3.14.11-embed-amd64.zip"
# SHA-256 laut https://www.python.org/downloads/release/python-31411/
PYTHON_SHA256 = "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"
ISCC = [r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe", r"C:\Program Files\Inno Setup 6\ISCC.exe"]


def version():
    text = open(os.path.join(PROJEKT, "netzmonitor", "__init__.py"), encoding="utf-8").read()
    return re.search(r'__version__\s*=\s*"([^"]+)"', text).group(1)


def sha256(pfad):
    h = hashlib.sha256()
    with open(pfad, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def symbol(ziel):
    """Programmsymbol: das Tray-Symbol (wird beim ersten Start von NetzMonitor erzeugt) oder neu erzeugen."""
    vorhanden = os.path.join(PROJEKT, "daten", "symbol_normal.ico")
    if os.path.exists(vorhanden):
        shutil.copyfile(vorhanden, ziel)
        return
    sys.path.insert(0, PROJEKT)
    from netzmonitor import tray
    tray.ico_erzeugen(ziel, (46, 125, 50))


def main():
    zip_pfad = sys.argv[1] if len(sys.argv) > 1 else os.path.join(PROJEKT, "installer", PYTHON_ZIP)
    if not os.path.exists(zip_pfad):
        sys.exit(f"Python-Paket fehlt: {zip_pfad}\nDownload: https://www.python.org/ftp/python/3.14.11/{PYTHON_ZIP}")
    if sha256(zip_pfad) != PYTHON_SHA256:
        sys.exit(f"Prüfsumme von {zip_pfad} stimmt nicht – Datei nicht verwenden.")
    iscc = next((p for p in ISCC if os.path.exists(p)), None)
    if not iscc:
        sys.exit("Inno Setup 6 (ISCC.exe) nicht gefunden.")

    v = version()
    bau = os.path.join(PROJEKT, "build", "NetzMonitor")
    if os.path.isdir(bau):
        shutil.rmtree(bau)          # nur der eigene Bauordner
    os.makedirs(bau)
    for datei in ("main.py", "README.md"):
        shutil.copy2(os.path.join(PROJEKT, datei), bau)
    shutil.copytree(os.path.join(PROJEKT, "netzmonitor"), os.path.join(bau, "netzmonitor"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    with open(os.path.join(bau, "installiert.txt"), "w", encoding="utf-8") as f:
        f.write(f"NetzMonitor {v} – installierte Fassung. Daten liegen in %ProgramData%\\NetzMonitor.\n")
    symbol(os.path.join(bau, "NetzMonitor.ico"))

    py = os.path.join(bau, "python")
    with zipfile.ZipFile(zip_pfad) as z:
        z.extractall(py)
    pth = next(n for n in os.listdir(py) if n.endswith("._pth"))
    with open(os.path.join(py, pth), "a", encoding="utf-8") as f:
        f.write("..\n")

    ausgabe = os.path.join(PROJEKT, "dist")
    os.makedirs(ausgabe, exist_ok=True)
    erg = subprocess.run([iscc, "/Q", f"/DAppVersion={v}", f"/DQuelle={bau}", f"/DAusgabe={ausgabe}",
                          os.path.join(PROJEKT, "installer", "NetzMonitor.iss")])
    if erg.returncode != 0:
        sys.exit(f"ISCC Fehlercode {erg.returncode}")
    setup = os.path.join(ausgabe, f"NetzMonitor-Setup-{v}.exe")
    print(f"Fertig: {setup} ({os.path.getsize(setup) / 1e6:.1f} MB)")
    print(f"SHA-256: {sha256(setup)}")


if __name__ == "__main__":
    main()
