"""Tray-Symbol (Infobereich neben der Uhr) und App-Fenster – nur mit ctypes, ohne Fremdpakete.

Linksklick öffnet die Oberfläche als eigenes Fenster (Edge im App-Modus), Rechtsklick zeigt ein Menü
mit Öffnen, Aufzeichnung pausieren und Beenden. Das Symbol wird rot bei ungelesenen Alarmen
und grau, solange die Aufzeichnung pausiert ist.
"""
import ctypes
import ctypes.wintypes as w
import os
import struct
import subprocess
import threading
import time
import webbrowser
import winreg

from . import datenbank
from .i18n import tr

user32 = ctypes.WinDLL("user32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, w.HWND, w.UINT, w.WPARAM, w.LPARAM)

WM_DESTROY, WM_CLOSE, WM_COMMAND, WM_NULL = 0x0002, 0x0010, 0x0111, 0x0000
WM_LBUTTONUP, WM_RBUTTONUP, WM_LBUTTONDBLCLK = 0x0202, 0x0205, 0x0203
WM_APP = 0x8000
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP = 1, 2, 4
MF_STRING, MF_SEPARATOR, MF_GRAYED = 0, 0x800, 1
TPM_RIGHTBUTTON, TPM_RETURNCMD, TPM_NONOTIFY = 0x2, 0x100, 0x80
IMAGE_ICON, LR_LOADFROMFILE = 1, 0x10

BEFEHL_OEFFNEN, BEFEHL_PAUSE, BEFEHL_BEENDEN = 1, 2, 3


class WNDCLASSW(ctypes.Structure):
    _fields_ = [("style", w.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int), ("hInstance", w.HINSTANCE), ("hIcon", w.HICON),
                ("hCursor", w.HANDLE), ("hbrBackground", w.HBRUSH), ("lpszMenuName", w.LPCWSTR),
                ("lpszClassName", w.LPCWSTR)]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [("cbSize", w.DWORD), ("hWnd", w.HWND), ("uID", w.UINT), ("uFlags", w.UINT),
                ("uCallbackMessage", w.UINT), ("hIcon", w.HICON), ("szTip", w.WCHAR * 128),
                ("dwState", w.DWORD), ("dwStateMask", w.DWORD), ("szInfo", w.WCHAR * 256),
                ("uVersion", w.UINT), ("szInfoTitle", w.WCHAR * 64), ("dwInfoFlags", w.DWORD),
                ("guidItem", ctypes.c_byte * 16), ("hBalloonIcon", w.HICON)]


user32.DefWindowProcW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
user32.DefWindowProcW.restype = LRESULT
user32.CreateWindowExW.argtypes = [w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD, ctypes.c_int, ctypes.c_int,
                                   ctypes.c_int, ctypes.c_int, w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID]
user32.CreateWindowExW.restype = w.HWND
user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
user32.LoadImageW.argtypes = [w.HINSTANCE, w.LPCWSTR, w.UINT, ctypes.c_int, ctypes.c_int, w.UINT]
user32.LoadImageW.restype = w.HANDLE
user32.CreatePopupMenu.restype = w.HMENU
user32.AppendMenuW.argtypes = [w.HMENU, w.UINT, ctypes.c_size_t, w.LPCWSTR]
user32.TrackPopupMenu.argtypes = [w.HMENU, w.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, w.HWND, w.LPVOID]
user32.PostMessageW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
user32.GetMessageW.argtypes = [ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT]
shell32.Shell_NotifyIconW.argtypes = [w.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
kernel32.GetModuleHandleW.restype = w.HMODULE
user32.SetWindowPos.argtypes = [w.HWND, w.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, w.UINT]
user32.SetForegroundWindow.argtypes = [w.HWND]
user32.ShowWindow.argtypes = [w.HWND, ctypes.c_int]
user32.IsIconic.argtypes = [w.HWND]
user32.IsWindowVisible.argtypes = [w.HWND]


# ---------------------------------------------------------------- Symbole

FARBEN = {"normal": (0xE0, 0x7D, 0x25), "alarm": (0x28, 0x28, 0xC6), "pause": (0x80, 0x80, 0x80)}  # BGR


def ico_erzeugen(pfad, farbe, groesse=32):
    """Kreis in der Farbe mit drei weißen Balken (Netzwerk-Signal) als .ico schreiben."""
    b, g, r = farbe
    pixel = bytearray()
    mitte, radius = (groesse - 1) / 2, groesse / 2 - 0.5
    balken = [(9, 13, 20), (14, 18, 14), (19, 23, 8)]  # (x von, x bis, y oben) in 32er-Raster
    for y in range(groesse - 1, -1, -1):  # BMP: unten zuerst
        for x in range(groesse):
            d = ((x - mitte) ** 2 + (y - mitte) ** 2) ** 0.5
            alpha = max(0.0, min(1.0, radius - d + 0.5))
            weiss = any(x0 <= x * 32 // groesse < x1 and y * 32 // groesse >= y0 and y * 32 // groesse < 24
                        for x0, x1, y0 in balken)
            if alpha <= 0:
                pixel += b"\0\0\0\0"
            elif weiss:
                pixel += bytes((255, 255, 255, int(255 * alpha)))
            else:
                pixel += bytes((b, g, r, int(255 * alpha)))
    maske = b"\0" * (((groesse + 31) // 32) * 4 * groesse)
    bild = struct.pack("<IiiHHIIiiII", 40, groesse, groesse * 2, 1, 32, 0, len(pixel) + len(maske), 0, 0, 0, 0)
    daten = bild + bytes(pixel) + maske
    kopf = struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", groesse, groesse, 0, 0, 1, 32, len(daten), 22)
    with open(pfad, "wb") as f:
        f.write(kopf + daten)


# ---------------------------------------------------------------- App-Fenster

def edge_pfad():
    for wurzel in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        try:
            with winreg.OpenKey(wurzel, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe") as k:
                pfad = winreg.QueryValue(k, None)
                if pfad and os.path.exists(pfad):
                    return pfad
        except OSError:
            pass
    for basis in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
        if basis:
            pfad = os.path.join(basis, "Microsoft", "Edge", "Application", "msedge.exe")
            if os.path.exists(pfad):
                return pfad
    return None


def ist_admin():
    try:
        return bool(shell32.IsUserAnAdmin())
    except OSError:
        return False


def verknuepfung_schreiben(lnk, ziel, argumente, symbol=None):
    """Windows-Verknüpfung (.lnk) über WScript.Shell anlegen (ohne Fremdpakete)."""
    skript = ("$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:NM_LNK); $s.TargetPath = $env:NM_ZIEL; "
              "$s.Arguments = $env:NM_ARGS; $s.WorkingDirectory = Split-Path $env:NM_ZIEL; "
              "if ($env:NM_SYMBOL) { $s.IconLocation = $env:NM_SYMBOL }; $s.Description = 'NetzMonitor'; $s.Save()")
    os.makedirs(os.path.dirname(lnk), exist_ok=True)
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", skript], timeout=30,
                   env=dict(os.environ, NM_LNK=lnk, NM_ZIEL=ziel, NM_ARGS=argumente, NM_SYMBOL=symbol or ""),
                   capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    return os.path.exists(lnk)


_verknuepfung_fertig = set()
_start_lock = threading.Lock()
_letzter_start = 0.0
STARTZEIT_S = 15  # so lange nach einem Start keine weiteren Fenster öffnen (Fenster braucht etwas)


def vorhandenes_fenster(titel="NetzMonitor"):
    """Handle des offenen App-Fensters (Edge-Fenster mit genau diesem Titel) oder None."""
    gefunden = []
    kernel32.OpenProcess.restype = w.HANDLE

    @ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
    def pruefen(hwnd, _l):
        if not user32.IsWindowVisible(hwnd) and not user32.IsIconic(hwnd):
            return True
        puffer = ctypes.create_unicode_buffer(256)
        user32.GetWindowTextW(hwnd, puffer, 256)
        if puffer.value != titel:
            return True
        klasse = ctypes.create_unicode_buffer(64)
        user32.GetClassNameW(hwnd, klasse, 64)
        if not klasse.value.startswith("Chrome_WidgetWin"):
            return True
        pid = w.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        h = kernel32.OpenProcess(0x1000, False, pid.value)  # PROCESS_QUERY_LIMITED_INFORMATION
        if h:
            pfad = ctypes.create_unicode_buffer(1024)
            n = w.DWORD(1024)
            kernel32.QueryFullProcessImageNameW(h, 0, pfad, ctypes.byref(n))
            kernel32.CloseHandle(h)
            if pfad.value.lower().endswith("msedge.exe"):
                gefunden.append(hwnd)
                return False
        return True

    user32.EnumWindows(pruefen, 0)
    return gefunden[0] if gefunden else None


def nach_vorne(hwnd):
    """Fenster wiederherstellen (falls minimiert) und in den Vordergrund holen."""
    if user32.IsIconic(hwnd):
        user32.ShowWindow(hwnd, 9)  # SW_RESTORE
    else:
        user32.ShowWindow(hwnd, 5)  # SW_SHOW
    # kurz "immer oben" setzen, damit es sicher vor allen anderen Fenstern landet
    user32.SetWindowPos(hwnd, -1, 0, 0, 0, 0, 0x0003)   # HWND_TOPMOST, SWP_NOMOVE|SWP_NOSIZE
    user32.SetWindowPos(hwnd, -2, 0, 0, 0, 0, 0x0003)   # HWND_NOTOPMOST
    if not user32.SetForegroundWindow(hwnd):
        # Windows lässt Hintergrundprozesse nicht ohne Weiteres in den Vordergrund:
        # ein kurzer Alt-Tastendruck hebt die Sperre auf
        user32.keybd_event(0x12, 0, 0, 0)
        user32.keybd_event(0x12, 0, 2, 0)
        user32.SetForegroundWindow(hwnd)


def fenster_oeffnen(url, profil_ordner=None, symbol=None, methode=None):
    """Bringt ein schon offenes App-Fenster nach vorne, statt ein weiteres zu öffnen.
    Wiederholte Klicks während des Starts werden ignoriert."""
    global _letzter_start
    if not _start_lock.acquire(blocking=False):
        return True  # ein Start läuft gerade
    try:
        hwnd = vorhandenes_fenster()
        if hwnd:
            nach_vorne(hwnd)
            return True
        if time.time() - _letzter_start < STARTZEIT_S:
            return True  # Fenster ist gerade im Kommen
        _letzter_start = time.time()
        return _fenster_starten(url, profil_ordner, symbol, methode)
    finally:
        _start_lock.release()


def fenster_groesse(wunsch=(1400, 900)):
    """Startgröße des Fensters: Wunschgröße, aber höchstens 92 % des freien Bildschirms (ohne Taskleiste).

    NetzMonitor ist nicht DPI-bewusst; Windows liefert die Arbeitsfläche deshalb in skalierten Punkten,
    passend zu Edges --window-size (bei 1366×768 oder 150 % Skalierung also kleiner als 1400×900)."""
    try:
        rect = (ctypes.c_long * 4)()
        if ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(rect), 0):   # SPI_GETWORKAREA
            frei_b, frei_h = rect[2] - rect[0], rect[3] - rect[1]
            if frei_b > 0 and frei_h > 0:
                return min(wunsch[0], int(frei_b * 0.92)), min(wunsch[1], int(frei_h * 0.92))
    except (AttributeError, OSError):
        pass
    return wunsch


def _fenster_starten(url, profil_ordner=None, symbol=None, methode=None):
    """Oberfläche als eigenes Fenster (Edge-App-Modus) öffnen, sonst im Standardbrowser.

    Ein eigener Profilordner sorgt dafür, dass das Fenster unabhängig vom normalen Edge läuft
    (eigenes Taskleisten-Symbol, Fenstergröße wird gemerkt).
    Läuft NetzMonitor mit Adminrechten, darf Edge nicht direkt gestartet werden: Dann öffnet der
    (normale) Explorer eine Verknüpfung, und Edge läuft mit normalen Benutzerrechten."""
    edge = edge_pfad()
    if not edge:
        webbrowser.open(url)
        return False
    breite, hoehe = fenster_groesse()
    args = [f"--app={url}", f"--window-size={breite},{hoehe}", "--no-first-run"]
    if profil_ordner:
        args.append(f"--user-data-dir={profil_ordner}")
    methode = methode or ("explorer" if ist_admin() else "direkt")
    if methode == "explorer" and profil_ordner:
        lnk = os.path.join(os.path.dirname(profil_ordner), "NetzMonitor.lnk")
        argumente = subprocess.list2cmdline(args)
        if (lnk, argumente) not in _verknuepfung_fertig and verknuepfung_schreiben(lnk, edge, argumente, symbol):
            _verknuepfung_fertig.add((lnk, argumente))
        if os.path.exists(lnk):
            subprocess.Popen(["explorer.exe", lnk], creationflags=subprocess.CREATE_NO_WINDOW)
            return True
    try:
        subprocess.Popen([edge, *args], close_fds=True)
        return True
    except OSError:
        webbrowser.open(url)
        return False


# ---------------------------------------------------------------- Tray

class Tray:
    def __init__(self, url, daten_ordner, db_pfad, stop_event, sammler=None):
        self.url = url
        self.db_pfad = db_pfad
        self.stop = stop_event
        self.sammler = sammler
        self.profil = os.path.join(os.environ.get("LOCALAPPDATA") or daten_ordner, "NetzMonitor", "fenster")
        self.symbole = {}
        for name, farbe in FARBEN.items():
            pfad = os.path.join(daten_ordner, f"symbol_{name}.ico")
            ico_erzeugen(pfad, farbe)
            self.symbole[name] = pfad
        self._hwnd = None
        self._icons = {}
        self._zustand = None
        self._bereit = threading.Event()
        self._wndproc = WNDPROC(self._fensterproc)  # Referenz halten!
        threading.Thread(target=self._schleife, name="tray", daemon=True).start()
        threading.Thread(target=self._beobachten, name="tray-zustand", daemon=True).start()

    def oeffnen(self):
        # nicht im Fenster-Thread starten (PowerShell/Explorer brauchen etwas Zeit)
        threading.Thread(target=fenster_oeffnen, args=(self.url, self.profil, self.symbole.get("normal")),
                         daemon=True).start()

    # ------------------------------------------------------------ Win32

    def _nid(self, flags):
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        nid.uFlags = flags
        nid.uCallbackMessage = WM_APP + 1
        return nid

    def _icon(self, name):
        if name not in self._icons:
            self._icons[name] = user32.LoadImageW(None, self.symbole[name], IMAGE_ICON, 0, 0, LR_LOADFROMFILE)
        return self._icons[name]

    def _hinzufuegen(self):
        nid = self._nid(NIF_MESSAGE | NIF_ICON | NIF_TIP)
        nid.hIcon = self._icon(self._zustand or "normal")
        nid.szTip = "NetzMonitor"
        shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))

    def _schleife(self):
        h_inst = kernel32.GetModuleHandleW(None)
        klasse = WNDCLASSW()
        klasse.lpfnWndProc = self._wndproc
        klasse.hInstance = h_inst
        klasse.lpszClassName = "NetzMonitorTray"
        user32.RegisterClassW(ctypes.byref(klasse))
        self._taskbar_neu = user32.RegisterWindowMessageW("TaskbarCreated")
        self._hwnd = user32.CreateWindowExW(0, "NetzMonitorTray", "NetzMonitor", 0, 0, 0, 0, 0, None, None, h_inst, None)
        self._zustand = "normal"
        self._hinzufuegen()
        self._bereit.set()
        msg = w.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

    def _fensterproc(self, hwnd, nachricht, wparam, lparam):
        if nachricht == WM_APP + 1:
            maus = lparam & 0xFFFF
            if maus == WM_LBUTTONUP:
                self.oeffnen()
            elif maus == WM_RBUTTONUP:
                self._menue()
            return 0
        if nachricht == getattr(self, "_taskbar_neu", -1):  # Explorer neu gestartet
            self._hinzufuegen()
            return 0
        if nachricht == WM_CLOSE:
            user32.DestroyWindow(hwnd)
            return 0
        if nachricht == WM_DESTROY:
            shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._nid(0)))
            user32.PostQuitMessage(0)
            return 0
        return user32.DefWindowProcW(hwnd, nachricht, wparam, lparam)

    def _menue(self):
        menue = user32.CreatePopupMenu()
        pausiert = bool(self.sammler and self.sammler.pausiert)
        user32.AppendMenuW(menue, MF_STRING, BEFEHL_OEFFNEN, tr("NetzMonitor öffnen"))
        user32.AppendMenuW(menue, MF_STRING | (0 if self.sammler else MF_GRAYED), BEFEHL_PAUSE,
                           tr("Aufzeichnung fortsetzen" if pausiert else "Aufzeichnung pausieren"))
        user32.AppendMenuW(menue, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(menue, MF_STRING, BEFEHL_BEENDEN, tr("Beenden"))
        punkt = w.POINT()
        user32.GetCursorPos(ctypes.byref(punkt))
        user32.SetForegroundWindow(self._hwnd)
        befehl = user32.TrackPopupMenu(menue, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                                       punkt.x, punkt.y, 0, self._hwnd, None)
        user32.PostMessageW(self._hwnd, WM_NULL, 0, 0)
        user32.DestroyMenu(menue)
        if befehl == BEFEHL_OEFFNEN:
            self.oeffnen()
        elif befehl == BEFEHL_PAUSE and self.sammler:
            self.sammler.pausiert = not pausiert
            self.aktualisieren()
        elif befehl == BEFEHL_BEENDEN:
            self.stop.set()

    # ------------------------------------------------------------ Zustand

    def _alarme(self):
        conn = datenbank.verbinden(self.db_pfad)
        try:
            return conn.execute("""SELECT COUNT(*) FROM meldungen WHERE gelesen = 0
                                   AND art IN ('sperrliste', 'integritaet')""").fetchone()[0]
        finally:
            conn.close()

    def sprache_geaendert(self):
        """Nach einem Sprachwechsel Tooltip neu schreiben (das Menü wird bei jedem Öffnen neu gebaut)."""
        self._letzter_tip = None
        try:
            self.aktualisieren(alarme_neu=False)
        except Exception:  # noqa: BLE001
            pass

    def aktualisieren(self, alarme_neu=True):
        if not self._bereit.wait(5):
            return
        pausiert = bool(self.sammler and self.sammler.pausiert)
        if alarme_neu or not hasattr(self, "_alarme_zahl"):
            try:
                self._alarme_zahl = self._alarme()
            except Exception:  # noqa: BLE001
                self._alarme_zahl = 0
        alarme = self._alarme_zahl
        zustand = "pause" if pausiert else ("alarm" if alarme else "normal")
        tip = "NetzMonitor – " + tr("Aufzeichnung pausiert" if pausiert else
                                     "Aufzeichnung läuft" if self.sammler else "nur Ansicht")
        if alarme:
            tip += " · " + tr(f"{alarme} Alarme" if alarme > 1 else "1 Alarm")
        if self.sammler and not pausiert and getattr(self.sammler, "live", None):
            from .live import rate_text
            raus, rein = self.sammler.live.rate(3)
            tip += f"\nInternet: ↑ {rate_text(raus)}  ↓ {rate_text(rein)}"
        if tip == getattr(self, "_letzter_tip", None) and zustand == self._zustand:
            return
        self._letzter_tip = tip
        nid = self._nid(NIF_ICON | NIF_TIP)
        nid.hIcon = self._icon(zustand)
        nid.szTip = tip[:127]
        self._zustand = zustand
        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    def _beobachten(self):
        # alle 2 s: Datenrate im Tooltip; alle 10 s: Alarme aus der Datenbank
        n = 0
        while not self.stop.wait(2):
            n += 1
            try:
                self.aktualisieren(alarme_neu=n % 5 == 0)
            except Exception:  # noqa: BLE001
                pass

    def beenden(self):
        if self._hwnd:
            user32.PostMessageW(self._hwnd, WM_CLOSE, 0, 0)
