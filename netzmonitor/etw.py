"""Minimaler ETW-Echtzeitkonsument über ctypes (keine Fremdpakete nötig).

Startet eine eigene Trace-Sitzung, aktiviert Anbieter (Provider) und ruft für
jedes Ereignis einen Handler mit (anbieter_data1, ereignis_id, pid, nutzdaten) auf.
Benötigt Administratorrechte.
"""
import ctypes
import ctypes.wintypes as wt
import threading
import uuid

advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

TRACEHANDLE = ctypes.c_uint64
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF
WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_CONTROL_QUERY = 0
EVENT_TRACE_CONTROL_STOP = 1
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
ERROR_ALREADY_EXISTS = 183
ERROR_ACCESS_DENIED = 5


class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def aus_text(cls, text):
        return cls.from_buffer_copy(uuid.UUID(text).bytes_le)


class WNODE_HEADER(ctypes.Structure):
    _fields_ = [("BufferSize", wt.ULONG), ("ProviderId", wt.ULONG),
                ("HistoricalContext", ctypes.c_uint64), ("TimeStamp", ctypes.c_int64),
                ("Guid", GUID), ("ClientContext", wt.ULONG), ("Flags", wt.ULONG)]


class EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [("Wnode", WNODE_HEADER), ("BufferSize", wt.ULONG),
                ("MinimumBuffers", wt.ULONG), ("MaximumBuffers", wt.ULONG),
                ("MaximumFileSize", wt.ULONG), ("LogFileMode", wt.ULONG),
                ("FlushTimer", wt.ULONG), ("EnableFlags", wt.ULONG), ("AgeLimit", wt.LONG),
                ("NumberOfBuffers", wt.ULONG), ("FreeBuffers", wt.ULONG),
                ("EventsLost", wt.ULONG), ("BuffersWritten", wt.ULONG),
                ("LogBuffersLost", wt.ULONG), ("RealTimeBuffersLost", wt.ULONG),
                ("LoggerThreadId", wt.HANDLE), ("LogFileNameOffset", wt.ULONG),
                ("LoggerNameOffset", wt.ULONG)]


class _Eigenschaften(ctypes.Structure):
    """EVENT_TRACE_PROPERTIES mit angehängtem Platz für den Sitzungsnamen."""
    _fields_ = [("p", EVENT_TRACE_PROPERTIES), ("name", ctypes.c_wchar * 1024)]


class SYSTEMTIME(ctypes.Structure):
    _fields_ = [(n, wt.WORD) for n in ("wYear", "wMonth", "wDayOfWeek", "wDay",
                                       "wHour", "wMinute", "wSecond", "wMilliseconds")]


class TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [("Bias", wt.LONG), ("StandardName", wt.WCHAR * 32),
                ("StandardDate", SYSTEMTIME), ("StandardBias", wt.LONG),
                ("DaylightName", wt.WCHAR * 32), ("DaylightDate", SYSTEMTIME),
                ("DaylightBias", wt.LONG)]


class TRACE_LOGFILE_HEADER(ctypes.Structure):
    _fields_ = [("BufferSize", wt.ULONG), ("Version", wt.ULONG),
                ("ProviderVersion", wt.ULONG), ("NumberOfProcessors", wt.ULONG),
                ("EndTime", ctypes.c_int64), ("TimerResolution", wt.ULONG),
                ("MaximumFileSize", wt.ULONG), ("LogFileMode", wt.ULONG),
                ("BuffersWritten", wt.ULONG), ("LogInstanceGuid", GUID),
                ("LoggerName", ctypes.c_void_p), ("LogFileName", ctypes.c_void_p),
                ("TimeZone", TIME_ZONE_INFORMATION), ("BootTime", ctypes.c_int64),
                ("PerfFreq", ctypes.c_int64), ("StartTime", ctypes.c_int64),
                ("ReservedFlags", wt.ULONG), ("BuffersLost", wt.ULONG)]


class EVENT_TRACE_HEADER(ctypes.Structure):
    _fields_ = [("Size", wt.USHORT), ("FieldTypeFlags", wt.USHORT), ("Version", wt.ULONG),
                ("ThreadId", wt.ULONG), ("ProcessId", wt.ULONG),
                ("TimeStamp", ctypes.c_int64), ("Guid", GUID),
                ("ProcessorTime", ctypes.c_uint64)]


class EVENT_TRACE(ctypes.Structure):
    _fields_ = [("Header", EVENT_TRACE_HEADER), ("InstanceId", wt.ULONG),
                ("ParentInstanceId", wt.ULONG), ("ParentGuid", GUID),
                ("MofData", ctypes.c_void_p), ("MofLength", wt.ULONG),
                ("ClientContext", wt.ULONG)]


class EVENT_TRACE_LOGFILEW(ctypes.Structure):
    _fields_ = [("LogFileName", ctypes.c_wchar_p), ("LoggerName", ctypes.c_wchar_p),
                ("CurrentTime", ctypes.c_int64), ("BuffersRead", wt.ULONG),
                ("ProcessTraceMode", wt.ULONG), ("CurrentEvent", EVENT_TRACE),
                ("LogfileHeader", TRACE_LOGFILE_HEADER), ("BufferCallback", ctypes.c_void_p),
                ("BufferSize", wt.ULONG), ("Filled", wt.ULONG), ("EventsLost", wt.ULONG),
                ("EventRecordCallback", ctypes.c_void_p), ("IsKernelTrace", wt.ULONG),
                ("Context", ctypes.c_void_p)]


class EVENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [("Id", wt.USHORT), ("Version", ctypes.c_ubyte), ("Channel", ctypes.c_ubyte),
                ("Level", ctypes.c_ubyte), ("Opcode", ctypes.c_ubyte), ("Task", wt.USHORT),
                ("Keyword", ctypes.c_uint64)]


class EVENT_HEADER(ctypes.Structure):
    _fields_ = [("Size", wt.USHORT), ("HeaderType", wt.USHORT), ("Flags", wt.USHORT),
                ("EventProperty", wt.USHORT), ("ThreadId", wt.ULONG), ("ProcessId", wt.ULONG),
                ("TimeStamp", ctypes.c_int64), ("ProviderId", GUID),
                ("EventDescriptor", EVENT_DESCRIPTOR), ("ProcessorTime", ctypes.c_uint64),
                ("ActivityId", GUID)]


class EVENT_RECORD(ctypes.Structure):
    _fields_ = [("EventHeader", EVENT_HEADER), ("BufferContext", wt.ULONG),
                ("ExtendedDataCount", wt.USHORT), ("UserDataLength", wt.USHORT),
                ("ExtendedData", ctypes.c_void_p), ("UserData", ctypes.c_void_p),
                ("UserContext", ctypes.c_void_p)]


if ctypes.sizeof(ctypes.c_void_p) == 8:  # Plausibilitätsprüfung der Strukturen (x64)
    assert ctypes.sizeof(EVENT_TRACE_PROPERTIES) == 120
    assert ctypes.sizeof(TRACE_LOGFILE_HEADER) == 280
    assert ctypes.sizeof(EVENT_TRACE_LOGFILEW) == 448
    assert ctypes.sizeof(EVENT_RECORD) == 112

EREIGNIS_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(EVENT_RECORD))

advapi32.StartTraceW.argtypes = [ctypes.POINTER(TRACEHANDLE), wt.LPCWSTR, ctypes.c_void_p]
advapi32.StartTraceW.restype = wt.ULONG
advapi32.ControlTraceW.argtypes = [TRACEHANDLE, wt.LPCWSTR, ctypes.c_void_p, wt.ULONG]
advapi32.ControlTraceW.restype = wt.ULONG
advapi32.EnableTraceEx2.argtypes = [TRACEHANDLE, ctypes.POINTER(GUID), wt.ULONG, ctypes.c_ubyte,
                                    ctypes.c_uint64, ctypes.c_uint64, wt.ULONG, ctypes.c_void_p]
advapi32.EnableTraceEx2.restype = wt.ULONG
advapi32.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILEW)]
advapi32.OpenTraceW.restype = TRACEHANDLE
advapi32.ProcessTrace.argtypes = [ctypes.POINTER(TRACEHANDLE), wt.ULONG, ctypes.c_void_p, ctypes.c_void_p]
advapi32.ProcessTrace.restype = wt.ULONG
advapi32.CloseTrace.argtypes = [TRACEHANDLE]
advapi32.CloseTrace.restype = wt.ULONG


class EtwFehler(RuntimeError):
    pass


class EtwSitzung:
    """Eine ETW-Echtzeitsitzung.

    anbieter: Liste von (guid_text, level, schluesselwoerter)
    handler(anbieter_data1, ereignis_id, kopf_pid, nutzdaten_bytes)
    """

    def __init__(self, name, anbieter, handler):
        self.name = name
        self.anbieter = anbieter
        self.handler = handler
        self.fehler = 0
        self._sitzung = TRACEHANDLE(0)
        self._trace = TRACEHANDLE(INVALID_PROCESSTRACE_HANDLE)
        self._cb = EREIGNIS_CALLBACK(self._bei_ereignis)
        self._thread = None

    def _eigenschaften(self):
        e = _Eigenschaften()
        p = e.p
        p.Wnode.BufferSize = ctypes.sizeof(e)
        p.Wnode.Flags = WNODE_FLAG_TRACED_GUID
        p.Wnode.ClientContext = 1  # QPC-Zeitstempel
        p.Wnode.Guid = GUID.from_buffer_copy(uuid.uuid4().bytes_le)
        p.BufferSize = 64  # KB
        p.MinimumBuffers = 4
        p.MaximumBuffers = 64
        p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
        p.FlushTimer = 1  # Sekunden
        p.LoggerNameOffset = ctypes.sizeof(EVENT_TRACE_PROPERTIES)
        return e

    def _anhalten_nach_name(self):
        e = self._eigenschaften()
        advapi32.ControlTraceW(0, self.name, ctypes.byref(e), EVENT_TRACE_CONTROL_STOP)

    def start(self):
        e = self._eigenschaften()
        rc = advapi32.StartTraceW(ctypes.byref(self._sitzung), self.name, ctypes.byref(e))
        if rc == ERROR_ALREADY_EXISTS:  # Reste eines früheren Laufs
            self._anhalten_nach_name()
            e = self._eigenschaften()
            rc = advapi32.StartTraceW(ctypes.byref(self._sitzung), self.name, ctypes.byref(e))
        if rc == ERROR_ACCESS_DENIED:
            raise EtwFehler("Zugriff verweigert – bitte als Administrator starten.")
        if rc != 0:
            raise EtwFehler(f"StartTrace fehlgeschlagen (Code {rc})")

        for guid_text, level, schluessel in self.anbieter:
            guid = GUID.aus_text(guid_text)
            rc = advapi32.EnableTraceEx2(self._sitzung, ctypes.byref(guid),
                                         EVENT_CONTROL_CODE_ENABLE_PROVIDER, level,
                                         schluessel, 0, 0, None)
            if rc != 0:
                self.stop()
                raise EtwFehler(f"EnableTraceEx2 für {guid_text} fehlgeschlagen (Code {rc})")

        lf = EVENT_TRACE_LOGFILEW()
        lf.LoggerName = self.name
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        lf.EventRecordCallback = ctypes.cast(self._cb, ctypes.c_void_p).value
        self._lf = lf  # Referenz halten
        self._trace = TRACEHANDLE(advapi32.OpenTraceW(ctypes.byref(lf)))
        if self._trace.value == INVALID_PROCESSTRACE_HANDLE:
            err = ctypes.get_last_error()
            self.stop()
            raise EtwFehler(f"OpenTrace fehlgeschlagen (Code {err})")

        self._thread = threading.Thread(target=self._verarbeiten, name="etw", daemon=True)
        self._thread.start()

    def _verarbeiten(self):
        advapi32.ProcessTrace(ctypes.byref(self._trace), 1, None, None)

    def _bei_ereignis(self, rec_ptr):
        try:
            rec = rec_ptr.contents
            kopf = rec.EventHeader
            n = rec.UserDataLength
            daten = ctypes.string_at(rec.UserData, n) if n else b""
            self.version = kopf.EventDescriptor.Version   # für Anbieter mit mehreren Ereignis-Layouts
            self.handler(kopf.ProviderId.Data1, kopf.EventDescriptor.Id, kopf.ProcessId, daten)
        except Exception:  # noqa: BLE001 – ein Fehler darf die Sitzung nicht beenden
            self.fehler += 1

    def status(self):
        """Gibt (verlorene_ereignisse, verlorene_puffer) zurück."""
        e = self._eigenschaften()
        rc = advapi32.ControlTraceW(self._sitzung, None, ctypes.byref(e), EVENT_TRACE_CONTROL_QUERY)
        if rc != 0:
            return None
        return e.p.EventsLost, e.p.RealTimeBuffersLost

    def stop(self):
        e = self._eigenschaften()
        if self._sitzung.value:
            advapi32.ControlTraceW(self._sitzung, None, ctypes.byref(e), EVENT_TRACE_CONTROL_STOP)
            self._sitzung = TRACEHANDLE(0)
        if self._trace.value != INVALID_PROCESSTRACE_HANDLE:
            advapi32.CloseTrace(self._trace)
            self._trace = TRACEHANDLE(INVALID_PROCESSTRACE_HANDLE)
        if self._thread:
            self._thread.join(timeout=5)
