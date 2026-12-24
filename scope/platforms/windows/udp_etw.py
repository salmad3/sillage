"""One private real-time consumer of Microsoft-Windows-Kernel-Network events."""

import atexit
import ctypes as c
from functools import lru_cache
import os
import re
import struct
import sys
import threading
from typing import NamedTuple
import uuid

_U8, _U16, _U32, _U64 = c.c_ubyte, c.c_uint16, c.c_uint32, c.c_uint64
_GUID = _U8 * 16
_PROVIDER = uuid.UUID("7dd42a49-5329-4832-8dfd-43d979153a88").bytes_le
# UDP send and receive, IPv4 then IPv6. Only copy the fixed endpoint prefix.
_LENGTHS = {42: 20, 43: 20, 58: 44, 59: 44}
_TRACE_REAL_TIME = 0x100
_EVENT_RECORD = 0x10000000
_CONTROL_QUERY, _CONTROL_STOP = 0, 1
_FILTER_TYPE_EVENT_ID = 0x80000200
_ALREADY_STOPPED = (234, 4201, 2402)  # MORE_DATA, WMI_INSTANCE_NOT_FOUND, ACTIVE_CONNECTIONS


class _WnodeHeader(c.Structure):
    _fields_ = [
        ("BufferSize", _U32), ("ProviderId", _U32), ("HistoricalContext", _U64),
        ("TimeStamp", _U64), ("Guid", _GUID), ("ClientContext", _U32), ("Flags", _U32),
    ]


class _Properties(c.Structure):
    _fields_ = [
        ("Wnode", _WnodeHeader), ("BufferSize", _U32), ("MinimumBuffers", _U32),
        ("MaximumBuffers", _U32), ("MaximumFileSize", _U32), ("LogFileMode", _U32),
        ("FlushTimer", _U32), ("EnableFlags", _U32), ("AgeLimit", _U32),
        ("NumberOfBuffers", _U32), ("FreeBuffers", _U32), ("EventsLost", _U32),
        ("BuffersWritten", _U32), ("LogBuffersLost", _U32), ("RealTimeBuffersLost", _U32),
        ("LoggerThreadId", c.c_void_p), ("LogFileNameOffset", _U32), ("LoggerNameOffset", _U32),
    ]


class _Record(c.Structure):
    # EVENT_RECORD, including the embedded EVENT_HEADER and EVENT_DESCRIPTOR.
    _fields_ = [
        ("Size", _U16), ("HeaderType", _U16), ("Flags", _U16), ("EventProperty", _U16),
        ("ThreadId", _U32), ("ProcessId", _U32), ("TimeStamp", _U64), ("ProviderId", _GUID),
        ("Id", _U16), ("Version", _U8), ("Channel", _U8), ("Level", _U8), ("Opcode", _U8),
        ("Task", _U16), ("Keyword", _U64), ("ProcessorTime", _U64), ("ActivityId", _GUID),
        ("BufferContext", _U32), ("ExtendedDataCount", _U16), ("UserDataLength", _U16),
        ("ExtendedData", c.c_void_p), ("UserData", c.c_void_p), ("UserContext", c.c_void_p),
    ]


_Callback = getattr(c, "WINFUNCTYPE", c.CFUNCTYPE)(None, c.POINTER(_Record))


class _Logfile(c.Structure):
    # EVENT_TRACE_LOGFILEW on x64/ARM64. The two output structures are opaque.
    _fields_ = [
        ("LogFileName", c.c_wchar_p), ("LoggerName", c.c_wchar_p), ("CurrentTime", _U64),
        ("BuffersRead", _U32), ("ProcessTraceMode", _U32), ("CurrentEvent", _U64 * 11),
        ("LogfileHeader", _U64 * 35), ("BufferCallback", c.c_void_p), ("BufferSize", _U32),
        ("Filled", _U32), ("EventsLost", _U32), ("EventRecordCallback", _Callback),
        ("IsKernelTrace", _U32), ("Context", c.c_void_p),
    ]


class _Filter(c.Structure):
    _fields_ = [("Ptr", _U64), ("Size", _U32), ("Type", _U32)]


class _Parameters(c.Structure):
    _fields_ = [
        ("Version", _U32), ("EnableProperty", _U32), ("ControlFlags", _U32),
        ("SourceId", _GUID), ("EnableFilterDesc", c.POINTER(_Filter)), ("FilterDescCount", _U32),
    ]


@lru_cache(maxsize=1)
def _api():
    if sys.platform != "win32" or c.sizeof(c.c_void_p) != 8:
        raise OSError("Windows event tracing requires 64-bit Windows")
    api = c.WinDLL("advapi32.dll", winmode=0x800, use_last_error=True)
    api.StartTraceW.argtypes = [c.POINTER(_U64), c.c_wchar_p, c.POINTER(_Properties)]
    api.StartTraceW.restype = _U32
    api.ControlTraceW.argtypes = [_U64, c.c_wchar_p, c.POINTER(_Properties), _U32]
    api.ControlTraceW.restype = _U32
    api.QueryAllTracesW.argtypes = [c.POINTER(c.POINTER(_Properties)), _U32, c.POINTER(_U32)]
    api.QueryAllTracesW.restype = _U32
    api.EnableTraceEx2.argtypes = [_U64, c.POINTER(_GUID), _U32, _U8, _U64, _U64, _U32, c.POINTER(_Parameters)]
    api.EnableTraceEx2.restype = _U32
    api.OpenTraceW.argtypes = [c.POINTER(_Logfile)]
    api.OpenTraceW.restype = _U64
    api.ProcessTrace.argtypes = [c.POINTER(_U64), _U32, c.c_void_p, c.c_void_p]
    api.ProcessTrace.restype = _U32
    api.CloseTrace.argtypes = [_U64]
    api.CloseTrace.restype = _U32
    return api


def _properties(guid):
    # Reserve space after the fixed structure for ETW's session name.
    raw = c.create_string_buffer(c.sizeof(_Properties) + 4096)
    props = _Properties.from_buffer(raw)
    props.Wnode.BufferSize = c.sizeof(raw)
    props.Wnode.Flags = 0x20000  # WNODE_FLAG_TRACED_GUID
    props.Wnode.Guid = guid
    props.LoggerNameOffset = c.sizeof(_Properties)
    return props


def _event_ids(events):
    # EVENT_FILTER_EVENT_ID, including a variable number of 16-bit IDs.
    raw = struct.pack(f"<BBH{len(events)}H", 1, 0, len(events), *events)
    return c.create_string_buffer(raw, len(raw))


class Provider(NamedTuple):
    keywords: int
    lengths: dict        # Minimum payload for each event ID
    versions: frozenset  # Layouts verified against published manifests
    level: int = 4       # Informational


def _check(status):
    if status:
        raise OSError(status, "Windows trace operation failed")


_NAME = re.compile(r"Sillage-(?:TCP|UDP)-([0-9]{1,10})-[0-9a-f]{32}")


def _exists(pid):
    """Whether the ID is in use. Any doubt counts as yes."""
    kernel = c.WinDLL("kernel32.dll", winmode=0x800, use_last_error=True)
    kernel.OpenProcess.argtypes, kernel.OpenProcess.restype = [_U32, c.c_int, _U32], c.c_void_p
    kernel.CloseHandle.argtypes = [c.c_void_p]
    handle = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if handle:
        kernel.CloseHandle(handle)
        return True
    return c.get_last_error() != 87  # ERROR_INVALID_PARAMETER means no such process.


def _names(api):
    """Return the names of the running trace sessions."""
    found, count = [_properties(_GUID()) for _ in range(64)], _U32()
    for props in found:
        props.LogFileNameOffset = props.LoggerNameOffset + 2048
    pointers = (c.POINTER(_Properties) * len(found))(*map(c.pointer, found))
    if api.QueryAllTracesW(pointers, len(found), c.byref(count)) not in (0, 234):  # MORE_DATA
        return []
    return [c.wstring_at(c.addressof(props) + props.LoggerNameOffset) for props in found[:count.value]]


def abandoned(names, exists):
    """Pick the sessions of a Sillage process that is gone.

    Windows keeps a session after its owner is killed and allows only a few.
    """
    owners = ((name, _NAME.fullmatch(name)) for name in names)
    return [name for name, match in owners if match and not exists(int(match[1]))]


def _sweep(api):
    for name in abandoned(_names(api), _exists):
        api.ControlTraceW(0, name, c.byref(_properties(_GUID())), _CONTROL_STOP)


class Session:
    """Own a unique ETW session. Never join or change a logger that is in use."""

    label = "UDP"
    providers = {_PROVIDER: Provider(0x30, _LENGTHS, frozenset((0,)))}

    def __init__(self, sink):
        self._api = _api()
        self._sink = sink
        self._trace = _U64()
        self._controller = threading.Lock()
        self._consumer = None
        self._thread = None
        self._invalid = 0
        self._status = None
        identity = uuid.uuid4()
        name = f"Sillage-{self.label}-{os.getpid()}-{identity.hex}"
        _sweep(self._api)
        self._guid = _GUID.from_buffer_copy(identity.bytes_le)
        props = _properties(self._guid)
        props.Wnode.ClientContext = 1  # QPC, converted to FILETIME by ProcessTrace
        props.LogFileMode = _TRACE_REAL_TIME
        props.FlushTimer = 1
        props.BufferSize = 64
        props.MinimumBuffers = 4
        props.MaximumBuffers = 32
        _check(self._api.StartTraceW(c.byref(self._trace), name, c.byref(props)))
        try:
            atexit.register(self.close)
            self._log = _Logfile()
            self._log.LoggerName = name
            self._log.ProcessTraceMode = _TRACE_REAL_TIME | _EVENT_RECORD
            self._log.EventRecordCallback = _Callback(self._event)
            handle = self._api.OpenTraceW(c.byref(self._log))
            if handle == _U64(-1).value:
                raise c.WinError(c.get_last_error())
            self._consumer = _U64(handle)
            self._thread = threading.Thread(target=self._run, args=(self._consumer,),
                                            daemon=True, name="sillage-" + self.label.lower())
            self._thread.start()
            self._enable()
        except BaseException:
            self.close()
            raise

    def _enable(self):
        # The keywords also cover other events. In Kernel-Network they include
        # TCP. Filter by ID in ETW so those events never use buffer space.
        for guid, wanted in self.providers.items():
            ids = _event_ids(tuple(wanted.lengths))
            desc = _Filter(c.addressof(ids), c.sizeof(ids), _FILTER_TYPE_EVENT_ID)
            params = _Parameters(Version=2, EnableFilterDesc=c.pointer(desc), FilterDescCount=1)
            provider = _GUID.from_buffer_copy(guid)
            _check(self._api.EnableTraceEx2(
                self._trace, c.byref(provider), 1, wanted.level, wanted.keywords, 0, 3000, c.byref(params),
            ))

    def _run(self, consumer):
        self._status = self._api.ProcessTrace(c.byref(consumer), 1, None, None)

    def _event(self, pointer):
        try:
            record = pointer.contents
            wanted = self.providers.get(bytes(record.ProviderId))
            length = wanted.lengths.get(record.Id) if wanted else None
            if length is None:
                return
            if (record.Version not in wanted.versions or not record.UserData
                    or record.UserDataLength < length):
                self._invalid += 1
                return
            self._deliver(record, length)
        except Exception:
            # Exceptions cannot cross the native callback boundary.
            self._invalid += 1

    def _deliver(self, record, length):
        self._sink(record.Id, record.TimeStamp, c.string_at(record.UserData, length))

    def losses(self):
        # Pausing can stop a session on the UI thread during a sample. Never
        # issue a query with a handle that has already been released.
        with self._controller:
            if not self._trace.value or self._status is not None or not self._thread.is_alive():
                raise OSError(self._status, "Trace consumer stopped")
            props = _properties(self._guid)
            _check(self._api.ControlTraceW(self._trace, None, c.byref(props), _CONTROL_QUERY))
            return props.EventsLost, props.RealTimeBuffersLost, self._invalid

    def close(self):
        with self._controller:
            if not self._trace.value:
                return
            props = _properties(self._guid)
            status = self._api.ControlTraceW(self._trace, None, c.byref(props), _CONTROL_STOP)
            if self._consumer is not None:
                self._api.CloseTrace(self._consumer)
                self._consumer = None
            if self._thread and self._thread.is_alive():
                self._thread.join(timeout=3)
            if status not in _ALREADY_STOPPED:
                _check(status)
            self._trace.value = 0
            atexit.unregister(self.close)
