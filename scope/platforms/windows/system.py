"""Read the Windows process list, host usage and adapter counters on demand."""

import ctypes as c
from functools import lru_cache
import sys

from . import process

_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x800
_TH32CS_SNAPPROCESS = 2
_ERROR_NO_MORE_FILES = 18
_IF_TYPE_SOFTWARE_LOOPBACK = 24
_IF_TYPE_TUNNEL = 131
_TUNNELS = (23, 53, _IF_TYPE_TUNNEL)  # PPP and virtual adapters carry most VPNs.
_HARDWARE_INTERFACE = 1
_FILTER_INTERFACE = 2
_ENDPOINT_INTERFACE = 128
_IF_OPER_STATUS_UP = 1

# Use SDK field widths even on hosts with 32-bit wchar_t.
_DWORD = c.c_uint32
_WCHAR = c.c_uint16
_QWORD = c.c_uint64


class _ProcessEntry(c.Structure):
    # PROCESSENTRY32W
    _fields_ = [
        ("size", _DWORD), ("usage", _DWORD), ("pid", _DWORD),
        ("heap", c.c_size_t), ("module", _DWORD), ("threads", _DWORD),
        ("ppid", _DWORD), ("priority", c.c_int32), ("flags", _DWORD),
        ("name", _WCHAR * 260),
    ]


class _Counters(c.Structure):
    # PROCESS_MEMORY_COUNTERS
    _fields_ = [
        ("size", _DWORD), ("faults", _DWORD), ("peak", c.c_size_t),
        ("working_set", c.c_size_t), ("quotas_and_pagefile", c.c_size_t * 6),
    ]


class _Memory(c.Structure):
    # MEMORYSTATUSEX
    _fields_ = [
        ("size", _DWORD), ("load", _DWORD), ("total", _QWORD),
        ("available", _QWORD), ("pagefile_and_virtual", _QWORD * 5),
    ]


class _Interface(c.Structure):
    # MIB_IF_ROW2. GUIDs, MAC addresses and adapter descriptions stay private.
    _fields_ = [
        ("luid", _QWORD), ("index", _DWORD), ("guid", c.c_ubyte * 16),
        ("alias", _WCHAR * 257), ("description", _WCHAR * 257),
        ("address_length", _DWORD), ("addresses", c.c_ubyte * 64),
        ("mtu", _DWORD), ("kind", _DWORD), ("tunnel", _DWORD),
        ("media", _DWORD), ("physical_medium", _DWORD), ("access", _DWORD),
        ("direction", _DWORD), ("flags", c.c_ubyte), ("status", _DWORD),
        ("admin", _DWORD), ("media_state", _DWORD), ("network", c.c_ubyte * 16),
        ("connection", _DWORD), ("speeds", _QWORD * 2),
        ("rx", _QWORD), ("in_packets_and_discards", _QWORD * 3),
        ("rx_errors", _QWORD), ("in_other", _QWORD * 4),
        ("tx", _QWORD), ("out_packets_and_discards", _QWORD * 3),
        ("tx_errors", _QWORD), ("out_other", _QWORD * 4),
    ]


class _Table(c.Structure):
    _fields_ = [("count", _DWORD), ("rows", _Interface * 1)]


@lru_cache(maxsize=1)
def _kernel():
    if sys.platform != "win32":
        raise OSError("System sampling requires Windows")
    api = c.WinDLL("kernel32.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32, use_last_error=True)
    api.CreateToolhelp32Snapshot.argtypes = [_DWORD, _DWORD]
    api.CreateToolhelp32Snapshot.restype = c.c_void_p
    for call in (api.Process32FirstW, api.Process32NextW):
        call.argtypes = [c.c_void_p, c.POINTER(_ProcessEntry)]
        call.restype = c.c_int
    api.CloseHandle.argtypes = [c.c_void_p]
    api.CloseHandle.restype = c.c_int
    api.K32GetProcessMemoryInfo.argtypes = [c.c_void_p, c.POINTER(_Counters), _DWORD]
    api.K32GetProcessMemoryInfo.restype = c.c_int
    api.GetSystemTimeAsFileTime.argtypes = [c.POINTER(_QWORD)]
    api.GetSystemTimeAsFileTime.restype = None
    api.GetSystemTimes.argtypes = [c.POINTER(_QWORD)] * 3
    api.GetSystemTimes.restype = c.c_int
    api.GlobalMemoryStatusEx.argtypes = [c.POINTER(_Memory)]
    api.GlobalMemoryStatusEx.restype = c.c_int
    return api


def _parents():
    api = _kernel()
    handle = api.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if handle in (None, c.c_void_p(-1).value):
        raise OSError("Cannot enumerate processes")
    try:
        parents = {}
        entry = _ProcessEntry(size=c.sizeof(_ProcessEntry))
        found = api.Process32FirstW(handle, c.byref(entry))
        while found:
            if entry.pid:
                parents[entry.pid] = entry.ppid
            found = api.Process32NextW(handle, c.byref(entry))
        if c.get_last_error() != _ERROR_NO_MORE_FILES:
            raise OSError("Incomplete process snapshot")
        return parents
    finally:
        api.CloseHandle(handle)


def cpu():
    # GetSystemTimes includes idle time in the kernel count.
    idle, kernel, user = _QWORD(), _QWORD(), _QWORD()
    if not _kernel().GetSystemTimes(c.byref(idle), c.byref(kernel), c.byref(user)):
        raise OSError("Cannot read system times")
    return idle.value, kernel.value + user.value


def memory():
    state = _Memory(size=c.sizeof(_Memory))
    if not _kernel().GlobalMemoryStatusEx(c.byref(state)):
        raise OSError("Cannot read memory status")
    return state.total, state.total - state.available


def _link(row):
    if row.kind == _IF_TYPE_SOFTWARE_LOOPBACK:
        kind = "loopback"
    elif row.kind == _IF_TYPE_TUNNEL:
        kind = "tunnel"
    elif row.flags & _HARDWARE_INTERFACE and not row.flags & (_FILTER_INTERFACE | _ENDPOINT_INTERFACE):
        kind = "physical"
    else:
        kind = "other"
    alias = bytes(row.alias).decode("utf-16-le", errors="replace").partition("\0")[0]
    return dict(
        name=alias if alias and alias.isprintable() else f"Interface {row.index}",
        kind=kind, up=row.status == _IF_OPER_STATUS_UP,
        rx=row.rx, tx=row.tx, rxErrors=row.rx_errors, txErrors=row.tx_errors,
    )


def _adapters(read):
    """Apply a function to every adapter row while the system table is open."""
    if sys.platform != "win32":
        raise OSError("IP Helper requires Windows")
    api = c.WinDLL("iphlpapi.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    table = c.POINTER(_Table)()
    api.GetIfTable2.argtypes = [c.POINTER(type(table))]
    api.GetIfTable2.restype = _DWORD
    api.FreeMibTable.argtypes = [type(table)]
    api.FreeMibTable.restype = None
    if api.GetIfTable2(c.byref(table)) or not table:
        raise OSError("Cannot read adapter table")
    try:
        count = table.contents.count
        if count > 65536:
            raise ValueError("Invalid adapter count")
        # MIB_IF_TABLE2 includes alignment padding after NumEntries.
        rows = c.cast(table.contents.rows, c.POINTER(_Interface))
        return [read(rows[i]) for i in range(count)]
    finally:
        api.FreeMibTable(table)


def interfaces():
    """Key baselines by interface LUID. Aliases can change during a sample."""
    return dict(_adapters(lambda row: (row.luid, _link(row))))


def is_tunnel(index):
    """Tell whether one adapter, by its index, is a VPN or another tunnel."""
    return (index, True) in _adapters(lambda row: (row.index, row.kind in _TUNNELS))


def identity(pid):
    """Resolve the parent while holding the child process handle open."""
    def read(owner, handle, image, ticks):
        ppid = _parents().get(owner.pid)
        if ppid is not None:
            return image, owner.created, ppid
        return None

    return process.query(pid, read)


def processes():
    """Resolve only processes alive both before and after the parent snapshot."""
    from .browsers import browser_for_executable

    api = _kernel()
    cutoff = _QWORD()
    api.GetSystemTimeAsFileTime(c.byref(cutoff))
    parents = _parents()

    def read(owner, handle, image, ticks):
        if owner.created > cutoff.value:
            return None
        memory = _Counters(size=c.sizeof(_Counters))
        available = api.K32GetProcessMemoryInfo(handle, c.byref(memory), memory.size)
        return dict(
            pid=owner.pid, created=owner.created, name=owner.name, image_id=owner.image_id,
            browser=browser_for_executable(image), ticks=ticks,
            rss=memory.working_set if available else None,
        )

    records = {}
    for pid in parents:
        row = process.query(pid, read)
        if row is not None:
            records[pid] = row
    for pid, row in records.items():
        parent = records.get(parents[pid])
        # A parent can exit and its PID can be reused while its child lives.
        row["ppid"] = parent["pid"] if parent and parent["created"] <= row["created"] else 0
    return list(records.values())
