"""Read Windows TCP ownership snapshots and socket creation timestamps."""

import ctypes as c
import ipaddress
import socket
import sys
from typing import NamedTuple

_ERROR_INSUFFICIENT_BUFFER = 122
_TCP_TABLE_OWNER_PID_ALL = 5
_TCP_TABLE_OWNER_MODULE_ALL = 8
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
_MAX_TABLE = 64 * 1024 * 1024
_STATES = (
    "UNKNOWN", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RECEIVED", "ESTABLISHED",
    "FIN_WAIT_1", "FIN_WAIT_2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB",
)


class TcpConnection(NamedTuple):
    pid: int
    family: int
    local: str
    lport: int
    remote: str
    rport: int
    state: str


# MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID use 32-bit DWORDs on
# both x64 and ARM64. Keep address bytes in their original network order.
class _Row4(c.Structure):
    _fields_ = [
        ("state", c.c_uint32), ("local", c.c_ubyte * 4), ("lport", c.c_uint32),
        ("remote", c.c_ubyte * 4), ("rport", c.c_uint32), ("pid", c.c_uint32),
    ]


class _Row6(c.Structure):
    _fields_ = [
        ("local", c.c_ubyte * 16), ("local_scope", c.c_uint32), ("lport", c.c_uint32),
        ("remote", c.c_ubyte * 16), ("remote_scope", c.c_uint32), ("rport", c.c_uint32),
        ("state", c.c_uint32), ("pid", c.c_uint32),
    ]


# OWNER_MODULE rows add the socket creation FILETIME and an opaque module
# identifier. The latter is never used or returned. The table's first row
# starts at an eight-byte boundary, including on ARM64.
_MODULE = [("created", c.c_int64), ("module", c.c_uint64 * 16)]


class _Module4(c.Structure):
    _fields_ = _Row4._fields_ + _MODULE


class _Module6(c.Structure):
    _fields_ = _Row6._fields_ + _MODULE


def _address(raw, scope, *, mapped_v4=True):
    address = ipaddress.ip_address(bytes(raw))
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped and mapped_v4:
        return str(mapped)
    return f"{address}%{socket.ntohl(scope)}" if scope else str(address)


def _decode(data, family, pid, *, timestamps=False):
    if family == socket.AF_INET:
        row_type = _Module4 if timestamps else _Row4
    else:
        row_type = _Module6 if timestamps else _Row6
    header, stride = c.alignment(row_type), c.sizeof(row_type)
    count = c.c_uint32.from_buffer_copy(data).value
    if count and count > (len(data) - header) // stride:
        raise ValueError("Truncated TCP owner table")
    result = []
    for i in range(count):
        row = row_type.from_buffer_copy(data, header + i * stride)
        if pid is not None and row.pid != pid:
            continue
        state = _STATES[row.state] if row.state < len(_STATES) else "UNKNOWN"
        local = _address(row.local, getattr(row, "local_scope", 0), mapped_v4=not timestamps)
        # For a listener, neither field on the remote side is defined.
        remote, rport = "*", 0
        if state != "LISTEN":
            remote = _address(row.remote, getattr(row, "remote_scope", 0), mapped_v4=not timestamps)
            rport = socket.ntohs(row.rport & 0xFFFF)
        connection = TcpConnection(
            row.pid, 4 if family == socket.AF_INET else 6, local,
            socket.ntohs(row.lport & 0xFFFF), remote, rport, state,
        )
        result.append((connection, row.created) if timestamps else connection)
    return tuple(result)


def _read_table(query, family, kind=_TCP_TABLE_OWNER_PID_ALL):
    # The table may grow between the size query and each subsequent read.
    size = c.c_uint32()
    for _ in range(5):
        buffer = c.create_string_buffer(size.value) if size.value else None
        status = query(buffer, c.byref(size), False, family, kind, 0)
        if not status:
            if buffer is None or size.value > len(buffer):
                raise ValueError("Invalid TCP owner table size")
            return memoryview(buffer)[:size.value]
        if status != _ERROR_INSUFFICIENT_BUFFER:
            raise OSError(f"GetExtendedTcpTable failed with Windows error {status}")
        if not c.sizeof(c.c_uint32) <= size.value <= _MAX_TABLE:
            raise ValueError("Invalid TCP owner table size")
    raise OSError("TCP owner table kept changing size")


def tcp_connections(family, *, pid=None, timestamps=False):
    """Return owner rows, optionally paired with each socket creation FILETIME."""
    if family not in (socket.AF_INET, socket.AF_INET6):
        raise ValueError("Expected AF_INET or AF_INET6")
    if sys.platform != "win32":
        raise OSError("IP Helper requires Windows")
    query = c.WinDLL("iphlpapi.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32).GetExtendedTcpTable
    query.argtypes = [c.c_void_p, c.POINTER(c.c_uint32), c.c_int, c.c_uint32, c.c_int, c.c_uint32]
    query.restype = c.c_uint32
    kind = _TCP_TABLE_OWNER_MODULE_ALL if timestamps else _TCP_TABLE_OWNER_PID_ALL
    return _decode(_read_table(query, family, kind), family, pid, timestamps=timestamps)
