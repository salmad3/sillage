"""Read per-connection TCP data and path statistics with Windows IP Helper."""

import ctypes as c
import socket
import sys
from typing import NamedTuple, Optional

from .tcp import _LOAD_LIBRARY_SEARCH_SYSTEM32, _Row4, _Row6, _STATES

_DATA = 1  # TcpConnectionEstatsData
_PATH = 3  # TcpConnectionEstatsPath


class _Tcp4(c.Structure):
    _fields_ = _Row4._fields_[:-1]  # MIB_TCPROW has no owner field.


class _Tcp6(c.Structure):
    # MIB_TCP6ROW puts State first, unlike MIB_TCP6ROW_OWNER_PID.
    _fields_ = [("state", c.c_uint32)] + _Row6._fields_[:-2]


class _Data(c.Structure):
    # TCP_ESTATS_DATA_ROD_v0. ULONG is 32 bits on both Windows targets.
    _fields_ = [
        ("out_bytes", c.c_uint64), ("out_segments", c.c_uint64),
        ("in_bytes", c.c_uint64), ("in_segments", c.c_uint64),
        ("segments_out", c.c_uint64), ("segments_in", c.c_uint64),
        ("soft_errors", c.c_uint32), ("reason", c.c_uint32),
        ("snd_una", c.c_uint32), ("snd_nxt", c.c_uint32), ("snd_max", c.c_uint32),
        ("acked", c.c_uint64), ("rcv_nxt", c.c_uint32), ("received", c.c_uint64),
    ]


class _Path(c.Structure):
    # TCP_ESTATS_PATH_ROD_v0 in tcpestats.h consists entirely of ULONGs.
    _fields_ = [(name, c.c_uint32) for name in (
        "FastRetran", "Timeouts", "SubsequentTimeouts", "CurTimeoutCount",
        "AbruptTimeouts", "PktsRetrans", "BytesRetrans", "DupAcksIn",
        "SacksRcvd", "SackBlocksRcvd", "CongSignals", "PreCongSumCwnd",
        "PreCongSumRtt", "PostCongSumRtt", "PostCongCountRtt", "EcnSignals",
        "EceRcvd", "SendStall", "QuenchRcvd", "RetranThresh",
        "SndDupAckEpisodes", "SumBytesReordered", "NonRecovDa", "NonRecovDaEpisodes",
        "AckAfterFr", "DsackDups", "SampleRtt", "SmoothedRtt",
        "RttVar", "MaxRtt", "MinRtt", "SumRtt",
        "CountRtt", "CurRto", "MaxRto", "MinRto",
        "CurMss", "MaxMss", "MinMss", "SpuriousRtoDetections",
    )]


class Counts(NamedTuple):
    rx: int
    tx: int
    enabled_now: bool = False


class PathStats(NamedTuple):
    retrans: int
    rtt: Optional[int]
    enabled_now: bool = False


def _key(connection):
    v6 = connection.family == 6
    row = _Tcp6() if v6 else _Tcp4()
    row.state = _STATES.index(connection.state)
    for side, port in (("local", "lport"), ("remote", "rport")):
        address, _, zone = getattr(connection, side).partition("%")
        getattr(row, side)[:] = socket.inet_pton(socket.AF_INET6 if v6 else socket.AF_INET, address)
        if v6:
            setattr(row, side + "_scope", socket.htonl(int(zone or 0)))
        setattr(row, port, socket.htons(getattr(connection, port)))
    return row


def _functions(dll, prefix):
    get = getattr(dll, "GetPer" + prefix + "ConnectionEStats")
    enable = getattr(dll, "SetPer" + prefix + "ConnectionEStats")
    ptr, uint = c.c_void_p, c.c_uint32
    get.argtypes = [ptr, c.c_int, ptr, uint, uint, ptr, uint, uint, ptr, uint, uint]
    enable.argtypes = [ptr, c.c_int, ptr, uint, uint, uint]
    get.restype = enable.restype = uint
    return get, enable


class Counters:
    def __init__(self):
        if sys.platform != "win32":
            raise OSError("TCP EStats requires Windows")
        dll = c.WinDLL("iphlpapi.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        self.api = {4: _functions(dll, "Tcp"), 6: _functions(dll, "Tcp6")}

    def _read(self, connection, kind, data):
        """Each statistics class has its own one-byte EnableCollection flag."""
        row = _key(connection)
        get, enable = self.api[connection.family]
        active = c.c_ubyte()

        def fetch():
            active.value = 0
            error = get(c.byref(row), kind, c.byref(active), 0, 1, None, 0, 0,
                        c.byref(data), 0, c.sizeof(data))
            if error:
                raise OSError(error, "Cannot read TCP counters")
            return active.value == 1

        enabled_now = not fetch()
        if enabled_now:
            error = enable(c.byref(row), kind, c.byref(c.c_ubyte(1)), 0, 1, 0)
            if error:
                raise OSError(error, "Cannot enable TCP counters")
            if not fetch():
                raise OSError("TCP counter collection is inactive")
        return enabled_now

    def read(self, connection):
        data = _Data()
        enabled_now = self._read(connection, _DATA, data)
        return Counts(data.in_bytes, data.out_bytes, enabled_now)

    def read_path(self, connection):
        path = _Path()
        enabled_now = self._read(connection, _PATH, path)
        # SmoothedRtt is in milliseconds. A sub-millisecond path can round
        # to zero. CountRtt distinguishes that case from an empty sample.
        rtt = path.SmoothedRtt if path.CountRtt and path.SmoothedRtt != 0xFFFFFFFF else None
        return PathStats(path.BytesRetrans, rtt, enabled_now)
