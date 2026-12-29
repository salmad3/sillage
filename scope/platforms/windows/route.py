"""Send ping messages with a limited reach on Windows through IP Helper.

The system owns the socket, so this needs no administrator access and no
firewall rule. One call sends one probe and waits for its answer.
"""

from concurrent.futures import ThreadPoolExecutor
import ctypes as c
from functools import lru_cache
import ipaddress
import socket
import sys

from tracer import PROTOCOL_BYTES, Reply, network, origin  # noqa: F401

from .system import _LOAD_LIBRARY_SEARCH_SYSTEM32, is_tunnel

_SUCCESS = 0
_TIMEOUT = 11010  # IP_REQ_TIMED_OUT
_EXPIRED = 11013  # IP_TTL_EXPIRED_TRANSIT, also IP_HOP_LIMIT_EXCEEDED
_UNREACHABLE = range(11002, 11006)
_AF_INET6 = 23
_INVALID = c.c_void_p(-1).value
_DWORD = c.c_uint32


class _Options(c.Structure):
    # IP_OPTION_INFORMATION
    _fields_ = [("ttl", c.c_ubyte), ("tos", c.c_ubyte), ("flags", c.c_ubyte),
                ("size", c.c_ubyte), ("data", c.c_void_p)]


class _Reply4(c.Structure):
    # ICMP_ECHO_REPLY
    _fields_ = [("address", c.c_ubyte * 4), ("status", _DWORD), ("ms", _DWORD),
                ("size", c.c_uint16), ("reserved", c.c_uint16), ("data", c.c_void_p), ("options", _Options)]


class _Address6(c.Structure):
    # IPV6_ADDRESS_EX is packed. The fields after it are not.
    _pack_ = 1
    _fields_ = [("port", c.c_uint16), ("flow", _DWORD), ("address", c.c_ubyte * 16), ("scope", _DWORD)]


class _Reply6(c.Structure):
    # ICMPV6_ECHO_REPLY
    _fields_ = [("address", _Address6), ("status", _DWORD), ("ms", _DWORD)]


class _Socket6(c.Structure):
    # SOCKADDR_IN6
    _fields_ = [("family", c.c_uint16), ("port", c.c_uint16), ("flow", _DWORD),
                ("address", c.c_ubyte * 16), ("scope", _DWORD)]


class _Socket4(c.Structure):
    # SOCKADDR_IN
    _fields_ = [("family", c.c_uint16), ("port", c.c_uint16), ("address", c.c_ubyte * 4), ("zero", c.c_ubyte * 8)]


def result(version, raw, target):
    """Read one reply, or return None if no router or destination answered."""
    kind = _Reply4 if version == 4 else _Reply6
    if len(raw) < c.sizeof(kind):
        return None
    reply = kind.from_buffer_copy(raw[:c.sizeof(kind)])
    if reply.status not in (_SUCCESS, _EXPIRED, *_UNREACHABLE):
        return None
    packed = bytes(reply.address if version == 4 else reply.address.address)
    if not any(packed):
        return None
    sender = str(ipaddress.ip_address(packed))
    reached = reply.status == _SUCCESS or sender == str(target)
    return Reply(sender, float(reply.ms), reached, reply.status in _UNREACHABLE and not reached)


@lru_cache(maxsize=1)
def _api():
    if sys.platform != "win32":
        raise OSError("Tracing with IP Helper requires Windows")
    api = c.WinDLL("iphlpapi.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32, use_last_error=True)
    for create in (api.IcmpCreateFile, api.Icmp6CreateFile):
        create.argtypes, create.restype = [], c.c_void_p
    api.IcmpCloseHandle.argtypes, api.IcmpCloseHandle.restype = [c.c_void_p], c.c_int
    tail = [c.c_char_p, c.c_uint16, c.POINTER(_Options), c.c_void_p, _DWORD, _DWORD]
    api.IcmpSendEcho.argtypes = [c.c_void_p, _DWORD, *tail]
    api.IcmpSendEcho.restype = _DWORD
    api.Icmp6SendEcho2.argtypes = [c.c_void_p, c.c_void_p, c.c_void_p, c.c_void_p,
                                   c.POINTER(_Socket6), c.POINTER(_Socket6), *tail]
    api.Icmp6SendEcho2.restype = _DWORD
    api.GetBestInterfaceEx.argtypes, api.GetBestInterfaceEx.restype = [c.c_void_p, c.POINTER(_DWORD)], _DWORD
    return api


def _probe(target, ttl, wait):
    api, version = _api(), target.version
    handle = api.IcmpCreateFile() if version == 4 else api.Icmp6CreateFile()
    if handle in (None, _INVALID):
        raise OSError("Windows could not open a tracing handle")
    try:
        options = _Options(ttl=ttl)
        reply = c.create_string_buffer(c.sizeof(_Reply6) + PROTOCOL_BYTES + 256)
        rest = (b"\0" * PROTOCOL_BYTES, PROTOCOL_BYTES, c.byref(options), reply, len(reply), int(wait * 1000))
        if version == 4:
            found = api.IcmpSendEcho(handle, int.from_bytes(target.packed, sys.byteorder), *rest)
        else:
            source = _Socket6(family=_AF_INET6)
            aim = _Socket6(family=_AF_INET6, address=(c.c_ubyte * 16)(*target.packed))
            found = api.Icmp6SendEcho2(handle, None, None, None, c.byref(source), c.byref(aim), *rest)
        if found:
            return result(version, reply.raw, target)
        # Zero can mean Windows could not run the check at all. Read the
        # error before closing the handle, which can replace it.
        error = c.get_last_error()
        if error == _TIMEOUT:
            return None
        raise OSError(error, "Windows could not complete the connection check")
    finally:
        api.IcmpCloseHandle(handle)


class Line:
    """Probes to one address. Use it as a context manager."""

    def __init__(self, target):
        self.target = ipaddress.ip_address(str(target))
        self.pool = None

    def __enter__(self):
        _api()
        self.pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="route")
        return self

    def __exit__(self, *_):
        self.pool.shutdown()

    def exchange(self, ttls, wait):
        ttls = tuple(ttls)
        found = self.pool.map(lambda ttl: _probe(self.target, ttl, wait), ttls)
        return {ttl: reply for ttl, reply in zip(ttls, found) if reply}


def tunnelled(address):
    """Tell whether the system sends this address into a VPN or another tunnel."""
    target = ipaddress.ip_address(str(address))
    name = (_Socket4(family=socket.AF_INET, address=(c.c_ubyte * 4)(*target.packed)) if target.version == 4
            else _Socket6(family=_AF_INET6, address=(c.c_ubyte * 16)(*target.packed)))
    index = _DWORD()
    if _api().GetBestInterfaceEx(c.byref(name), c.byref(index)):
        return False
    return is_tunnel(index.value)
