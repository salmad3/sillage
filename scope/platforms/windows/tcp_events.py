"""Pair each Windows connection summary with the process that opened it."""

import ipaddress
import ntpath
import struct
import threading

from . import process, tcp_etw

_AF_INET, _AF_INET6 = 2, 23
_OWNER = struct.Struct("<IIIQ")      # Status, process, compartment, connection block
_SUMMARY = struct.Struct("<QQQ")     # Connection block, data bytes sent, data bytes received
_RETRANSMITTED = struct.Struct("<I")
_RETRANSMITTED_AT = 68
_MAX_OPEN = 65536
_MAX_CLOSED = 20000
_MAX_PROCESSES = 8192


def _sockaddr(data):
    family, port = struct.unpack_from("<H", data)[0], struct.unpack_from("!H", data, 2)[0]
    if family == _AF_INET:
        return str(ipaddress.ip_address(data[4:8])), port, 4
    if family != _AF_INET6 or len(data) < 28:
        raise ValueError("Unexpected address family")
    address, scope = ipaddress.ip_address(data[8:24]), struct.unpack_from("<I", data, 24)[0]
    if address.ipv4_mapped:
        return str(address.ipv4_mapped), port, 4
    return f"{address}%{scope}" if scope else str(address), port, 6


def _endpoint(data, offset):
    size = struct.unpack_from("<I", data, offset)[0]
    if not 16 <= size <= 128 or offset + 4 + size > len(data):
        raise ValueError("Invalid address length")
    return _sockaddr(data[offset + 4:offset + 4 + size]), offset + 4 + size


def _connection(data):
    (local, lport, family), offset = _endpoint(data, 0)
    (remote, rport, _), offset = _endpoint(data, offset)
    status, pid, _, block = _OWNER.unpack_from(data, offset)
    return status, pid, block, dict(family=family, local=local, lport=lport, remote=remote, rport=rport)


def _text(data):
    return data[:len(data) & ~1].decode("utf-16-le", "replace").partition("\0")[0]


def _started(version, data):
    """Return PID, creation time, parent PID and native image path."""
    if version < 3:
        pid, created, parent = struct.unpack_from("<IQI", data)
        return pid, created, parent, _text(data[24 if version else 20:])
    pid, _, created, parent = struct.unpack_from("<IQQI", data)
    # Skip the parent sequence, session, flags and elevation to reach the
    # mandatory label. A SID holds one 32-bit value per subauthority.
    sid = 48
    name = sid + 8 + 4 * data[sid + 1]
    if name >= len(data):
        raise ValueError("Truncated process event")
    return pid, created, parent, _text(data[name:])


class Connections:
    """Hold one bounded interval of closed connections with verified owners."""

    def __init__(self, *, session=tcp_etw.Session, lookup=process.lookup, drives=process.drives):
        self._lookup, self._drives = lookup, drives()
        self._lock = threading.Lock()
        self._processes, self._open, self._closed = {}, {}, []
        self._overflow = self._confirmed = False
        self._losses = (0, 0, 0)
        self._session = None
        try:
            self._session = session(self._record)
        except OSError:
            pass  # Usually no administrator access. TCP then relies on polling.

    def _record(self, event, version, stamp, data):
        if event == tcp_etw.PROCESS_START:
            self._start(*_started(version, data))
        elif event in (tcp_etw.ACCEPTED, tcp_etw.CONNECTED):
            status, pid, block, endpoints = _connection(data)
            owner = None if status else self._owner(pid, stamp)
            opening = "accepted" if event == tcp_etw.ACCEPTED else "connected"
            with self._lock:
                # A reused block supersedes its old owner, even on failure.
                previous = self._open.get(block)
                if previous and previous["opened"] > stamp:
                    return
                self._open.pop(block, None)
                if owner:
                    if previous and previous["opened"] == stamp and previous["opening"] != opening:
                        opening = None
                    self._open[block] = dict(owner, opened=stamp, opening=opening, **endpoints)
                    if len(self._open) > _MAX_OPEN:
                        del self._open[next(iter(self._open))]
        else:
            block, tx, rx = _SUMMARY.unpack_from(data)
            retrans = _RETRANSMITTED.unpack_from(data, _RETRANSMITTED_AT)[0]
            self._close(block, dict(closed=stamp, rx=rx, tx=tx, retrans=retrans))

    def _start(self, pid, created, parent, native):
        path = process.dos_path(native, self._drives)
        name = ntpath.basename(path)
        with self._lock:
            self._processes.pop(pid, None)
            if not name or not name.isprintable():
                return
            self._processes[pid] = dict(pid=pid, created=created, name=name,
                                        image_id=process.image_id(path), ppid=parent)
            if len(self._processes) > _MAX_PROCESSES:
                del self._processes[next(iter(self._processes))]

    def _owner(self, pid, stamp):
        owner = self._processes.get(pid)
        if owner is None:
            # The process predates this trace, so it can still be running.
            running = self._lookup(pid)
            owner = dict(running._asdict(), ppid=0) if running else None
        return owner if owner and 0 < owner["created"] <= stamp else None

    def _close(self, block, counts):
        with self._lock:
            opened = self._open.get(block)
            if opened is None or opened["opened"] > counts["closed"]:
                return
            del self._open[block]
            self._confirmed = True
            if len(self._closed) >= _MAX_CLOSED:
                self._overflow = True
            else:
                self._closed.append(dict(opened, **counts))

    def drain(self):
        """Return connections closed since the last call and whether events cover it."""
        session = self._session
        if session is None:
            return [], False
        try:
            losses = session.losses()
        except OSError:
            losses = None
        with self._lock:
            rows, self._closed = self._closed, []
            overflow, self._overflow = self._overflow, False
            previous, self._losses = self._losses, losses or self._losses
            if losses != previous or overflow:
                # A lost event can hide a reused PID or connection block.
                self._open, self._processes = {}, {}
                return [], False
            # Older Windows versions accept the filter but write no summary.
            return rows, self._confirmed

    def close(self):
        session, self._session = self._session, None
        if session is not None:
            session.close()
        with self._lock:
            self._processes, self._open, self._closed = {}, {}, []
