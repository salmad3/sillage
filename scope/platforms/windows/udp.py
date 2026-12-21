"""Attribute interval bytes from Windows UDP events to verified process lifetimes."""

import ipaddress
import struct
import threading

from . import process, udp_etw

# The provider reports destination first. The event header may identify a
# kernel worker, so always read the owner PID from the event's data instead.
_PREFIX = struct.Struct("<II")
_IPV4 = struct.Struct("!4s4sHH")
_IPV6 = struct.Struct("!16s16sHH")
_MAX_FLOWS = 8192


def _address(packed):
    address = ipaddress.ip_address(packed)
    return str(getattr(address, "ipv4_mapped", None) or address)


class Datagrams:
    """Drain one bounded interval at a time. An empty valid interval means idle."""

    def __init__(self, *, session=udp_etw.Session, lookup=process.lookup):
        self._lookup = lookup
        self._lock = threading.Lock()
        self._flows = {}
        self._overflow = False
        self._losses = (0, 0, 0)
        self._session = None
        self._warning = "UDP monitoring stopped."
        try:
            self._session = session(self._record)
        except OSError as exc:
            code = getattr(exc, "winerror", None) or exc.errno
            if code in (5, 1314):  # ACCESS_DENIED or PRIVILEGE_NOT_HELD
                self._warning = "Run as administrator to enable UDP monitoring."
            else:
                self._warning = "Windows UDP tracing unavailable."

    def _record(self, event, stamp, data):
        pid, size = _PREFIX.unpack_from(data)
        layout = _IPV4 if event in (42, 43) else _IPV6
        destination, source, dport, sport = layout.unpack_from(data, _PREFIX.size)
        sending = event in (42, 58)
        if sending:
            key = pid, source, sport, destination, dport
        else:
            key = pid, destination, dport, source, sport
        with self._lock:
            if len(self._flows) >= _MAX_FLOWS and key not in self._flows:
                self._overflow = True
                return
            first, rx, tx = self._flows.get(key, (stamp, 0, 0))
            # If even one event predates a replacement PID, discard the group.
            if sending:
                tx += size
            else:
                rx += size
            self._flows[key] = min(stamp, first), rx, tx

    def sample(self):
        session = self._session
        if session is None:
            return [], [self._warning], False
        with self._lock:
            flows, self._flows = self._flows, {}
            overflow, self._overflow = self._overflow, False
        try:
            losses = session.losses()
        except OSError:
            return [], ["Windows UDP trace unavailable. Coverage is incomplete."], False
        previous, self._losses = self._losses, losses
        if losses != previous or overflow:
            return [], ["UDP events lost or invalid. Discarded this interval."], False

        rows, warnings, owners = [], set(), {}
        for (pid, local, lport, remote, rport), (stamp, rx, tx) in flows.items():
            if pid not in owners:
                owners[pid] = self._lookup(pid)
            owner = owners[pid]
            if not owner or owner.pid != pid or not 0 < owner.created <= stamp:
                warnings.add("UDP events without a verified owner were omitted.")
                continue
            rows.append(dict(
                pid=pid, created=owner.created, name=owner.name, image_id=owner.image_id,
                local=_address(local), lport=lport, remote=_address(remote), rport=rport,
                family=4 if len(local) == 4 else 6, rx=rx, tx=tx,
            ))
        return rows, sorted(warnings), True

    def close(self):
        session, self._session = self._session, None
        if session is not None:
            session.close()
        with self._lock:
            self._flows.clear()
