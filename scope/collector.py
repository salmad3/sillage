"""On-demand macOS socket, process and interface metadata. No packet capture.

The collector never looks names up or writes to disk. Keep one instance per
uninterrupted monitoring session. Drop it on stop so the next session begins
with a fresh baseline. Results are detached from the cached counters.
"""

import calendar
import csv
import ctypes
import hashlib
import ipaddress
import math
import os
import re
import struct
import subprocess
import threading
import time
from functools import lru_cache

import closures
import procnames


_PS = ("/bin/ps", "-axww", "-o", "pid=,ppid=,pcpu=,rss=,lstart=,comm=")
_ACCOUNTING = (*_PS[:-1], "pid=,ppid=,pcpu=,rss=,lstart=,ucomm=")
_KERNEL = object()
_TOOL_ENV = {"LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
# lstart omits the UTC offset. A local clock can repeat an hour in autumn.
PS_ENV = {**_TOOL_ENV, "TZ": "UTC0"}
_NETTOP = (
    "/usr/bin/nettop",
    "-n",
    "-x",
    "-c",
    "-L",
    "1",
    "-J",
    "interface,state,bytes_in,bytes_out,re-tx,rtt_avg",
)
_NETSTAT = ("/usr/sbin/netstat", "-ibn")
_COMMANDS = (_NETSTAT, _NETTOP, _PS)
_TOOLS = frozenset(cmd[0] for cmd in _COMMANDS)
_TOOL_NAMES = frozenset(map(os.path.basename, _TOOLS))
# Leave room for processing and scheduling within the 4.5 s interval limit.
_READ_BUDGET = 1.2
_READ_ERRORS = (OSError, subprocess.SubprocessError, ValueError, csv.Error)
_OWNER = re.compile(r"^(.+)\.(-?\d+)$")
_SOCKET = re.compile(r"^(tcp|udp|quic)([46])\s+(.+?)<->(.+)$", re.I)
_STATES = {
    "LISTENING": "LISTEN",
    "CLOSEWAIT": "CLOSE_WAIT",
    "TIMEWAIT": "TIME_WAIT",
    "FINWAIT1": "FIN_WAIT_1",
    "FINWAIT2": "FIN_WAIT_2",
    "SYNRECEIVED": "SYN_RECEIVED",
    "SYNRCVD": "SYN_RECEIVED",
    "SYNSENT": "SYN_SENT",
    "LASTACK": "LAST_ACK",
}
# A closed socket keeps the identity from its last poll.
_POLLED = ("id", "app", "name", "started", "ppid", "family", "service", "interface")
_MONTHS = {
    name: i + 1 for i, name in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())
}


def _run(cmd):
    # Numeric addressing and fixed English column names. No shell or arguments
    # from process names, trace files, environment-provided paths, or the UI.
    result = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=PS_ENV if cmd in (_PS, _ACCOUNTING) else _TOOL_ENV,
        check=True,
        timeout=2.0,
    )
    return result.stdout.decode("utf-8", "replace")


@lru_cache(maxsize=4096)
def process_start(month, day, clock, year):
    """Convert ps lstart fields produced with PS_ENV to kernel epoch seconds."""
    hour, minute, second = map(int, clock.split(":"))
    return calendar.timegm((int(year), _MONTHS[month], int(day), hour, minute, second))


def _processes(raw, former=None, find=procnames.executable, pending=None, *, accounting=False):
    result, former = {}, former or {}
    for line in raw.splitlines():
        fields = line.split(None, 9)
        if len(fields) != 10:
            continue
        try:
            pid, ppid, cpu, rss = int(fields[0]), int(fields[1]), float(fields[2]), int(fields[3])
            start = process_start(*fields[5:9])
        except (ValueError, KeyError, OverflowError):
            continue
        executable = fields[9].strip()
        if ppid == os.getpid() and executable in (_TOOL_NAMES if accounting else _TOOLS):
            continue
        last = former.get(pid)
        former_owner = last if last and last["started"] == start else None
        if accounting:
            identity = procnames.accounting(executable, former_owner)
        else:
            identity = procnames.identify(executable, pid, former_owner, find, pending)
        result[pid] = dict(
            **identity,
            pid=pid,
            ppid=ppid,
            started=start,
            rss=max(0, rss) * 1024,
            cpu=max(0.0, cpu) if math.isfinite(cpu) else 0.0,
        )
    if not result:
        raise ValueError("No process rows")
    return result


def _endpoint(value, family):
    value = value.strip()
    if value in ("", "*", "*:*", "*.*"):
        return "*", 0
    if value.startswith("[") and "]:" in value:
        host, port = value[1:].rsplit("]:", 1)
    else:
        # Darwin displays IPv6 ports after a period. Colons within the address
        # must survive, including the compressed ::1 and scoped forms.
        separator = "." if family == 6 and "." in value else ":"
        host, sep, port = value.rpartition(separator)
        if not sep:
            raise ValueError("Endpoint lacks a port")
    if host not in ("", "*"):
        address = ipaddress.ip_address(host)
        # Darwin can report the same IPv4 endpoint over an IPv6-mapped
        # address. Keep the wire family but count a single destination.
        host = str(getattr(address, "ipv4_mapped", None) or address)
    port = 0 if port == "*" else int(port)
    if not 0 <= port <= 65535:
        raise ValueError("Bad port")
    return host or "*", port


def _rtt_ms(s):
    parts = s.lower().split()
    if not parts:
        return 0.0
    try:
        n = float(parts[0])
    except ValueError:
        return 0.0
    factor = {"us": 0.001, "µs": 0.001, "s": 1000}.get(parts[-1], 1.0)
    return max(0.0, n * factor) if math.isfinite(n) else 0.0


def _state(raw, proto, local_port, remote, remote_port):
    clean = re.sub("[^A-Z0-9]", "", raw.upper())
    if clean:
        return _STATES.get(clean, clean)
    if proto == "TCP":
        return "UNKNOWN"
    if remote != "*" and remote_port:
        return "CONNECTED"
    return "BOUND" if local_port else "UNBOUND"


def _identity(owner, proto, family, local, lport, remote, rport, iface):
    # Wildcard sockets on different interfaces can share a local port.
    return (owner["pid"], owner["started"], owner["name"], proto, family, local, lport,
            remote, rport, iface if remote == "*" else "")


def _digest(identity):
    return hashlib.blake2b(repr(identity).encode(), digest_size=12).hexdigest()


def _flows(raw, processes, warnings):
    rows = csv.reader(raw.splitlines(), quoting=csv.QUOTE_NONE)
    header = [s.strip() for s in next(rows, [])]
    # The socket or process column is unlabeled. nettop also appends an
    # empty column to every row. Locate the first empty header, not the last.
    if not {"", "bytes_in", "bytes_out", "state", "interface"} <= set(header):
        raise ValueError("Unrecognized nettop output")
    label = header.index("")
    index = {name: i for i, name in enumerate(header) if name}
    owner = None
    saw_process = False
    by_key = {}
    skipped = 0
    for row in rows:
        if not row:
            continue
        # macOS can print an unquoted comma in an executable name.
        extra = max(0, len(row) - len(header))
        text = ",".join(row[label : label + extra + 1]).strip()
        match = _SOCKET.match(text)
        if not match:
            m = _OWNER.match(text)
            owner = None
            if m:
                saw_process = True
                pid = int(m.group(2))
                owner = processes.get(pid)
                if not owner:
                    name = procnames.label(m.group(1))
                    owner = dict(app=name, name=name, pid=pid, ppid=0, started=0, cpu=0.0, rss=0)
            elif "<->" in text:
                skipped += 1
            continue
        if owner is None or extra:
            skipped += 1
            continue
        wire, family, client, peer = match.groups()
        wire, family = wire.upper(), int(family)
        proto = "TCP" if wire == "TCP" else "UDP"
        try:
            local, lport = _endpoint(client, family)
            remote, rport = _endpoint(peer, family)
            iface = row[index["interface"]].strip()
            state = _state(row[index["state"]], proto, lport, remote, rport)
            rx = max(0, int(row[index["bytes_in"]] or 0))
            tx = max(0, int(row[index["bytes_out"]] or 0))
            retrans = max(0, int(row[index["re-tx"]] or 0)) if "re-tx" in index else 0
            rtt = _rtt_ms(row[index["rtt_avg"]]) if "rtt_avg" in index else 0.0
        except (ValueError, IndexError):
            skipped += 1
            continue
        # Process summary counters include the following socket counters.
        # Only consume the latter. A QUIC row may also have a UDP counterpart.
        key = _identity(owner, proto, family, local, lport, remote, rport, iface)
        prior = by_key.get(key)
        if prior:
            multiple = proto == "UDP" and remote == "*" and wire == "UDP" and not prior["service"]
            if multiple:
                prior["sockets"] += 1
            for field, n in [("rx", rx), ("tx", tx), ("retrans", retrans)]:
                prior[field] = prior[field] + n if multiple else max(prior[field], n)
            if wire == "QUIC":
                prior["service"] = "QUIC"
            prior["rtt"] = max(prior["rtt"], rtt)
            continue
        by_key[key] = dict(
            id=_digest(key),
            app=owner["app"],
            name=owner["name"],
            pid=owner["pid"],
            started=owner["started"],
            ppid=owner["ppid"],
            proto=proto,
            family=family,
            service="QUIC" if wire == "QUIC" else "",
            local=local,
            lport=lport,
            remote=remote,
            rport=rport,
            interface=iface,
            state=state,
            rx=rx,
            tx=tx,
            rtt=rtt,
            retrans=retrans,
            sockets=1,
            drx=0,
            dtx=0,
        )
    if skipped:
        warnings.append(f"{skipped} socket rows could not be attributed or parsed.")
    if not saw_process or (skipped and not by_key):
        raise ValueError("No socket rows could be read")
    return list(by_key.values())


def _interfaces(raw):
    # Link-level rows only. The per-address rows repeat the same totals.
    links = {}
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) < 10 or not fields[2].startswith("<Link#"):
            continue
        name = fields[0].rstrip("*")
        try:
            _, rx_errors, rx, _, tx_errors, tx, _ = (int(v) if v != "-" else 0 for v in fields[-7:])
        except ValueError:
            continue
        kind = (
            "physical"
            if re.fullmatch(r"en\d+", name)
            else "loopback"
            if name.startswith("lo")
            else "tunnel"
            if name.startswith(("utun", "tun", "ipsec"))
            else "other"
        )
        links[name] = dict(
            name=name,
            kind=kind,
            up=not fields[0].endswith("*"),
            rx=rx,
            tx=tx,
            drx=0,
            dtx=0,
            rxErrors=rx_errors,
            txErrors=tx_errors,
        )
    if not links:
        raise ValueError("Missing interface rows")
    return list(links.values())


def _transport(f):
    # The PID can briefly disappear from ps while nettop still lists its
    # sockets. Do not depend on the changing owner label for this check.
    return (
        f["pid"], f["proto"], f["family"], f["local"], f["lport"],
        f["remote"], f["rport"], f["interface"] if f["remote"] == "*" else "",
    )


def _deltas(rows, previous, id_field, count_new, recent=()):
    now = {}
    for row in rows:
        key = row[id_field]
        counts = (row["rx"], row["tx"], row.get("retrans", 0))
        old = previous.get(key)
        if old is None:
            # A returning socket or a fallback process name may bring its
            # entire lifetime counter with it. Start a new baseline instead.
            fresh = count_new and row.get("started") and not any(
                _transport(row) in sockets for sockets in recent
            )
            old = (0, 0, 0) if fresh else counts
        retained = []
        for i, field in enumerate(("drx", "dtx", "dretrans")):
            before, after = old[i], counts[i]
            if i < 2 or "retrans" in row:
                row[field] = 0 if before is None else max(0, after - before)
            # nettop can briefly emit blank (parsed as 0) counters. If a
            # nonzero counter disappears, rebaseline on its first return.
            retained.append(None if after == 0 and before != 0 else after)
        now[key] = tuple(retained)
    return now


def _endpoints(f):
    # An event can report a mapped address with a different wire family.
    return f["pid"], f["proto"], f["local"], f["lport"], f["remote"], f["rport"]


def _closed_event(row):
    return closures.Closed(_endpoints(row), row["opened"], row["rx"], row["tx"], row)


def _closed_flow(credit):
    """Describe a closed socket under the identity the poll gave it, if any."""
    event, polled = credit.event.detail, credit.row or {}
    fields = {key: value for key, value in event.items() if key != "opened"}
    identity = _identity(event, *(event[key] for key in (
        "proto", "family", "local", "lport", "remote", "rport", "interface")))
    base = dict(fields, id=_digest(identity), service="", sockets=1)
    return dict(
        base, **{key: polled[key] for key in _POLLED if key in polled}, **dict(
            state="CLOSED", closed=True, rtt=0.0, drx=credit.drx, dtx=credit.dtx,
            dretrans=max(0, event["retrans"] - polled.get("retrans", 0)),
        ))


# Darwin SDK sys/sysctl.h and sys/proc.h, 64-bit kinfo_proc on Intel and
# Apple silicon. Read only p_starttime.tv_sec, p_pid, p_comm and e_ppid.
_KINFO = struct.Struct("=q32xi199x17s300xi84x")


def _kernel_owners(data, previous):
    if not data or len(data) % _KINFO.size:
        raise ValueError("Incomplete kernel process table")
    current = {}
    parent = os.getpid()
    for start, pid, raw, ppid in _KINFO.iter_unpack(data):
        if pid < 0 or ppid < 0 or pid in current or start < 0:
            raise ValueError("Invalid kernel process table")
        name = raw.partition(b"\0")[0].decode("utf-8", "replace")
        if ppid == parent and name in _TOOL_NAMES:
            continue
        last = previous.get(pid)
        owner = last if last and start and last["started"] == start else None
        current[pid] = dict(**procnames.accounting(name, owner), pid=pid, ppid=ppid, started=start,
                            cpu=0.0, rss=0, cpuKnown=False, rssKnown=False)
    # Reject an incompatible layout rather than accepting incorrect owners.
    if parent not in current or current[parent]["ppid"] != os.getppid():
        raise ValueError("Unrecognized kernel process table")
    return current


class _Mach:
    """Public Darwin host_statistics interfaces, using SDK integer word counts."""

    def __init__(self):
        self.lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        self.lib.sysctl.argtypes = (ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                                    ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t)
        self.host = self.lib.mach_host_self()
        self.page = os.sysconf("SC_PAGE_SIZE")
        self.ram = self.page * os.sysconf("SC_PHYS_PAGES")

    def owners(self, previous):
        # CTL_KERN, KERN_PROC, KERN_PROC_ALL. Allow for processes starting
        # between the size query and the snapshot, never parse a partial read.
        mib = (ctypes.c_int * 4)(1, 14, 0, 0)
        size = ctypes.c_size_t()
        if self.lib.sysctl(mib, 4, None, ctypes.byref(size), None, 0) or not 0 < size.value <= 64 << 20:
            raise OSError("Kernel process table unavailable")
        size.value += 128 * _KINFO.size
        data = ctypes.create_string_buffer(size.value)
        if self.lib.sysctl(mib, 4, data, ctypes.byref(size), None, 0) or size.value > len(data):
            raise OSError("Kernel process table unavailable")
        return _kernel_owners(memoryview(data)[:size.value], previous)

    def read(self, fn, flavor, nwords):
        values = (ctypes.c_uint32 * nwords)()
        count = ctypes.c_uint32(nwords)
        if fn(self.host, flavor, values, ctypes.byref(count)) or count.value < nwords:
            raise OSError("Mach host statistics unavailable")
        return tuple(values)

    def ticks(self):
        # HOST_CPU_LOAD_INFO contains user, system, idle and nice ticks.
        return self.read(self.lib.host_statistics, 3, 4)

    def used_memory(self):
        # HOST_VM_INFO64. Anonymous + wired + physical compressor footprint,
        # excluding purgeable memory. This is an estimate, not the sum of RSS.
        vm = self.read(self.lib.host_statistics64, 4, 38)
        pages = vm[35] + vm[3] + vm[32] - vm[22]
        return min(self.ram, max(0, pages * self.page))


class _Sources:
    """One in-flight read per tool. A late result belongs only to its poll."""

    def __init__(self, mach):
        self._mach = mach
        self._changed = threading.Condition()
        self._busy = set()
        self._resolving = None
        self._closed = False

    def close(self):
        with self._changed:
            self._closed = True
            self._changed.notify_all()

    def _resolve(self, pending, deadline, results):
        """Improve this poll's labels while it still owns the process table."""
        try:
            for pid, service in pending.items():
                if self._closed or time.perf_counter() >= deadline:
                    break
                try:
                    fields = procnames.resolved(procnames.executable(pid), service)
                except _READ_ERRORS:
                    continue
                with self._changed:
                    if self._closed or not results or time.perf_counter() >= deadline:
                        break
                    results[_PS][pid].update(fields)
        except Exception as exc:
            with self._changed:
                if results and not self._closed and time.perf_counter() < deadline:
                    results[_PS] = exc
        finally:
            with self._changed:
                self._resolving = None
                self._changed.notify_all()

    def _read(self, cmd, prior, deadline, results):
        def check():
            if self._closed or time.perf_counter() >= deadline:
                raise TimeoutError

        pending = {}
        value = None
        try:
            check()
            if cmd is _KERNEL:
                value = self._mach.owners(prior.pop())
                return
            raw = _run(cmd)
            check()
            if cmd in (_PS, _ACCOUNTING):
                # Thread retains its arguments until exit. Release both the
                # previous table and the raw command text before any lookup.
                value = _processes(raw, prior.pop(), pending=pending, accounting=cmd == _ACCOUNTING)
                del raw
            else:
                # Each counter has its own observation time. Owner lookup
                # and parsing must not extend either rate interval.
                stamp = time.time(), time.monotonic()
                value = (_interfaces(raw) if cmd == _NETSTAT else raw), stamp
        except _READ_ERRORS:
            pass  # The collector reports a gap for this source only.
        except Exception as exc:
            value = exc
        finally:
            resolve = False
            with self._changed:
                self._busy.remove(cmd)
                if not self._closed and time.perf_counter() <= deadline:
                    results[cmd] = value
                    # Release ps before this worker tries any kernel lookups.
                    # A stalled lookup must not hold up the next ps snapshot.
                    if pending and isinstance(value, dict) and self._resolving is None:
                        self._resolving = results
                        resolve = True
                self._changed.notify_all()
        if resolve:
            del value
            self._resolve(pending, deadline, results)

    def _start(self, cmd, previous, deadline, results):
        if cmd in self._busy:
            results[cmd] = None
            return
        self._busy.add(cmd)
        try:
            prior = [previous] if cmd in (_PS, _ACCOUNTING, _KERNEL) else None
            threading.Thread(target=self._read, daemon=True,
                             args=(cmd, prior, deadline, results)).start()
        except RuntimeError:
            self._busy.remove(cmd)
            results[cmd] = None

    def read(self, previous):
        # A subprocess timeout does not bound launch or cleanup. Never join
        # stalled workers here or queue another command behind a late one.
        deadline = time.perf_counter() + _READ_BUDGET
        results = {}

        def wait(ready, until=deadline):
            self._changed.wait_for(lambda: self._closed or ready(),
                                   timeout=max(0, until - time.perf_counter()))

        with self._changed:
            if self._closed:
                raise RuntimeError("Collection stopped")
            for cmd in _COMMANDS:
                self._start(cmd, previous, deadline, results)
            # Start a fresh owner snapshot independently of nettop. Waiting
            # for the socket listing first can consume the entire deadline.
            wait(lambda: _PS in results, deadline - _READ_BUDGET / 2)
            if not self._closed and results.get(_PS) is None:
                self._start(_KERNEL, previous, deadline, results)
                wait(lambda: _NETTOP in results or results.get(_PS) is not None)
            # Prefer listings with CPU and memory if either arrives in time.
            fallback = (not self._closed and results.get(_PS) is None
                        and isinstance(results.get(_NETTOP), tuple) and time.perf_counter() < deadline)
            if fallback:
                self._start(_ACCOUNTING, previous, deadline, results)
            wait(lambda: all(cmd in results for cmd in _COMMANDS) and self._resolving is not results
                 and (not fallback or results[_PS] is not None or results.get(_ACCOUNTING) is not None
                      or (_ACCOUNTING in results and _KERNEL in results)))
            try:
                if self._closed:
                    raise RuntimeError("Collection stopped")
                for value in results.values():
                    if isinstance(value, Exception):
                        raise value
                source = next((key for key in (_PS, _ACCOUNTING, _KERNEL) if results.get(key)), None)
                return results.get(source), results.get(_NETTOP), results.get(_NETSTAT), source
            finally:
                # A stalled worker must not retain the other tools' output.
                results.clear()


class Collector:
    def __init__(self, events=None):
        self._mach = _Mach()
        self._sources = _Sources(self._mach)
        # Optional close events. Without them, each poll stands on its own.
        self._events, self._ledger, self._starts = events, closures.Ledger(), ()
        self._baseline = 0.0
        self._ticks = self._flow_counts = self._link_counts = None
        self._recent = ()
        self._processes = {}
        self._when = self._wall = self._socket_when = None
        try:
            self._ticks = self._mach.ticks()
        except OSError:
            pass

    def close(self):
        self._sources.close()
        if self._events is not None:
            self._events.close()

    def _settle(self, flows, start, usable, rates):
        """Return closed sockets with uncredited bytes and the event status."""
        if self._events is None:
            return [], False
        rows, available = self._events.drain()
        if not usable:
            self._ledger.reset()
            self._starts = ()
            return [], available
        # A close can be delivered one poll late. Never reach back past the
        # first reading, because earlier traffic is outside this session.
        if not self._starts:
            self._baseline = start
        since = self._starts[0] if rates and self._starts else math.inf
        self._starts = (*self._starts, start)[-2:]
        live = {_endpoints(f): f for f in flows if f["remote"] != "*"}
        credits = self._ledger.settle([_closed_event(row) for row in rows], live, since, self._baseline)
        return [_closed_flow(credit) for credit in credits], available

    def sample(self):
        warnings = []
        start = self._events.clock() if self._events is not None else 0.0
        owners, sockets, interfaces, source = self._sources.read(self._processes)
        processes = self._processes = owners or {}
        raw, socket_stamp = sockets or ("", None)
        links, link_stamp = interfaces or (None, None)
        ts, now = link_stamp or socket_stamp or (time.time(), time.monotonic())
        if not processes:
            warnings.append("Process details unavailable. App labels may be truncated.")
        elif source is _KERNEL:
            warnings.append("Using kernel process names. Per-process CPU and memory are unavailable.")
        elif source == _ACCOUNTING:
            warnings.append("Full process names unavailable. Some app labels may be shortened.")
        prior_warnings = len(warnings)
        try:
            flows = _flows(raw, processes, warnings)
        except _READ_ERRORS:
            flows = None
            warnings.append("Socket sample unavailable. Per-app network counters are incomplete.")
        network_ok = flows is not None and len(warnings) == prior_warnings
        if links is None:
            warnings.append("Interface counters unavailable.")
        elapsed = (now - self._when) if self._when is not None else 0.0
        # A laptop sleep, a long stall or changing the clock must not turn a
        # large old cumulative counter into a one-sample traffic spike.
        gap = self._wall is not None and (
            ts < self._wall or elapsed > 15 or abs(ts - self._wall - elapsed) > 5
        )
        if gap:
            warnings.append("Sampling resumed after a gap. Rates will resume on the next sample.")
            self._ticks = self._flow_counts = self._link_counts = self._socket_when = None
            self._recent = self._starts = ()
            self._ledger.reset()
        self._when, self._wall = now, ts
        network_rates = network_ok and bool(processes) and self._flow_counts is not None
        socket_elapsed = socket_stamp[1] - self._socket_when if network_rates else 0.0
        if not network_ok or not processes:
            self._flow_counts = None
            self._socket_when = None
            self._recent = ()
        else:
            self._socket_when = socket_stamp[1]
            self._flow_counts = _deltas(
                flows, self._flow_counts or {}, "id", network_rates, self._recent
            )
            self._recent = ({_transport(f) for f in flows},) + self._recent[:1]
        closed, events = self._settle(flows, start, self._flow_counts is not None, network_rates)
        physical = [i for i in links or () if i["kind"] == "physical"]
        former = self._link_counts or {}
        names = {n for n in former if re.fullmatch(r"en\d+", n)}
        # Do not turn an interface disappearing, resetting, or being
        # replaced into a healthy-looking aggregate of the remaining links.
        physical_rates = bool(physical) and names == {i["name"] for i in physical} and all(
            prior is not None and i[field] >= prior
            for i in physical
            for field, prior in zip(("rx", "tx"), former[i["name"]])
        )
        if links is None:
            self._link_counts = None
        else:
            self._link_counts = _deltas(links, self._link_counts or {}, "name", False)
        cores = os.cpu_count() or 1
        cpu = sum(p["cpu"] for p in processes.values()) / cores
        try:
            ticks = self._mach.ticks()
            if self._ticks is not None:
                diffs = [(x - y) % (1 << 32) for x, y in zip(ticks, self._ticks)]
                total = sum(diffs)
                if total:
                    cpu = (total - diffs[2]) * 100 / total
            self._ticks = ticks
        except OSError:
            self._ticks = None
            warnings.append("CPU usage estimated from visible processes.")
        try:
            used = self._mach.used_memory()
        except OSError:
            used = None
            warnings.append("Memory usage unavailable.")
        return dict(
            ts=ts,
            elapsed=0.0 if gap else max(0.0, elapsed),
            socketElapsed=socket_elapsed,
            # Alias comparisons belong only to the previous-process table.
            processes=[{k: v for k, v in p.items() if k != "_alias"} if "_alias" in p else p
                       for p in processes.values()],
            flows=(flows or []) + closed,
            interfaces=links or [],
            warnings=warnings,
            sources=dict(
                network=network_ok, processes=bool(processes), interfaces=links is not None,
                networkRates=network_rates, physicalRates=physical_rates, gap=gap,
                events=events,
            ),
            system=dict(
                cpu=round(min(100.0, max(0.0, cpu)), 2),
                cores=cores,
                ram=self._mach.ram,
                usedRam=used,
            ),
        )
