"""Attribute TCP counter deltas only to stable sockets and process lifetimes."""

from collections import Counter
import socket
import time

from . import estats, process, tcp

_INACTIVE = {"CLOSED", "TIME_WAIT", "DELETE_TCB"}


def _endpoints(row):
    # EStats accepts an endpoint pair, not a PID or creation time. Reject
    # duplicates even if just one of the possible owners is in the PID filter.
    return row.family, row.local, row.lport, row.remote, row.rport


def _unique(rows):
    counts = Counter(_endpoints(row) for row, _ in rows)
    return {entry for entry in rows if counts[_endpoints(entry[0])] == 1}


def _total(rows, field):
    values = [row[field] for row in rows if row[field] is not None]
    return sum(values) if values else None


def _retransmitted(path, previous):
    # BytesRetrans is a 32-bit counter. A decrease could mean either a
    # reset or a wrap. Skip that interval without disturbing data rates.
    if path is None or previous is None or path.enabled_now or path.retrans < previous.retrans:
        return None
    return path.retrans - previous.retrans


def _summarize(group):
    rows = group["connections"]
    group.update(rx=_total(rows, "rx"), tx=_total(rows, "tx"), retrans=_total(rows, "retrans"),
                 measured=sum(r["status"] == "measured" for r in rows),
                 established=sum(r["state"] == "ESTABLISHED" for r in rows))


def _applications(processes):
    groups = {}
    for proc in processes:
        # Never combine two inaccessible executables into one fictional app.
        key = proc["image_id"] or proc["pid"]
        group = groups.setdefault(key, dict(id=proc["image_id"], name=proc["name"],
                                            pids=[], connections=[]))
        group["pids"].append(proc["pid"])
        group["connections"].extend(proc["connections"])
    for group in groups.values():
        group["pids"].sort()
        _summarize(group)
    return list(groups.values())


class Monitor:
    """Keep only the immediately preceding, independently verified baseline."""

    def __init__(self, *, pids=None, interval=1.0, read=None, read_path=None,
                 table=tcp.tcp_connections, lookup=process.lookup, clock=time.monotonic):
        self.pids = None if pids is None else frozenset(pids)
        self.interval = interval
        self.table = table
        self.lookup = lookup
        if read is None:
            counters = estats.Counters()
            read = counters.read
            if read_path is None:
                read_path = counters.read_path
        self.read = read
        self.read_path = read_path
        self.clock = clock
        self.previous = {}
        self.last = None

    def _tables(self, warnings):
        rows = []
        for family, label in ((socket.AF_INET, "IPv4"), (socket.AF_INET6, "IPv6")):
            try:
                rows.extend(self.table(family, timestamps=True))
            except (OSError, ValueError):
                warnings.add(f"{label} ownership unavailable. Coverage is incomplete.")
        return rows

    def sample(self):
        start = self.clock()
        previous, self.previous = self.previous, {}
        last, self.last = self.last, None
        warnings = set()
        before = self._tables(warnings)
        unique = _unique(before)
        entries = [(r, stamp) for r, stamp in before if r.state not in _INACTIVE
                   and (self.pids is None or r.pid in self.pids)]
        owners = {pid: self.lookup(pid) for pid in {r.pid for r, _ in entries}}
        pending = []
        for row, stamp in entries:
            owner = owners[row.pid]
            counts = path = None
            if not owner or not 0 < owner.created <= stamp:
                # A live PID can already belong to a different executable.
                owner, status = None, "no owner"
            elif row.state == "LISTEN":
                status = "listener"
            elif row.state != "ESTABLISHED":
                status = "not established"
            elif (row, stamp) not in unique:
                status = "ambiguous"
            else:
                try:
                    counts = self.read(row)
                    status = "baseline"
                except OSError as exc:
                    if exc.errno == 5:
                        status = "admin required"
                        warnings.add("Run as administrator to enable TCP counters.")
                    else:
                        status = "unavailable"
                if counts is not None and self.read_path is not None:
                    try:
                        path = self.read_path(row)
                    except OSError:
                        # A path read failure must not invalidate byte counts.
                        warnings.add("TCP path counters unavailable for some connections.")
            pending.append((row, stamp, owner, status, counts, path))

        # A socket can close and its ports can be reused during the counter
        # query. An observation must agree on both sides of that query.
        after = self._tables(warnings)
        stable = _unique(after)
        present = set(after)
        current = {pid: self.lookup(pid) for pid, owner in owners.items() if owner}
        end = self.clock()
        midpoint = (start + end) / 2
        elapsed = None if last is None else midpoint - last
        limit = max(5, 3 * self.interval)
        if elapsed is not None and not 0 < elapsed <= limit:
            warnings.add("Sampling gap. Starting a new baseline.")
            elapsed = None
        if end - start > limit:
            warnings.add("Slow sample. Discarding counters.")
            elapsed = None
        else:
            self.last = midpoint

        processes = {}
        for row, stamp, owner, status, counts, path in pending:
            entry = (row, stamp)
            if entry not in present:
                if row.state == "ESTABLISHED":
                    warnings.add("Some connections changed during sampling.")
                continue
            if owner and current[row.pid] != owner:
                owner, status, counts = None, "no owner", None
            if counts is not None and entry not in stable:
                status, counts = "ambiguous", None
            rx = tx = rtt = retrans = None
            if counts is not None and self.last is not None:
                key = row, stamp, owner
                self.previous[key] = counts, path
                old, prior_path = previous.get(key, (None, None))
                if path is not None:
                    rtt = path.rtt
                if old is not None and elapsed is not None and not counts.enabled_now:
                    if counts.rx < old.rx or counts.tx < old.tx:
                        status = "counter reset"
                    else:
                        rx, tx = counts.rx - old.rx, counts.tx - old.tx
                        status = "measured"
                        retrans = _retransmitted(path, prior_path)
            proc = processes.setdefault((row.pid, owner), dict(
                pid=row.pid, created=owner.created if owner else None,
                name=owner.name if owner else None, image_id=owner.image_id if owner else None,
                connections=[],
            ))
            proc["connections"].append(dict(
                pid=row.pid, created=stamp or None, family=row.family, local=row.local, lport=row.lport,
                remote=row.remote, rport=row.rport, state=row.state,
                status=status, rx=rx, tx=tx, rtt=rtt, retrans=retrans,
            ))

        for proc in processes.values():
            _summarize(proc)
        return dict(elapsed=elapsed, warnings=sorted(warnings),
                    processes=list(processes.values()), applications=_applications(processes.values()))
