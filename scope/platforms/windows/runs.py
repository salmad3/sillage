"""Watch the TCP connections of one command and everything it starts on Windows."""

import os

from . import tcp_events

_TICKS = 10_000_000
_EPOCH = 11_644_473_600
_MAX_KIN, _MAX_DEPTH = 65536, 64


def _wall(ticks):
    return ticks / _TICKS - _EPOCH


class _Tree(tcp_events.Connections):
    """Mark the owners that descend from one process.

    Windows reports every process start, so membership is exact even if a parent
    exits first. A new process with a reused ID replaces the old entry.
    """

    def __init__(self, root, **options):
        self._root, self._kin = root, {}
        super().__init__(**options)

    def _start(self, pid, created, parent, native):
        super()._start(pid, created, parent, native)
        with self._lock:
            name = self._processes.get(pid, {}).get("name", "")
            line = self._kin.get(parent, (0, None))[1]
            above = () if parent == self._root else line
            self._kin.pop(pid, None)
            if above is None:
                return
            if len(self._kin) >= _MAX_KIN:
                self._kin = self._running()
                self._overflow |= len(self._kin) >= _MAX_KIN
            self._kin[pid] = created, (*above, name)[-_MAX_DEPTH:]

    def _running(self):
        """Return the members that still run under the same identity."""
        found = {pid: self._lookup(pid) for pid in self._kin}
        return {pid: self._kin[pid] for pid, owner in found.items()
                if owner and owner.created == self._kin[pid][0]}

    def surviving(self):
        with self._lock:
            return len(self._running())

    def _owner(self, pid, stamp):
        owner = super()._owner(pid, stamp)
        return owner and dict(owner, lineage=self._kin.get(pid, (0, None))[1])

    def read(self):
        """Return closed and open connections of the tree, and any loss."""
        try:
            losses = self._session.losses()
        except OSError:
            losses = None
        with self._lock:
            closed, self._closed = self._closed, []
            lost = losses != self._losses or self._overflow
            self._overflow, self._losses = False, losses or self._losses
            if lost:
                # A lost event can hide a reused connection block or process.
                self._open, self._processes, self._kin = {}, {}, self._running()
            return ([row for row in closed if row["lineage"]],
                    [row for row in self._open.values() if row["lineage"]], lost)


def _row(row, closed):
    return dict(
        process=row["lineage"][-1] or row["name"], pid=row["pid"], parents=list(filter(None, row["lineage"][:-1])),
        proto="TCP", local=row["local"], lport=row["lport"], remote=row["remote"], rport=row["rport"],
        opened=_wall(row["opened"]), closed=_wall(row["closed"]) if closed else None,
        # Windows reports the byte totals only when a connection closes.
        measured=closed, rx=row["rx"] if closed else 0, tx=row["tx"] if closed else 0,
        retrans=row["retrans"] if closed else 0,
    )


class Watcher:
    protocols = ("TCP",)
    settle = 2.5  # Windows delivers events in batches.

    def __init__(self, **options):
        self._tree = _Tree(os.getpid(), **options)
        if self._tree._session is None:
            raise RuntimeError("Open the terminal as administrator. Windows reports connections only to administrators.")

    def started(self, pid, name):
        """Windows already reported the command as a child of this process."""

    def poll(self, last=False):
        closed, live, lost = self._tree.read()
        gaps = dict(lost=lost, surviving=self._tree.surviving() if last else 0)
        return [_row(row, True) for row in closed], [_row(row, False) for row in live], gaps

    def close(self):
        self._tree.close()
