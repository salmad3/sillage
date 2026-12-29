"""Adapt independently verified Windows measurements to workbench samples."""

from hashlib import blake2b
import os
import threading
import time

import browserlink
from . import closed, system
from .monitor import Monitor

_TICKS = 10_000_000
_EPOCH = 11_644_473_600  # Difference between 1601 and 1970, in seconds.


def _started(created):
    return max(0, (created or 0) // _TICKS - _EPOCH)


def _key(row):
    return row["pid"], row["created"], row["image_id"]


def _labels(records, previous):
    """Keep same-name images separate without exposing paths in history."""
    current = {p["image_id"] for p in records if p["image_id"]}
    labels = {key: value for key, value in previous.items() if key in current}
    taken = set(labels.values()) | set(browserlink.APPS)
    for row in records:
        key = row["image_id"]
        if not key:
            continue
        if row.get("browser") in browserlink.APPS:
            labels[key] = row["browser"]
        if key in labels:
            continue
        label = row["name"]
        if label in taken:
            # The token is keyed per run. Disclose only a short suffix and
            # only while it is necessary to distinguish active executables.
            label = f"{label[:245]} · {key[:8]}"
        labels[key] = label
        taken.add(label)
    return labels


def _flow(owner, endpoint, proto, rates, previous):
    # UDP records describe an interval at a peer. No socket creation time
    # or application protocol can be inferred from the UDP port number.
    tcp = proto == "TCP"
    birth = endpoint["created"] if tcp else None
    key = (_key(owner), proto, birth, endpoint["family"], endpoint["local"],
           endpoint["lport"], endpoint["remote"], endpoint["rport"])
    token = blake2b(repr(key).encode(), digest_size=12).hexdigest()
    status = endpoint["status"] if tcp else "measured"
    if not rates and status == "measured":
        status = "baseline"
    measured = status == "measured"
    drx, dtx = (endpoint["rx"], endpoint["tx"]) if measured else (0, 0)
    rx, tx, retrans = previous.get(token, (0, 0, None))
    dretrans = endpoint["retrans"] if tcp and measured else None
    if dretrans is not None:
        # Retransmissions are already included in sent TCP data bytes.
        retrans = (retrans or 0) + dretrans
    return dict(
        id=token, pid=owner["pid"], started=_started(owner["created"]),
        lifetime=str(owner["created"] or ""), observed=measured or token in previous,
        proto=proto, family=endpoint["family"], service="",
        local=endpoint["local"], lport=endpoint["lport"],
        remote=endpoint["remote"], rport=endpoint["rport"], interface="",
        state=endpoint["state"] if tcp else "ACTIVE",
        measured=measured, status=status, rx=rx + drx, tx=tx + dtx,
        drx=drx, dtx=dtx, retrans=retrans, dretrans=dretrans,
        rtt=endpoint["rtt"] if tcp else None, sockets=1,
    )


def _closed_flow(credit):
    """Finish a polled connection, or describe one that no poll saw."""
    row, before = credit.event.detail, credit.row or {}
    base = credit.row or dict(
        _flow(row, dict(row, created=row["opened"], state="CLOSED", status="measured", rtt=None),
              "TCP", True, {}), name=row["name"])
    return dict(
        base, state="CLOSED", closed=True, measured=True, observed=True, status="measured", rtt=None,
        # The opening event identifies a role. Counters always refer to this computer.
        opening=row.get("opening") if base["lifetime"] == str(row["created"]) else None,
        drx=credit.drx, dtx=credit.dtx, rx=before.get("rx", 0) + credit.drx,
        tx=before.get("tx", 0) + credit.dtx, retrans=row["retrans"],
        dretrans=max(0, row["retrans"] - (before.get("retrans") or 0)),
    )


class Collector:
    def __init__(self, datagrams=None, *, connections=None, monitor=None, sources=system,
                 wall=time.time, clock=time.monotonic):
        self.datagrams = datagrams
        self.connections = connections
        self.closed = closed.Tracker()
        self._udp_lock = threading.Lock()
        try:
            self.monitor = Monitor(interval=3) if monitor is None else monitor
        except BaseException:
            self.close()
            raise
        self.sources = sources
        self.wall = wall
        self.clock = clock
        self.last = self.last_wall = self.cpu = None
        self.ready = self.tcp_ready = self.udp_drained = False
        self.process_ticks = {}
        self.links = {}
        self.labels = {}
        self.totals = {}

    def _processes(self, records, elapsed):
        result = {}
        for row in records:
            key = _key(row)
            old = self.process_ticks.get(key)
            known = bool(elapsed and old is not None and old <= row["ticks"])
            cpu = (row["ticks"] - old) * 100 / (_TICKS * elapsed) if known else 0
            result[key] = dict(
                pid=row["pid"], name=row["name"], app=self.labels[row["image_id"]],
                started=_started(row["created"]), lifetime=str(row["created"]),
                ppid=row["ppid"], cpu=round(cpu, 2), cpuKnown=known,
                rss=row["rss"] or 0, rssKnown=row["rss"] is not None,
            )
        self.process_ticks = {_key(row): row["ticks"] for row in records}
        return result

    def _interfaces(self, links, elapsed):
        physical = {key for key, row in links.items() if row["kind"] == "physical"}
        before = {key for key, row in self.links.items() if row["kind"] == "physical"}
        valid = bool(elapsed and physical and physical == before)
        for key, row in links.items():
            old = self.links.get(key)
            known = bool(elapsed and old and old["kind"] == row["kind"] and
                         row["rx"] >= old["rx"] and row["tx"] >= old["tx"])
            row["measured"] = known
            row["drx"] = row["rx"] - old["rx"] if known else 0
            row["dtx"] = row["tx"] - old["tx"] if known else 0
            if key in physical and not known:
                valid = False
        if not valid:
            for key in physical:
                links[key]["drx"] = links[key]["dtx"] = 0
                links[key]["measured"] = False
        self.links = links
        return valid

    def _system(self, processes, elapsed, warnings):
        cores = os.cpu_count() or 1
        cpu = sum(p["cpu"] for p in processes) / cores
        try:
            idle, total = self.sources.cpu()
            if elapsed and self.cpu and total > self.cpu[1] and idle >= self.cpu[0]:
                cpu = 100 * (1 - (idle - self.cpu[0]) / (total - self.cpu[1]))
            self.cpu = idle, total
        except OSError:
            self.cpu = None
            warnings.append("CPU usage estimated from visible processes.")
        try:
            ram, used = self.sources.memory()
        except OSError:
            ram, used = 0, None
            warnings.append("Memory usage unavailable.")
        return dict(cpu=round(min(100, max(0, cpu)), 2), cores=cores, ram=ram, usedRam=used)

    def sample(self):
        start = int((self.wall() + _EPOCH) * _TICKS)
        # Always drain UDP, even if TCP fails, so a retry cannot replay two
        # intervals as one. A provider exception leaves the drain uncertain.
        try:
            report = self.monitor.sample()
        except (OSError, ValueError):
            report = dict(processes=[], elapsed=None, warnings=["TCP snapshot unavailable."])
        warnings = list(report["warnings"])
        owners = report["processes"]
        tcp_ok = bool(owners or not warnings)
        udp, valid, drained = [], False, False
        # Pause can close this collector from the UI thread. Do not stop
        # the native ETW session while the sampler is reading its counters.
        with self._udp_lock:
            if self.datagrams is not None:
                try:
                    udp, notices, valid = self.datagrams.sample()
                    drained = True
                    warnings.extend(notices)
                except (OSError, ValueError):
                    warnings.append("UDP counters unavailable.")
            else:
                warnings.append("UDP counters unavailable. Showing TCP only.")
            # Without administrator access, TCP falls back to polling alone.
            ended, events = self.connections.drain() if self.connections else ([], False)
        ts, now = self.wall(), self.clock()
        elapsed = 0 if self.last is None else now - self.last
        gap = self.last is not None and (
            not 0 < elapsed <= 15 or ts < self.last_wall or abs(ts - self.last_wall - elapsed) > 5
        )
        if gap:
            elapsed = 0
            self.totals.clear()
            warnings.append("Sampling resumed after a gap. Rates will resume on the next sample.")
        self.last, self.last_wall = now, ts
        try:
            records = self.sources.processes()
        except OSError:
            records = []
            warnings.append("Process snapshot unavailable.")
        try:
            links = self.sources.interfaces()
            interfaces = True
        except (OSError, ValueError):
            links, interfaces = {}, False
            warnings.append("Interface counters unavailable.")

        # The engine records a delta only between two successful owner
        # snapshots. Apply that same rule before advancing cumulative totals.
        network = tcp_ok or valid
        ready = bool(records and network)
        interval = bool(elapsed and ready and self.ready)
        tcp_interval = bool(interval and tcp_ok and self.tcp_ready and report["elapsed"])
        udp_rates = bool(interval and valid and self.udp_drained)
        self.ready, self.tcp_ready, self.udp_drained = ready, tcp_ok, drained
        if not udp_rates:
            udp = []
        self.labels = _labels(records + owners + udp + ended, self.labels)
        processes = self._processes(records, elapsed)
        flows = []

        def add(owner, endpoint, proto):
            rates = tcp_interval if proto == "TCP" else udp_rates
            flow = _flow(owner, endpoint, proto, rates, self.totals)
            # A new process can already have the same PID as the socket
            # owner. Never attach its parent, app or resources to this row.
            task = processes.get(_key(owner))
            name = owner["name"] or f"Unverified PID {owner['pid']}"
            flow.update(name=name, app=self.labels.get(owner["image_id"], name),
                        ppid=task["ppid"] if task else 0)
            flows.append(flow)

        for owner in owners:
            for row in owner["connections"]:
                add(owner, row, "TCP")
        for row in udp:
            add(row, row, "UDP")
        for credit in self.closed.settle(ended, flows, start, tcp_interval):
            flow = _closed_flow(credit)
            task = processes.get(_key(credit.event.detail))
            flows.append(dict(
                flow, app=self.labels.get(credit.event.detail["image_id"], flow["name"]),
                ppid=task["ppid"] if task else credit.event.detail["ppid"],
            ))
        self.totals = {f["id"]: (f["rx"], f["tx"], f["retrans"]) for f in flows if f["observed"]}
        tcp_rates = any(f["measured"] and f["proto"] == "TCP" for f in flows)
        physical_rates = self._interfaces(links, elapsed)
        host = self._system(processes.values(), elapsed, warnings)
        incomplete = any(f["state"] == "ESTABLISHED" and
                         (not f["measured"] or f["dretrans"] is None) for f in flows)
        return dict(
            ts=ts, elapsed=elapsed, processes=list(processes.values()), flows=flows,
            interfaces=list(links.values()), warnings=warnings, system=host,
            sources=dict(
                network=network, processes=bool(processes), interfaces=interfaces,
                tcpRates=tcp_rates, udp=valid, udpRates=udp_rates,
                networkRates=tcp_rates or udp_rates, physicalRates=physical_rates,
                rtt=any(f["rtt"] is not None for f in flows),
                retrans=any(f["dretrans"] is not None for f in flows),
                events=events, gap=gap, partial=not valid or incomplete or bool(warnings),
            ),
        )

    def close(self):
        with self._udp_lock:
            providers = self.datagrams, self.connections
            self.datagrams = self.connections = None
            try:
                if providers[0] is not None:
                    providers[0].close()
            finally:
                if providers[1] is not None:
                    providers[1].close()
