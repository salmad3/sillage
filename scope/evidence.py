"""Read-only evidence for one retained Sillage alert.

Call under the engine lock after flushing batched endpoints. Use the alert's
own timestamp and app, never today's thresholds or a caller-provided filter.
Periods are (start, end]. Each transfer belongs to the end of one poll.
A session overlapping a period is evidence of visibility only. Transfers
come exclusively from retained, valid socket deltas.
"""

from collections import Counter
from heapq import nsmallest

LIMIT = 150
FOLLOW_SECONDS = 1800
# Bound optional follow-up work on a busy machine. Always include the first
# minute. Only shorten the *additional* observation period, at a poll boundary.
EXTRA_DELTAS = 60000


def _ticks(engine, start, end):
    return {
        t: (elapsed, bool(good))
        for t, elapsed, good in engine.db.execute(
            """SELECT r.t,r.elapsed,d.t IS NOT NULL
               FROM readings r LEFT JOIN detail_ticks d ON d.t=r.t
               WHERE r.t>? AND r.t<=? ORDER BY r.t""",
            (start, end),
        )
    }


class _Period:
    def __init__(self, start, end, ticks):
        self.start, self.end = start, end
        self.visible = {}
        self.active = set()
        self.sent = Counter()
        self.rx = self.public_rx = self.public_tx = 0
        self.first = self.last = None
        self.good = self.samples = 0
        self.end_valid = end > start and ticks.get(end, (0, False))[1]
        duration = 0
        for t, (elapsed, valid) in ticks.items():
            if start < t <= end:
                self.samples += 1
                if valid:
                    self.good += 1
                    duration += min(15, elapsed, t - (self.last or start))
                if self.first is None:
                    self.first = t
                self.last = t
        self.coverage = round(duration, 2)

    def overlap(self, first, last, *, socket=True):
        if self.first is None or last < self.first or first > self.last:
            return None
        # A missing socket poll needn't close previously open sessions.
        # Avoid putting a long-lived session into a wholly unobserved gap.
        if socket and not self.good and first < self.first and last > self.last:
            return None
        return max(first, self.first), min(last, self.last)

    def see(self, remote, first):
        self.visible[remote] = min(first, self.visible.get(remote, first))

    def transfer(self, t, remote, scope, rx, tx):
        self.rx += rx
        self.sent[t] += tx
        if scope == "Internet":
            self.public_tx += tx
            self.public_rx += rx
        if scope != "Any":
            self.active.add(remote)
            self.see(remote, t)

    def totals(self):
        return {
            "start": self.start,
            "end": self.end,
            "endValid": self.end_valid,
            "coverage": self.coverage,
            "samples": self.samples,
            "good": self.good,
            "rx": self.rx,
            "tx": sum(self.sent.values()),
            "peakTx": max(self.sent.values(), default=0),
            "publicRx": self.public_rx,
            "publicTx": self.public_tx,
            "active": len(self.active),
            "visible": len(self.visible),
            "arrived": sum(t == self.end for t in self.visible.values()),
        }


def _first_seen(engine, app, floor, periods):
    """Look back only for the IPs in these windows via the remote index."""
    seen = {}
    for period in periods:
        for ip, t in period.visible.items():
            seen[ip] = min(seen.get(ip, t), t)
    ips = list(seen)
    for i in range(0, len(ips), 256):
        batch = ips[i : i + 256]
        places = ",".join("?" for _ in batch)
        # A session spanning the retention cutoff is reduced to its
        # last observation in the engine. Mirror that between cleanups.
        rows = engine.db.execute(
            f"""SELECT remote,MIN(CASE WHEN first<? THEN last ELSE first END)
                FROM connections INDEXED BY cremote
                WHERE app=? AND last>=? AND remote IN ({places})
                GROUP BY remote""",
            (floor, app, floor, *batch),
        )
        for ip, t in rows:
            seen[ip] = min(seen[ip], t)
    return seen


def _peer(peers, remote, scope, rport, first, last):
    p = peers.get(remote)
    if p is None:
        p = peers[remote] = {
            "remote": remote,
            "scope": scope,
            "ports": set(),
            "first": first,
            "last": last,
            "rx": 0,
            "tx": 0,
            "firstByte": None,
            "lastByte": None,
            "ticks": [],
            "followRx": 0,
            "followTx": 0,
            "earlyFollowLast": None,
            "followLast": None,
        }
    p["first"] = min(p["first"], first)
    p["last"] = max(p["last"], last)
    if rport:
        p["ports"].add(rport)
    return p


def _owner(owners, pid, name, first, last):
    key = pid, name
    p = owners.get(key)
    if p is None:
        p = owners[key] = {
            "pid": pid,
            "name": name,
            "first": first,
            "last": last,
            "rx": 0,
            "tx": 0,
            "ppid": None,
            "cpu": None,
            "rss": None,
            "partial": True,
        }
    p["first"] = min(p["first"], first)
    p["last"] = max(p["last"], last)
    return p


def _processes(engine, now, app, floor, during, owners):
    # tasks stores session peaks, never per-sample CPU or resident memory.
    # Socket owners survive in the result even if the task row was evicted.
    task_ids = {}
    rows = engine.db.execute(
        """SELECT id,pid,name,ppid,first,last,cpu,rss FROM tasks
           WHERE app=? AND last>? AND first<=?""",
        (app, max(floor - 1, during.start), during.end),
    )
    for task_id, pid, name, ppid, first, last, cpu, rss in rows:
        # A missing socket sample or expired socket detail says nothing
        # about process collection. Keep independently retained task spans.
        span = during.overlap(last if first < floor else first, last, socket=False)
        if span is None:
            continue
        p = _owner(owners, pid, name, *span)
        if first < floor or last > now:
            continue
        # If a PID/name pair spans multiple task rows, do not assign any
        # one session's parent or peaks to that composite row.
        if p.get("ambiguous") or p["cpu"] is not None:
            p.update(ambiguous=True, ppid=None, cpu=None, rss=None, partial=True)
        else:
            task_ids[pid, name] = task_id
            p.update(ppid=ppid, cpu=cpu, rss=rss, partial=span != (first, last))
    current = engine.current or {}
    running = {}
    if engine.live and 0 <= now - current.get("ts", 0) <= 15:
        running = {
            (p["pid"], p["name"]): p
            for p in current.get("processes", [])
            if p["app"] == app and p["pid"] > 0
        }
    for key, p in owners.items():
        live = running.get(key, {})
        started = live.get("started", 0)
        present = p["cpu"] is not None and 0 < started <= p["first"]
        # Windows creation times can differ within a single second. Only
        # forward the exact token when the live task owns this historical row.
        if present and "lifetime" in live:
            task_id, conflict = engine.current_task(live)
            present = task_id == task_ids[key]
            # Only the latest conflict is retained. A later one can mask
            # a mismatch in this minute for the same live task.
            if conflict is not None and during.start < conflict:
                p.update(ambiguous=True, ppid=None, cpu=None, rss=None, partial=True)
                present = False
            if present:
                p["lifetime"] = live["lifetime"]
        p.update(
            atEvent=p["last"] == during.end,
            present=present,
            started=started if present else 0,
        )


def _sessions(engine, app, floor, public, periods, peers, owners, listeners):
    before, during, after = periods
    rows = engine.db.execute(
        """SELECT first,last,pid,name,remote,scope,proto,rport,local,lport,state
           FROM connections WHERE app=? AND last>? AND first<=?""",
        (app, max(floor - 1, before.start), after.end),
    )
    for first, last, pid, name, ip, scope, proto, port, local, lport, state in rows:
        if first < floor:
            first = last
        span = during.overlap(first, last)
        if span:
            _owner(owners, pid, name, *span)
            if state == "LISTEN":
                # State is a latest snapshot. If this session extends past
                # the alert, that state cannot be confirmed at alert time.
                listeners.append(
                    {
                        "pid": pid,
                        "proto": proto,
                        "local": local,
                        "lport": lport,
                        "first": span[0],
                        "last": span[1],
                        "confirmed": last <= during.end,
                    }
                )
        if scope == "Any" or (public and scope != "Internet"):
            continue
        if span:
            during.see(ip, span[0])
            _peer(peers, ip, scope, port, *span)
        for window in (before, after):
            overlap = window.overlap(first, last)
            if overlap:
                window.see(ip, overlap[0])


def _transfers(
    engine, app, floor, public, ticks, periods, follow, peers, owners, ports
):
    before, during, after = periods
    # Start from the primary-key time range on sparse deltas, not the full
    # set of connection IDs the app accumulated over the whole retention.
    rows = engine.db.execute(
        """SELECT d.t,c.remote,c.scope,c.pid,c.name,c.proto,c.rport,d.rx,d.tx
           FROM socket_delta d CROSS JOIN connections c ON c.id=d.session
           WHERE d.t>? AND d.t<=? AND c.app=? AND (d.rx>0 OR d.tx>0)
           ORDER BY d.t""",
        (max(floor - 1, before.start), follow.end, app),
    )
    for t, ip, scope, pid, name, proto, port, rx, tx in rows:
        if not ticks.get(t, (0, False))[1] or (public and scope != "Internet"):
            continue
        if t <= before.end:
            before.transfer(t, ip, scope, rx, tx)
        elif t <= during.end:
            during.transfer(t, ip, scope, rx, tx)
            # A crash can leave the endpoint's batched last timestamp behind
            # its committed delta. Keep the bytes and their actual poll.
            p = _owner(owners, pid, name, t, t)
            p["rx"] += rx
            p["tx"] += tx
            key = proto, port
            service = ports.setdefault(
                key, {"proto": proto, "rport": port, "rx": 0, "tx": 0}
            )
            service["rx"] += rx
            service["tx"] += tx
            if scope != "Any":
                peer = _peer(peers, ip, scope, port, t, t)
                peer["rx"] += rx
                peer["tx"] += tx
                if peer["firstByte"] is None:
                    peer["firstByte"] = t
                if peer["lastByte"] != t:
                    peer["ticks"].append(t)
                peer["lastByte"] = t
        else:
            follow.transfer(t, ip, scope, rx, tx)
            if t <= after.end:
                after.transfer(t, ip, scope, rx, tx)
            if ip in peers and scope != "Any":
                peer = peers[ip]
                peer["followRx"] += rx
                peer["followTx"] += tx
                peer["followLast"] = t
                if t <= after.end:
                    peer["earlyFollowLast"] = t


def investigation(engine, now, q):
    """Reconstruct the selected app's observations around one alert ID."""
    ident = q.get("id")
    if type(ident) is not int or not 1 <= ident < 2**63:
        raise ValueError("Select a valid alert.")
    floor = now - engine.retention
    row = engine.db.execute(
        "SELECT * FROM notes WHERE id=? AND t BETWEEN ? AND ?", (ident, floor, now)
    ).fetchone()
    if row is None:
        raise ValueError("This alert is no longer in retained history.")
    t, app = row["t"], row["app"]
    public = row["kind"] != "upload"

    end = min(t + FOLLOW_SECONDS, now)
    edge = engine.val(
        """SELECT t FROM socket_delta WHERE t>? AND t<=?
           ORDER BY t LIMIT 1 OFFSET ?""",
        (t + 60, end, EXTRA_DELTAS),
    )
    if edge is not None:
        end = (
            engine.val("SELECT MAX(t) FROM readings WHERE t>? AND t<?", (t + 60, edge))
            or t + 60
        )
    ticks = _ticks(engine, max(t - 180, floor - 1), end)
    prior, before, during, after = [
        _Period(s, s + 60, ticks) for s in (t - 180, t - 120, t - 60, t)
    ]
    follow = _Period(t, end, ticks)
    periods = [before, during, after]
    peers, owners, ports, listeners = {}, {}, {}, []
    _sessions(engine, app, floor, public, periods, peers, owners, listeners)
    _transfers(engine, app, floor, public, ticks, periods, follow, peers, owners, ports)
    _processes(engine, now, app, floor, during, owners)

    seen = _first_seen(engine, app, floor, periods)
    windows = {}
    for key, prev, cur in zip(
        ("before", "during", "after"), (prior, before, during), periods
    ):
        # Match the workbench's 90% minimum for comparisons. "New" always
        # means absent from the app's retained earlier endpoint history.
        ready = min(prev.coverage, cur.coverage) >= 54
        new = sum(seen[ip] > cur.start for ip in cur.visible) if ready else None
        windows[key] = dict(cur.totals(), new=new)
    truncated = any(len(items) > LIMIT for items in (peers, owners, ports, listeners))
    for ip, p in peers.items():
        p["arrived"] = p["first"] == t
        p["new"] = (
            seen[ip] > during.start if windows["during"]["new"] is not None else None
        )
        truncated |= len(p["ports"]) > 32
        p["ports"] = sorted(p["ports"])[:32]
    followup = dict(
        follow.totals(),
        shortened=edge is not None,
        returning=len(follow.active.intersection(during.active)),
        previouslyVisible=len(follow.active.intersection(peers)),
    )
    # For the longer follow-up, only active transfers are queried.
    del followup["visible"], followup["arrived"]
    history = engine.val(
        """SELECT d.t FROM detail_ticks d JOIN readings r ON r.t=d.t
           WHERE d.t BETWEEN ? AND ? ORDER BY d.t LIMIT 1""",
        (floor, t),
    )

    def traffic(p):
        return -(p["tx"] if row["kind"] in ("upload", "burst") else p["rx"] + p["tx"])

    def process_order(p):
        score = {"cpu": p["cpu"], "ram": p["rss"]}.get(row["kind"])
        return (-(score or 0), traffic(p), not p["atEvent"], p["pid"], p["name"])

    return dict(
        note=dict(row),
        scope="Internet" if public else "All",
        historyStart=history,
        **windows,
        follow=followup,
        peers=nsmallest(
            LIMIT,
            peers.values(),
            key=lambda p: (
                row["kind"] == "spread" and not p["arrived"],
                traffic(p),
                p["remote"],
            ),
        ),
        ports=nsmallest(
            LIMIT, ports.values(), key=lambda p: (traffic(p), p["proto"], p["rport"])
        ),
        processes=nsmallest(LIMIT, owners.values(), key=process_order),
        listeners=nsmallest(LIMIT, listeners, key=lambda p: (-p["first"], p["lport"])),
        truncated=truncated,
    )
