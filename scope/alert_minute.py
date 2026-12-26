"""Project one bounded minute of socket evidence for alerts raised in the same poll.

Read sparse deltas inside the sampler transaction. An existing connection's
last-seen stamp and cumulative counters may still be waiting for a flush.
"""

from collections import Counter
from heapq import nsmallest

import evidence
from addresses import classify

MAX_DELTAS = 60_000
ROWS = 5
NETWORK = ("burst", "spread", "upload", "first")


def valid_sender(pid, name):
    # Match the original label exactly across polls. Truncating or cleaning
    # would merge distinct labels and could misassign follow-up bytes.
    return (type(pid) is int and 0 < pid < 2**32
            and type(name) is str and 0 < len(name) <= 96
            and name == name.strip() and name.isprintable()
            and name not in ("Unknown", "<defunct>") and not name.startswith(("Unverified PID ", "("))
            and not any(c in name for c in ("/", "\\", "@", ":", "=", "?", " -")))


def public_ip(remote):
    return (type(remote) is str and 0 < len(remote) <= 45
            and not any(c in remote for c in "%[]") and classify(remote) == "Internet")


class _Traffic:
    def __init__(self, t, ticks):
        self.window = evidence._Period(t - 60, t, ticks)
        self.peers = {}
        self.senders = Counter()
        self.local = Counter()
        self.unaddressed = False

    def add(self, tick, remote, scope, pid, name, rx, tx, details):
        self.window.transfer(tick, remote, scope, rx, tx)
        if scope != "Internet":
            self.local[remote] += tx
            if tx and scope in ("Any", "Unknown"):
                self.unaddressed = True
            return
        peer = self.peers.setdefault(remote, [0, 0])
        peer[0] += rx
        peer[1] += tx
        if details and tx:
            self.senders[remote, pid, name] += tx

    def recipients(self):
        def rank(pair):
            ip, (rx, tx) = pair
            return -tx, -rx, ip

        # The stored scope suffices for ranking. Recheck each address
        # selected for the snapshot before it leaves the query.
        ranked = nsmallest(ROWS, self.peers.items(), key=rank)
        if not all(public_ip(ip) for ip, _ in ranked):
            return []
        return [dict(remote=ip, rx=rx, tx=tx) for ip, (rx, tx) in ranked]

    def trace(self, peers, all_sockets):
        if not peers or not self.window.end_valid or self.window.coverage < 54:
            return None
        lead = peers[0]
        if not lead["tx"] or (len(peers) > 1 and peers[1]["tx"] == lead["tx"]):
            return None
        if all_sockets and (self.unaddressed or lead["tx"] <= max(self.local.values(), default=0)):
            return None
        amounts = {(pid, name): tx for (ip, pid, name), tx in self.senders.items()
                   if ip == lead["remote"] and valid_sender(pid, name)}
        keys = nsmallest(ROWS, amounts, key=lambda k: (-amounts[k], k))
        rows = [dict(pid=p, name=n, tx=amounts[p, n], later=0) for p, n in keys]
        return dict(remote=lead["remote"], tx=lead["tx"], later=0, until=self.window.end,
                    coverage=0, senders=rows, otherTx=lead["tx"] - sum(r["tx"] for r in rows),
                    otherLater=0)


def _scan(engine, start, t, ticks, targets, detailed):
    # Bound work before filtering by app. Missing identities at a valid poll
    # leave the app unknown, so discard the scan rather than rank a partial set.
    labels = "c.pid,c.name" if detailed else "NULL,NULL"
    rows = engine.db.execute(
        f"""SELECT d.t,d.rx,d.tx,c.app,c.remote,c.scope,{labels}
            FROM socket_delta d LEFT JOIN connections c ON c.id=d.session
            WHERE d.t>? AND d.t<=? ORDER BY d.t LIMIT ?""",
        (start, t, MAX_DELTAS + 1),
    )
    for i, (tick, rx, tx, app, remote, scope, pid, name) in enumerate(rows):
        if i >= MAX_DELTAS:
            return False
        if not ticks.get(tick, (0, False))[1] or not (rx or tx):
            continue
        if app is None:
            return False
        if app not in targets:
            continue
        if type(rx) is not int or type(tx) is not int or min(rx, tx) < 0:
            return False
        targets[app].add(tick, remote, scope, pid, name, rx, tx, detailed)
    return True


def _processes(sample, app, metric):
    rows = (dict(pid=p["pid"], name=p["name"], cpu=p["cpu"], rss=p["rss"])
            for p in sample["processes"]
            if p["app"] == app and valid_sender(p["pid"], p["name"])
            and type(p["cpu"]) in (int, float) and 0 <= p["cpu"] < 2**53
            and type(p["rss"]) is int and 0 <= p["rss"] < 2**53)
    return nsmallest(ROWS, rows, key=lambda p: (-p[metric], p["pid"], p["name"]))


def _listeners(sample, app, previous):
    rows = (dict(pid=f["pid"], proto=f["proto"], port=f["lport"])
            for f in sample["flows"]
            if f["app"] == app and f["listen"] and not f.get("closed")
            and f["proto"] in ("TCP", "UDP") and classify(f["local"]) != "Loopback"
            and type(f["pid"]) is int and 0 < f["pid"] < 2**32
            and type(f["lport"]) is int and 0 < f["lport"] <= 65535)
    # Stable on ties so the first newly opened port still leads, just as
    # the rule saw it, even if a lower port opened in the same sample.
    return nsmallest(ROWS, rows, key=lambda f: (app, f["proto"], f["port"]) in previous)


def _idle_peers(sample, notes, targets):
    # A new connection can establish before any bytes are observed. Keep
    # these endpoints separate from the minute's active address count.
    idle = {n["app"]: {} for n in notes if n["kind"] == "first" and len(targets[n["app"]].peers) < ROWS}
    if idle:
        for f in sample["flows"]:
            app, ip = f["app"], f["remote"]
            if (app in idle and len(idle[app]) + len(targets[app].peers) < ROWS
                    and f["scope"] == "Internet" and f["state"] in ("ESTABLISHED", "CONNECTED")
                    and not f.get("closed") and not f["drx"] and not f["dtx"]
                    and ip not in targets[app].peers and public_ip(ip)):
                idle[app][ip] = dict(remote=ip, rx=0, tx=0)
    return idle


def capture(engine, sample, t, notes, detailed, since=0, *, previous_listeners=frozenset()):
    """Read (t-60, t] once, excluding polls before the current consent period."""
    if not notes or t < since:
        return {}
    start = max(t - 60, since - 1)
    ticks = evidence._ticks(engine, start, t)
    targets = {app: _Traffic(t, ticks) for app in {n["app"] for n in notes}}
    complete = _scan(engine, start, t, ticks, targets, detailed)
    out = {}
    sources = sample.get("sources", {})
    idle = _idle_peers(sample, notes, targets) if detailed and complete and sources.get("network", True) else {}
    for n in notes:
        app, kind = n["app"], n["kind"]
        traffic = targets[app]
        w = traffic.window
        all_sockets = kind == "upload"
        if all_sockets:
            rx, tx, active = w.rx, sum(w.sent.values()), len(w.active)
        else:
            rx, tx, active = w.public_rx, w.public_tx, len(traffic.peers)
        limited = not complete or max(tx, rx) >= 2**53
        peers, processes, listeners, trace = [], [], [], None
        if detailed and kind in NETWORK and not limited:
            peers = traffic.recipients()
            trace = traffic.trace(peers, all_sockets)
            if kind == "first" and app in idle:
                peers.extend(idle[app].values())
        if detailed and kind in ("cpu", "ram") and sources.get("processes", True):
            processes = _processes(sample, app, "cpu" if kind == "cpu" else "rss")
        if detailed and kind == "listen" and sources.get("network", True):
            listeners = _listeners(sample, app, previous_listeners)
        out[n["id"]] = dict(
            scope="All" if all_sockets else "Internet", coverage=w.coverage,
            samples=w.samples, good=w.good, limited=limited,
            rx=0 if limited else rx, tx=0 if limited else tx, active=0 if limited else active,
            publicRx=0 if limited else w.public_rx, publicTx=0 if limited else w.public_tx,
            peers=peers, processes=processes, listeners=listeners, trace=trace,
        )
    return out
