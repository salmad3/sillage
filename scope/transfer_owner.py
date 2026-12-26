"""Reconcile one public recipient with retained socket owners under the engine lock.

A socket records a PID and name. Only a separate task span can corroborate
that those labels refer to a single observed process across the transfers.
"""

from collections import defaultdict
from heapq import nsmallest
import sqlite3

import evidence

MAX_DELTAS = 2 * evidence.EXTRA_DELTAS
MAX_SENDERS = 8
MAX_TASKS = 256


def _senders(engine, report, peer):
    """Bound the time-indexed delta scan before joining. Check both margins."""
    during, follow = report["during"], report["follow"]
    app, t = report["note"]["app"], report["note"]["t"]
    floor = report["asOf"] - engine.retention
    remaining = {(p["pid"], p["name"]): p.get("tx") for p in report["processes"]}
    totals = (peer.get("tx"), peer.get("followTx"), during.get("tx"), follow.get("tx"), *remaining.values())
    if any(type(n) is not int or not 0 <= n < 2**53 for n in totals):
        return None  # Never round an oversized counter in the dashboard.
    if (peer["scope"] != "Internet" or not peer["remote"] or peer["tx"] <= 0
            or peer["tx"] + peer["followTx"] >= 2**53
            or during["start"] != t - 60 or during["end"] != t or follow["start"] != t
            or not floor <= t <= follow["end"] <= min(report["asOf"], t + evidence.FOLLOW_SECONDS)):
        return None
    rows = engine.db.execute(
        """WITH valid AS (
               SELECT d.t,c.pid,c.name,d.tx,c.remote=:ip AND c.scope='Internet' AS recipient
               FROM (SELECT t,session,tx FROM socket_delta
                     WHERE t>:start AND t<=:end ORDER BY t LIMIT :cap) d
               CROSS JOIN connections c ON c.id=d.session
               CROSS JOIN readings r ON r.t=d.t
               CROSS JOIN detail_ticks k ON k.t=d.t
               WHERE d.tx!=0 AND c.app=:app AND (:local OR c.scope='Internet')
           )
           SELECT pid,name,recipient,MIN(t),MAX(t),MIN(tx>0 AND typeof(tx)='integer'),
                  SUM(CASE WHEN t<=:flag THEN tx ELSE 0 END),
                  SUM(CASE WHEN t>:flag THEN tx ELSE 0 END)
           FROM valid GROUP BY pid,name,recipient""",
        dict(ip=peer["remote"], start=max(floor - 1, during["start"]), end=follow["end"],
             cap=MAX_DELTAS, app=app, local=report["scope"] == "All", flag=t),
    )
    owners = []
    during_tx = follow_tx = 0
    for pid, name, recipient, first, last, valid, sent, later in rows:
        if not valid:
            return None
        during_tx += sent
        follow_tx += later
        key = pid, name
        if key in remaining:
            remaining[key] -= sent
        elif sent and not report["truncated"]:
            return None
        if not recipient:
            continue
        if type(pid) is not int or pid < 0 or not isinstance(name, str) or not name:
            return None
        owners.append(dict(pid=pid, name=name, duringTx=sent, followTx=later, first=first, last=last))
    # Positive bytes make a clipped scan detectable even when a missing
    # transfer belongs to a different recipient of the same app.
    if (any(remaining.values()) or during_tx != during["tx"] or follow_tx != follow["tx"]
            or sum(o["duringTx"] for o in owners) != peer["tx"]
            or sum(o["followTx"] for o in owners) != peer["followTx"]):
        return None
    return owners


def _tasks(engine, pids, first, last):
    """Look up all names/apps for the PIDs. A clipped set cannot prove uniqueness."""
    if not pids:
        return {}
    marks = ",".join("?" for _ in pids)
    rows = engine.db.execute(
        f"""SELECT id,first,last,app,name,pid,ppid FROM tasks INDEXED BY tlast
            WHERE last>=? AND first<=? AND pid IN ({marks}) LIMIT ?""",
        (first, last, *pids, MAX_TASKS + 1),
    )
    tasks = defaultdict(list)
    for i, row in enumerate(rows):
        if i == MAX_TASKS:
            return {}
        tasks[row["pid"]].append(row)
    return tasks


def _overlap(tasks, pid, start, end):
    return [r for r in tasks.get(pid, ()) if r["first"] <= end and r["last"] >= start]


def _continuous(ticks, start, end):
    # Process collection failures can keep a task row open over a missing
    # interval. The engine invalidates its detail tick or resets after 15 s.
    previous = start
    for t, (_, good) in ticks.items():
        if start < t <= end:
            if not good or t - previous > 15:
                return False
            previous = t
    return previous == end


def _continuity(engine, report, senders):
    now = report["asOf"]
    floor = now - engine.retention
    first = min(o["first"] for o in senders)
    last = max(o["last"] for o in senders)
    ticks = evidence._ticks(engine, first, last)
    tasks = _tasks(engine, {o["pid"] for o in senders if o["pid"] > 0}, first, last)
    current = engine.current or {}
    fresh = engine.live and 0 <= now - current.get("ts", 0) <= 15
    latest = {(p["pid"], p["name"]): p for p in current.get("processes", [])
              if p["app"] == report["note"]["app"]}
    ambiguous = {(p["pid"], p["name"]) for p in report["processes"] if p.get("ambiguous")}
    parents = []
    for sender in senders:
        sender.update(continuity="unavailable", parent=None, ppid=None, present=False, started=0)
        pid, name = sender["pid"], sender["name"]
        start, end = sender["first"], sender["last"]
        matches = _overlap(tasks, pid, start, end)
        if len(matches) > 1 or (sender["duringTx"] and (pid, name) in ambiguous):
            sender["continuity"] = "ambiguous"
            continue
        if not matches:
            continue
        task = matches[0]
        if task["app"] != report["note"]["app"] or task["name"] != name:
            sender["continuity"] = "ambiguous"
            continue
        if (not floor <= task["first"] <= start <= end <= task["last"] <= now
                or not _continuous(ticks, start, end)):
            continue
        process = latest.get((pid, name))
        if process:
            ident, conflict = engine.current_task(process)
            if ident == task["id"]:
                # Only the latest conflict survives. Even one after the
                # transfer could have replaced a conflict at its first poll.
                if conflict is not None and conflict >= start:
                    sender["continuity"] = "ambiguous"
                    continue
                started = process.get("started", 0)
                if fresh and 0 < started <= task["first"] and task["last"] == int(current["ts"]):
                    sender.update(present=True, started=started)
                    if "lifetime" in process:
                        sender["lifetime"] = process["lifetime"]
        sender["continuity"] = "observed"
        ppid = task["ppid"]
        if type(ppid) is int and ppid > 0 and ppid != pid:
            sender["ppid"] = ppid
            parents.append((sender, task["first"]))

    # PPID is saved at the child's first observation. A later occupant of
    # that PID cannot supply the recorded parent's name.
    if parents:
        tasks = _tasks(engine, {s["ppid"] for s, _ in parents}, min(t for _, t in parents), last)
        for sender, start in parents:
            matches = _overlap(tasks, sender["ppid"], start, sender["last"])
            if len(matches) == 1:
                parent = matches[0]
                if floor <= parent["first"] <= start <= sender["last"] <= parent["last"] <= now:
                    sender["parent"] = parent["name"]


def _rank(row):
    return -(row["duringTx"] + row["followTx"]), -row["duringTx"], row["name"], row.get("pid")


def describe(engine, report, peer):
    """Return socket labels and byte totals. Inspect eligible live images separately."""
    try:
        owners = _senders(engine, report, peer)
    except sqlite3.OperationalError as exc:
        if str(exc) != "integer overflow":
            raise
        owners = None
    if not owners:
        return dict(status="incomplete", duringTx=None, followTx=None,
                    senderCount=None, truncated=False, senders=[], nameCount=None, byName=[])
    # Sum labels before clipping, without assigning a shared parent or
    # signature to distinct workers that happen to have the same name.
    labels = {}
    for owner in owners:
        name = owner["name"]
        if name not in labels:
            labels[name] = dict(name=name, duringTx=0, followTx=0, senders=0)
        labels[name]["duringTx"] += owner["duringTx"]
        labels[name]["followTx"] += owner["followTx"]
        labels[name]["senders"] += 1
    senders = nsmallest(MAX_SENDERS, owners, key=_rank)
    _continuity(engine, report, senders)
    return dict(status="matched", duringTx=peer["tx"], followTx=peer["followTx"],
                senderCount=len(owners), truncated=len(owners) > len(senders), senders=senders,
                nameCount=len(labels), byName=nsmallest(MAX_SENDERS, labels.values(), key=_rank))
