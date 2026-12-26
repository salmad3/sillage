"""Read-only upload comparisons for one app and public IP, under the engine lock.

Windows end at the flagged minute's start and step backwards without overlap.
Only earlier, well-observed windows with a positive upload form the reference
distribution. A shared IP can represent different services in different windows.
"""

from collections import Counter
from itertools import groupby
from statistics import median

from evidence import EXTRA_DELTAS, _Period, _ticks


MAX_READINGS = 30000
MAX_DELTAS = 1_000_000
MAX_SESSIONS = 16384
MIN_ACTIVE = 10
RETENTION_MARGIN = 120  # Avoid aging out while the investigator is running.


def _history(engine, report, peer):
    end = report["during"]["start"]
    floor = report["asOf"] - engine.retention + RETENTION_MARGIN
    app, remote = report["note"]["app"], peer["remote"]
    # A time-ordered scan can test membership in a small set of sessions
    # cheaply. For very busy IPs fall back to a shorter scan with per-row
    # lookups. Never silently drop a session from a shared address.
    crowded = engine.val(
        "SELECT 1 FROM connections INDEXED BY cremote WHERE remote=? LIMIT 1 OFFSET ?",
        (remote, MAX_SESSIONS),
    )
    budget = EXTRA_DELTAS if crowded else MAX_DELTAS
    # Both tables are ordered by t. Clip before the join and exclude the
    # entire boundary poll, even when it alone exceeds the budget.
    start = floor
    for table, limit in (("readings", MAX_READINGS), ("socket_delta", budget)):
        edge = engine.val(
            f"SELECT t FROM {table} WHERE t>? AND t<=? ORDER BY t DESC LIMIT 1 OFFSET ?",
            (start, end, limit),
        )
        if edge is not None:
            start = edge
    if crowded:
        rows = engine.db.execute(
            """SELECT d.t,d.tx FROM socket_delta d
               CROSS JOIN connections c ON c.id=d.session
               WHERE d.t>? AND d.t<=? AND d.tx!=0 AND c.app=? AND c.remote=?
                 AND c.scope='Internet' ORDER BY d.t DESC""",
            (start, end, app, remote),
        )
    else:
        rows = engine.db.execute(
            """SELECT t,tx FROM socket_delta WHERE t>? AND t<=? AND tx!=0
               AND session IN (SELECT id FROM connections INDEXED BY cremote
                               WHERE remote=? AND app=? AND scope='Internet')
               ORDER BY t DESC LIMIT ?""",
            (start, end, remote, app, EXTRA_DELTAS + 1),
        )
    sent = Counter()
    for i, (t, tx) in enumerate(rows):
        if i == EXTRA_DELTAS:
            start = t
            break
        # Discard a window containing a corrupt counter. Ignoring just the
        # one socket would leave a plausible but incomplete comparison.
        if type(tx) is not int or tx < 0:
            sent[t] = None
        elif sent[t] is not None:
            sent[t] += tx
    return start, _ticks(engine, start, end), sent, start > floor


def _compare(start, end, ticks, sent, seconds, current, complete):
    # Partition the ordered readings once. Reuse the alert's coverage logic,
    # including its cap on elapsed time across a pause or a missed sample.
    intervals = covered = 0
    active = {}
    for i, group in groupby(ticks, lambda t: (end - t) // seconds):
        stop = end - i * seconds
        if stop - seconds < start:
            continue
        intervals = max(intervals, i + 1)
        window = {t: ticks[t] for t in group}
        if _Period(stop - seconds, stop, window).coverage < seconds * 9 / 10:
            continue
        uploads = [sent[t] for t in window if ticks[t][1]]
        if None in uploads:
            continue
        covered += 1
        tx = sum(uploads)
        if tx:
            active[i] = tx

    # A single short run can straddle an hour boundary. Require at
    # least an hour between the first and last active interval endpoints.
    enough = len(active) >= MIN_ACTIVE and (max(active) - min(active)) * seconds >= 3600
    values = active.values()
    return dict(
        status="incomplete" if not complete else "compared" if enough else "sparse",
        intervals=intervals,
        covered=covered,
        active=len(active),
        activeHours=len({i * seconds // 3600 for i in active}),
        currentTx=current,
        medianTx=median(values) if active else None,
        maxTx=max(values, default=None),
        atOrAbove=sum(tx >= current for tx in values) if complete and enough else None,
    )


def describe(engine, report, peer):
    """Compare this recipient's flagged minute and the available follow-up."""
    during = report["during"]
    end = during["start"]
    start, ticks, sent, shortened = _history(engine, report, peer)
    complete = during["endValid"] and during["coverage"] >= 54
    result = _compare(start, end, ticks, sent, 60, peer["tx"], complete)
    result["minutes"] = result.pop("intervals")
    result.update(oldest=next(iter(ticks), end + 1), shortened=shortened, span=None)
    follow = report.get("follow")
    if follow and follow["end"] > during["end"]:
        seconds = follow["end"] - end
        span = _compare(
            start, end, ticks, sent, seconds, peer["tx"] + peer["followTx"],
            complete and follow["coverage"] >= (follow["end"] - during["end"]) * 9 / 10,
        )
        result["span"] = dict(seconds=seconds, **span)
    return result
