"""Local request evidence for one sending endpoint. Call under the engine lock.

Site Inspector knows the browser family and endpoint, but has no socket ID,
profile or upload counter. Precision's per-profile responses lack an endpoint.
Neither can assign sent bytes to a hostname, even with one observed name.
"""

from collections import Counter

import browserlink
import evidence
import tabtraffic


HOST_LIMIT = 8
MAX_DELTAS = 2 * evidence.EXTRA_DELTAS


def _empty(state, truncated=False):
    return dict(state=state, hosts=[], matchedTicks=0, totalTicks=0, truncated=truncated)


def _period(engine, app, peer, window, floor, expected):
    if app not in browserlink.APPS or peer["scope"] != "Internet":
        return _empty("unsupported")
    if not engine.browser.enabled:
        return _empty("disabled")
    ip = browserlink.canonical(peer["remote"])
    start, end = max(window["start"] + 1, floor), window["end"]
    if not ip or start > end or not expected:
        return _empty("none")
    # Bound the range before joining. Dropping even a receive-only socket
    # could make a busy endpoint appear to have one owner.
    if engine.val("SELECT 1 FROM socket_delta WHERE t BETWEEN ? AND ? LIMIT 1 OFFSET ?",
                  (start, end, MAX_DELTAS)):
        return _empty("partial", truncated=True)

    # Count sockets and requests separately to avoid multiplying deltas.
    buckets, sockets = {}, Counter()
    sent = 0
    for tick, port, elapsed, tx in engine.db.execute(
        """SELECT d.t,c.rport,r.elapsed,d.tx
           FROM socket_delta d CROSS JOIN connections c ON c.id=d.session
           JOIN detail_ticks k ON k.t=d.t JOIN readings r ON r.t=d.t
           WHERE d.t BETWEEN ? AND ? AND c.app=? AND c.remote=? AND c.scope='Internet'
             AND (d.rx>0 OR d.tx>0) AND d.rx>=0 AND d.tx>=0""",
        (start, end, app, peer["remote"]),
    ):
        key = tick, port
        sockets[key] += 1
        if tx:
            buckets[key] = elapsed
        sent += tx
    if sent != expected:
        return _empty("partial")
    result = _empty("none")
    result["totalTicks"] = len({tick for tick, _ in buckets})
    matched, hosts = set(), set()
    shared = False
    partial = window["good"] < window["samples"]
    for tick, port, t, host, mixed in engine.db.execute(
        """SELECT b.tick,b.port,b.t,b.host,c.mixed_host FROM browser_events b
           LEFT JOIN browser_clips c USING(tick,app,ip,port)
           WHERE b.tick BETWEEN ? AND ? AND b.app=? AND b.ip=?""",
        (start, end, app, ip),
    ):
        key = tick, port
        if key not in buckets:
            continue
        elapsed = buckets[key]
        # Mirror History.record's rounded poll. A request outside this
        # period can veto a unique match but must never expose its name.
        if not elapsed or not 0 < elapsed <= 4:
            partial = True
            continue
        first = max(start, tick - max(1, min(3, round(elapsed))))
        if not first <= t <= tick or not tabtraffic._dns(host):
            partial = True
            continue
        matched.add(key)
        if len(hosts) <= HOST_LIMIT:
            hosts.add(host)
        shared |= sockets[key] > 1 or bool(mixed)
    if hosts:
        partial |= len(matched) < len(buckets)
        result.update(
            state="shared" if shared or len(hosts) > 1 else "partial" if partial else "observed",
            hosts=sorted(hosts)[:HOST_LIMIT],
            matchedTicks=len({tick for tick, _ in matched}),
            truncated=len(hosts) > HOST_LIMIT,
        )
    return result


def describe(engine, report, peer):
    """Keep the route operator separate from observed request hostnames."""
    app, t = report["note"]["app"], report["note"]["t"]
    during, follow = report["during"], report["follow"]
    floor = report["asOf"] - engine.retention
    operator = (peer.get("route") or {}).get("name")
    if (during["start"] != t - 60 or during["end"] != t or follow["start"] != t
            or not floor <= t <= follow["end"] <= min(report["asOf"], t + evidence.FOLLOW_SECONDS)):
        return dict(operator=operator, during=_empty("partial"), follow=_empty("partial"),
                    uploadAttributed=False)
    return dict(
        operator=operator,
        during=_period(engine, app, peer, during, floor, peer["tx"]),
        follow=_period(engine, app, peer, follow, floor, peer["followTx"]),
        uploadAttributed=False,
    )
