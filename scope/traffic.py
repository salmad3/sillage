"""Local, retrospective browser attribution. No new collection or persistent cache.

A bucket is one browser, poll, public IP and server port. A response is a lead
for attributing socket activity. Count observations independently from byte
deltas. Never multiply bytes by joining every response with every socket.
"""
from collections import defaultdict
from functools import lru_cache

import browserlink
import tabtraffic
import transport

PAGE = 60
PEER_LIMIT = 5
BIN_SECONDS = (6, 9, 12, 15, 20, 30, 45, 60, 90, 120, 180, 300, 600, 900, 1200, 1800, 3600)
SORTS = ("traffic", "connections", "rx", "tx", "matches", "peers", "name", "last")
NAMES = {"navigation": "Page navigation", "unknown": "Unknown"}


def _range(engine, now, q):
    limit = min(engine.retention, 604800)
    if "start" in q or "end" in q:
        a, b = q.get("start"), q.get("end")
        if ("span" in q or type(a) is not int or type(b) is not int
                or not 0 <= a <= b <= now or b < now - limit):
            raise ValueError("Choose start and end times within retained history.")
        return max(a, now - limit), b
    span = q.get("span", limit)
    if type(span) is not int or not 1 <= span <= 604800:
        raise ValueError("Choose a valid time span.")
    return now - min(span, limit), now


class _Metric:
    __slots__ = ("ids", "rx", "tx")

    def __init__(self):
        self.ids = set()
        self.rx = self.tx = 0

    def add(self, session, rx, tx):
        self.ids.add(session)
        self.rx += rx
        self.tx += tx

    def result(self):
        return dict(connections=len(self.ids), rx=self.rx, tx=self.tx, traffic=self.rx + self.tx)


class _Row(_Metric):
    __slots__ = ("first", "last", "matches", "peers", "shared", "parallel")

    def __init__(self, t):
        super().__init__()
        self.first = self.last = t
        self.matches = 0
        self.peers = set()
        # Reference ambiguous groups by poll. Only materialize their session
        # IDs for the rows being shown, never the full site × socket product.
        self.shared = []
        self.parallel = 0

    def see(self, t, other):
        self.matches += 1
        self.first = min(self.first, t)
        self.last = max(self.last, t)
        self.peers.add(other)

    def record(self, identifier):
        kind, name = identifier
        unclear = {sample[0] for samples in self.shared for sample in samples}
        return dict(
            self.result(), kind=kind, name=NAMES.get(kind, name), key=kind + ":" + name,
            first=self.first, last=self.last, matches=self.matches, peers=len(self.peers),
            sharedConnections=len(unclear - self.ids),
            parallel=self.parallel,
        )


def _remember(owners, sid, possible):
    # A later poll can disqualify an earlier apparent match. Never restore
    # certainty once a session has carried more than one origin or host.
    if owners.setdefault(sid, possible) != possible:
        owners[sid] = None


def _read(engine, start, end, browser, public, unmatched):
    buckets, earlier = {}, {}
    if not engine.browser.enabled:
        return buckets, {}, {}, {}
    apps = (browser,) if browser else tuple(browserlink.APPS)
    placeholders = ",".join("?" for _ in apps)
    for app, tick, t, ip, port, host, kind, source in engine.db.execute(
        f"""SELECT app,tick,t,ip,port,host,kind,source FROM browser_events
            WHERE tick BETWEEN ? AND ? AND t<=tick
              AND app IN ({placeholders})""",
        (start, end, *apps),
    ):
        key = (app, tick, ip, port)
        event = (t, (kind, source), ("destination", host))
        if t < start:
            # The delta covers the entire poll. An earlier observation can
            # disqualify an owner, but cannot create a visible name or match.
            earlier.setdefault(key, []).append(event)
        else:
            buckets.setdefault(key, ([], []))[0].append(event)
    # c.scope is the scope saved by the sampler. Reuse the link's canonical
    # representation so IPv4-mapped and expanded IPv6 endpoints still match.
    normal = lru_cache(maxsize=8192)(browserlink.canonical)
    for app, tick, sid, remote, port, rx, tx, first in engine.db.execute(
        f"""SELECT c.app,d.t,d.session,c.remote,c.rport,d.rx,d.tx,c.first
            FROM socket_delta d JOIN detail_ticks k ON k.t=d.t
            JOIN readings r ON r.t=d.t AND r.elapsed>0 AND r.elapsed<=15
            JOIN connections c ON c.id=d.session
            WHERE d.t BETWEEN ? AND ? AND c.app IN ({placeholders}) AND c.scope='Internet'
              AND (d.rx>0 OR d.tx>0) AND d.rx>=0 AND d.tx>=0""",
        (start, end, *apps),
    ):
        # connections.id is globally unique, including across browsers.
        public.add(sid, rx, tx)
        bucket = buckets.get((app, tick, normal(remote), port))
        if bucket is None:
            unmatched.add(sid, rx, tx)
        else:
            bucket[1].append((sid, rx, tx, first == tick))
    # Retention may already have removed part of a poll. These flags
    # describe the complete poll, including any previous partial pruning.
    clips = {
        (app, tick, ip, port): (reason, mixed_host)
        for app, tick, ip, port, reason, mixed_host in engine.db.execute(
            f"""SELECT app,tick,ip,port,reason,mixed_host FROM browser_clips
                WHERE tick BETWEEN ? AND ? AND app IN ({placeholders})""",
            (start, end, *apps),
        )
    }
    origins, hosts = {}, {}
    for key, (events, samples) in buckets.items():
        if not samples:
            continue
        origin = browserlink.poll_source(events)
        host = events[0][2]
        if any(e[2] != host for e in events):
            host = None
        if key in earlier and key not in clips:
            clips[key] = browserlink.ambiguity(events + earlier[key])
        if key in clips:
            reason, mixed_host = clips[key]
            if reason:
                origin = None
            if mixed_host:
                host = None
        for sid, _, _, _ in samples:
            _remember(origins, sid, origin)
            _remember(hosts, sid, host)
    return buckets, origins, hosts, clips


def _owner(samples, owners):
    # A browser event cannot distinguish two concurrent sockets, even if
    # the hostnames coincide. The same rule applies at every graph resolution.
    return owners[samples[0][0]] if len(samples) == 1 else None


def _reason(events, samples, dimension, clip):
    # One reason per poll so the subtotals reconcile, even when several apply.
    if len(samples) > 1:
        return "parallel"
    if clip:
        reason, mixed_host = clip
        if dimension == 1 and reason:
            return reason
        if dimension == 2 and mixed_host:
            return "conflict"
    reason, mixed_host = browserlink.ambiguity(events)
    if dimension == 2:
        return "conflict" if mixed_host else "reused"
    return reason or "reused"


def _rollup(buckets, owners, dimension, selected=None, other_owners=None, reasons=None, clips=None):
    """Aggregate one dimension. A drilldown needs both dimensions to be unique."""
    table, assigned, shared = {}, _Metric(), _Metric()
    opposite = 3 - dimension
    for bucket, (events, samples) in buckets.items():
        if not samples:
            continue
        keys = set()
        for e in events:
            key, peer = e[dimension], e[opposite]
            if selected is not None and peer != selected:
                continue
            if key not in table:
                table[key] = _Row(e[0])
            table[key].see(e[0], peer)
            keys.add(key)
        if not keys:
            continue
        sid, rx, tx, _ = samples[0]
        owner = _owner(samples, owners)
        if owner is not None and (selected is None or other_owners[sid] == selected):
            table[owner].add(sid, rx, tx)
            assigned.add(sid, rx, tx)
        else:
            if reasons is not None:
                reason = _reason(events, samples, dimension, clips.get(bucket) if clips else None)
                portion = reasons[reason]
                # Give the reader context, never credit parallel bytes. Every
                # candidate session must agree over the full selected range.
                if reason == "parallel":
                    candidate = owners[sid]
                    if candidate and all(owners[s[0]] == candidate for s in samples):
                        table[candidate].parallel += sum(s[1] + s[2] for s in samples)
            for sid, rx, tx, _ in samples:
                shared.add(sid, rx, tx)
                if reasons is not None:
                    portion.add(sid, rx, tx)
            for key in keys:
                table[key].shared.append(samples)
    return table, assigned.result(), shared.result()


def _counts(rows=()):
    result = dict(rx=0, tx=0, newConnections=0)
    for row in rows:
        for key in result:
            result[key] += row[key]
    return result


def _point(t, elapsed, groups):
    """Keep small upload or connection spikes visible beside large downloads."""
    point = _counts(groups.values())
    unresolved = groups.pop(None, _counts())
    ranked = sorted(groups, key=lambda k: (-(groups[k]["rx"] + groups[k]["tx"]), k))
    if len(ranked) > PEER_LIMIT:
        leaders = {max(ranked, key=lambda k: groups[k][metric]) for metric in point}
        for key in ranked:
            if len(leaders) == PEER_LIMIT:
                break
            leaders.add(key)
        ranked = [k for k in ranked if k in leaders]
    peers = [dict(key=kind + ":" + name, name=NAMES.get(kind, name), **groups.pop((kind, name)))
             for kind, name in ranked]
    return dict(t=t, elapsed=elapsed, peers=peers, unresolved=unresolved,
                other=_counts(groups.values()), **point)


def _timeline(engine, start, end, buckets, owners, others, selected):
    # Individual polls carry the real timestamp, including scheduling jitter.
    # Align longer periods to a fixed clock so bins survive a rolling refresh.
    span = end - start
    step = 3 if span <= 420 else next(s for s in BIN_SECONDS if s * 180 >= span)
    width = 1 if step == 3 else step
    bins, earliest, excluded = {}, {}, {}
    dimension = 2 if selected[0] == "destination" else 1
    for (_, tick, _, _), (events, samples) in buckets.items():
        if not samples:
            continue
        owner = _owner(samples, owners)
        if owner != selected and (owner or not any(e[dimension] == selected for e in events)):
            continue
        key = tick // width * width
        # The browser observation can predate its matching socket poll.
        # Discard the whole point as soon as either side of a match expires.
        earliest[key] = min(earliest.get(key, tick), min(event[0] for event in events))
        if not owner:
            # A possible match can rule out a leader. Count each ambiguous
            # socket once, even if several browser events mention this site.
            # Never credit these bytes to the selection or the graph.
            candidate = excluded.setdefault(key, _counts())
            for _, rx, tx, opened in samples:
                candidate["rx"] += rx
                candidate["tx"] += tx
                candidate["newConnections"] += opened
            continue
        sid, rx, tx, opened = samples[0]
        groups = bins.setdefault(key, {})
        peer = others[sid]  # None if this socket had more than one counterpart.
        if peer not in groups:
            groups[peer] = _counts()
        groups[peer]["rx"] += rx
        groups[peer]["tx"] += tx
        groups[peer]["newConnections"] += opened

    # Count each measured interval once, including quiet polls, independent
    # of socket and browser counts. Missing detail cannot represent a zero.
    # A long bin can have the expected total duration despite a gap inside
    # it. Keep one continuity flag before discarding individual poll times.
    # As in browserlink.record, intervals over four seconds have no match.
    coverage = engine.db.execute(
        """SELECT k.t, r.elapsed
           FROM detail_ticks k JOIN readings r ON r.t=k.t
           WHERE k.t BETWEEN ? AND ? AND r.elapsed>0 AND r.elapsed<=15
           ORDER BY k.t""",
        (start, end),
    )
    points = []
    previous = None

    def finish_bin(continued=False):
        if not points or step == 3:
            return
        # Polls are assigned by finish time. Even uninterrupted 3.05 s
        # sampling can put only 19 polls in a minute. Check the actual
        # span between ticks, allowing for integer timestamp truncation.
        point = points[-1]
        drift = (previous - first) - (point["elapsed"] - first_elapsed)
        # A continuous next reading confirms the right edge. Without it,
        # the final tick must be within one poll of the boundary.
        tail = point["t"] + width - 1 - previous
        if abs(drift) >= 1 or (not continued and tail >= last_elapsed):
            point["complete"] = False

    for t, elapsed in coverage:
        key = t // width * width
        continuous = elapsed <= 4 and (previous is None or
                                       (t - previous <= 4 and abs(t - previous - elapsed) < 1))
        if not points or points[-1]["t"] != key:
            finish_bin(continuous)
            first, first_elapsed = t, elapsed
            # Even with no preceding tick in the report, the first poll
            # must reach back across the bin's left edge.
            points.append(dict(_point(key, 0, bins.get(key, {})), complete=t - key < elapsed,
                               excluded=excluded.get(key, _counts()),
                               observedFrom=min(max(start, key), earliest.get(key, t))))
        point = points[-1]
        point["elapsed"] += elapsed
        if not continuous:
            point["complete"] = False
        previous, last_elapsed = t, elapsed
    finish_bin()
    return dict(step=step, points=points)


def _keys(table, sort, desc, term=""):
    ids = sorted(k for k in table if not term or term in NAMES.get(k[0], k[1]).lower())
    def value(k):
        r = table[k]
        if sort == "traffic":
            return r.rx + r.tx
        if sort == "name":
            return NAMES.get(k[0], k[1])
        if sort == "connections":
            return len(r.ids)
        if sort == "peers":
            return len(r.peers)
        return getattr(r, sort)
    return sorted(ids, key=value, reverse=desc)


def _page_offset(ids, offset):
    # A rolling interval can lose its last page between polls.
    if offset < len(ids):
        return offset
    return max(0, len(ids) - 1) // PAGE * PAGE


def _selection(ids, offset, key):
    """Resolve a stable key in the filtered ranking before slicing its page."""
    offset = _page_offset(ids, offset)
    if key is None:
        return offset, 0 if ids else None
    try:
        rank = ids.index(tuple(key.split(":", 1)))
    except ValueError:
        # The inspected group may have aged out. Leave its detail pane empty.
        return offset, None
    if not offset <= rank < offset + PAGE:
        offset = rank // PAGE * PAGE
    return offset, rank - offset


def report(engine, now, q):
    start, end = _range(engine, now, q)
    browser = q.get("browser", "")
    if not isinstance(browser, str) or (browser and browser not in browserlink.APPS):
        raise ValueError("Choose a supported browser.")
    group, sort = q.get("group", "source"), q.get("sort", "traffic")
    common = dict(start=start, end=end, span=end-start, asOf=now, group=group,
                  browser=browser, browsers=list(browserlink.APPS),
                  link=engine.browser.status(), live=engine.live, settings=transport.settings(engine))
    if group == "measured":
        return dict(common, **tabtraffic.measured_sites(engine, start, end, browser, q))
    desc, search, selection = q.get("desc", True), q.get("search", ""), q.get("select")
    offset, sub = q.get("offset", 0), q.get("detailOffset", 0)
    if (group not in ("source", "destination") or sort not in SORTS
            or type(desc) is not bool or not isinstance(search, str) or len(search) > 300
            or (selection is not None and (not isinstance(selection, str) or len(selection) > 280))
            or any(type(x) is not int or not 0 <= x <= browserlink.CAP for x in (offset, sub))):
        raise ValueError("Choose a valid traffic view, sort and page.")
    public, unmatched = _Metric(), _Metric()
    buckets, origins, hosts, clips = _read(engine, start, end, browser, public, unmatched)
    dimension = 1 if group == "source" else 2
    owners, others = (origins, hosts) if dimension == 1 else (hosts, origins)
    reasons = defaultdict(_Metric)
    table, assigned, shared = _rollup(buckets, owners, dimension, reasons=reasons, clips=clips)
    ids = _keys(table, sort, desc, search.strip().lower())
    offset, ix = _selection(ids, offset, selection)
    page = ids[offset:offset + PAGE]
    rows = [table[k].record(k) for k in page]
    selected = rows[ix] if ix is not None else None
    detail, links = {}, []
    timeline = None
    if selected:
        detail, _, _ = _rollup(buckets, others, 3 - dimension, page[ix], owners)
        links = _keys(detail, "traffic", True)
        timeline = _timeline(engine, start, end, buckets, owners, others, page[ix])
    sub = _page_offset(links, sub) if selection is not None else 0
    kinds = {e[1] for events, samples in buckets.values() if samples for e in events}
    destinations = {e[2] for events, samples in buckets.values() if samples for e in events}
    leader = max((k for k in table if table[k].parallel),
                 key=lambda k: (table[k].parallel, k), default=None)
    summary = dict(
        sites=sum(k[0] == "site" for k in kinds), extensions=sum(k[0] == "extension" for k in kinds),
        destinations=len(destinations), matches=sum(r.matches for r in table.values()),
        first=min((r.first for r in table.values()), default=0),
        last=max((r.last for r in table.values()), default=0),
        assigned=assigned, shared=shared, unmatched=unmatched.result(), public=public.result(),
        reasons={k: m.result() for k, m in reasons.items()},
        parallelLeader=dict(name=leader[1], traffic=table[leader].parallel) if leader else None,
    )
    return dict(
        common, summary=summary,
        total=len(table), filtered=len(ids), offset=offset, hasMore=offset+len(rows)<len(ids),
        rows=rows, selected=selected, timeline=timeline, detailTotal=len(links), detailOffset=sub,
        detailHasMore=sub+PAGE<len(links),
        details=[detail[k].record(k) for k in links[sub:sub + PAGE]],
    )
