"""Windowed, local-only investigations and session health for Sillage.

Socket byte deltas are sparse and kept separately from lifetime counters. Each
delta belongs to its poll's timestamp, so the same byte cannot appear in two
adjacent windows. The query workspace lives in SQLite TEMP storage (memory).
"""

import collections
import copy
import json
import math
import statistics


SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS socket_delta(
  t INTEGER NOT NULL, session TEXT NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
  PRIMARY KEY(t,session)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS detail_ticks(t INTEGER PRIMARY KEY);
CREATE TABLE IF NOT EXISTS interface_gaps(t INTEGER PRIMARY KEY);
CREATE INDEX IF NOT EXISTS cremote ON connections(remote,last);
"""
MAX_DELTAS = 2000000
LIMIT = 150
MIN_COMPARISON = 0.90

DEFAULTS = {
    "cpu": dict(enabled=True, threshold=85, seconds=45),
    "ram": dict(enabled=True, threshold=3, seconds=60),
    "upload": dict(enabled=True, threshold=5, seconds=6),
    "spread": dict(enabled=True, threshold=40),
    "burst": dict(enabled=True, threshold=8, seconds=9),
    "first": dict(enabled=True),
    "listen": dict(enabled=True),
}
LIMITS = {
    "cpu": [1, 10000],
    "ram": [0.1, 1024],
    "upload": [0.01, 102400],
    "spread": [1, 100000],
    "burst": [1, 1000],
}
EMPTY_PREFS = dict(pins=[], saved=[])


def validate_rules(base, updates):
    result = copy.deepcopy(base)
    if not isinstance(updates, dict):
        raise ValueError("Provide a rules object.")
    for kind, changes in updates.items():
        if kind not in DEFAULTS or not isinstance(changes, dict):
            raise ValueError("Unknown alert type.")
        for field, value in changes.items():
            if field not in DEFAULTS[kind]:
                raise ValueError("Unknown alert setting.")
            if field == "enabled":
                if not isinstance(value, bool):
                    raise ValueError("Enable an alert with true or false.")
            else:
                low, high = (1, 3600) if field == "seconds" else LIMITS[kind]
                if (
                    type(value) not in (int, float)
                    or not low <= value <= high
                    or not math.isfinite(value)
                ):
                    raise ValueError(
                        f"{kind} {field} must be between {low} and {high}."
                    )
                if field == "seconds" or kind == "spread":
                    if int(value) != value:
                        raise ValueError(
                            "Use whole numbers for seconds and destinations."
                        )
                    value = int(value)
            result[kind][field] = value
    return result


def _text(value, length, required=False):
    if (
        not isinstance(value, str)
        or len(value) > length
        or any(ord(c) < 32 for c in value)
        or (required and not value.strip())
    ):
        raise ValueError(f"Expected plain text of up to {length} characters.")
    return value


def validate_prefs(base, q):
    result = copy.deepcopy(base)
    if "pins" in q:
        pins = q["pins"]
        if not isinstance(pins, list) or len(pins) > 30:
            raise ValueError("Pin up to 30 apps.")
        result["pins"] = list(dict.fromkeys(_text(p, 256, True) for p in pins))
    if "saved" in q:
        saved = q["saved"]
        if not isinstance(saved, list) or len(saved) > 12:
            raise ValueError("Save up to 12 views.")
        views = []
        for v in saved:
            if not isinstance(v, dict):
                raise ValueError("Each saved view must have a label and view.")
            views.append(
                dict(
                    label=_text(v.get("label"), 128, True),
                    view=_text(v.get("view"), 64, True),
                    scope=_text(v.get("scope", ""), 128),
                    query=_text(v.get("query", ""), 512),
                )
            )
        result["saved"] = views
    return result


def load_setting(engine, key, defaults, validate):
    raw = engine.val("SELECT value FROM settings WHERE key=?", (key,))
    if raw:
        try:
            return validate(defaults, json.loads(raw))
        except (ValueError, TypeError, AttributeError):
            pass
    return copy.deepcopy(defaults)


def configure(engine, q):
    rules = q["action"] == "rules"
    key = "rules" if rules else "preferences"
    if rules:
        base = DEFAULTS if q.get("reset") is True else engine.thresholds
        value = validate_rules(base, q.get("rules", {}))
        previous = engine.thresholds
    else:
        previous = engine.preferences
        value = validate_prefs(previous, q)
    if value != previous:
        with engine.db:
            engine.db.execute(
                "INSERT OR REPLACE INTO settings VALUES(?,?)",
                (key, json.dumps(value, allow_nan=False)),
            )
        if rules:
            changed = {k for k in value if value[k] != previous[k]}
            engine.high = {k: v for k, v in engine.high.items() if k[0] not in changed}
            engine.thresholds = value
        else:
            engine.preferences = value
    if rules:
        return copy.deepcopy(dict(rules=value, defaults=DEFAULTS, limits=LIMITS))
    return copy.deepcopy(value)


def record(engine, t, flows, session_rows, good, physical_ok=True):
    # Track missing physical counters independently of per-socket visibility.
    # Legacy databases have no physical availability flag for past polls.
    if physical_ok:
        engine.db.execute("DELETE FROM interface_gaps WHERE t=?", (t,))
    else:
        engine.db.execute("INSERT OR IGNORE INTO interface_gaps VALUES(?)", (t,))
    # A successful but idle poll is different from a missing poll.
    engine.db.execute("DELETE FROM socket_delta WHERE t=?", (t,))
    if not good:
        engine.db.execute("DELETE FROM detail_ticks WHERE t=?", (t,))
        return
    engine.db.execute("INSERT OR REPLACE INTO detail_ticks VALUES(?)", (t,))
    engine.db.executemany(
        "INSERT INTO socket_delta VALUES(?,?,?,?)",
        (
            (t, session[0], f["drx"], f["dtx"])
            for f, session in zip(flows, session_rows)
            if f["drx"] or f["dtx"]
        ),
    )


def prune(engine, cutoff):
    # Discard a complete timestamp at a time, including the coverage marker.
    db = engine.db
    # Session eviction can force an earlier cutoff for socket detail only.
    # Physical availability has to survive for the lifetime of each reading.
    earliest = engine.val("SELECT MIN(t) FROM readings")
    if earliest is None:
        db.execute("DELETE FROM interface_gaps")
    else:
        db.execute("DELETE FROM interface_gaps WHERE t<?", (earliest,))
        cutoff = max(cutoff, earliest)
    excess = engine.val("SELECT count(*) FROM socket_delta") - MAX_DELTAS
    if excess > 0:
        # Find the last discarded row from the oldest end of the time index.
        edge = engine.val(
            "SELECT t FROM socket_delta ORDER BY t LIMIT 1 OFFSET ?", (excess - 1,)
        )
        if edge is not None:
            cutoff = max(cutoff, edge + 1)
    for name in ("socket_delta", "detail_ticks"):
        db.execute("DELETE FROM " + name + " WHERE t<?", (cutoff,))


class SessionHealth:
    def __init__(self):
        self.errors = {}
        self.recent = collections.deque(maxlen=30)
        self.clock = collections.deque(maxlen=30)
        self.rate_validity = collections.deque(maxlen=30)

    def update(self, s, apps, physical):
        rates = {
            name: dict(down=a["down"], up=a["up"])
            for name, a in apps.items()
            if a["down"] or a["up"]
        }
        self.recent.append(rates)
        self.clock.append(s["ts"])
        self.rate_validity.append(bool(s.get("sources", {}).get("networkRates", False)))
        active = set().union(*(row.keys() for row in self.recent))
        idle = {"up": 0, "down": 0}
        for name, a in apps.items():
            # Avoid serializing 30 points per idle background process.
            a["spark"] = (
                [row.get(name, idle) for row in self.recent]
                if name in active or a["connections"]
                else []
            )
        # EStats distinguishes a measured 0 ms from a missing sample.
        # nettop uses zero for sockets without a reading.
        sources = s.get("sources", {})
        zero_valid = sources.get("rtt") is True
        rtts = sorted(
            f["rtt"]
            for f in s["flows"]
            if f["peer"]
            and f.get("rtt") is not None and (f["rtt"] > 0 or (zero_valid and f["rtt"] == 0))
            and f["state"] in ("CONNECTED", "ESTABLISHED")
        )
        errors = {
            i["name"]: (i.get("rxErrors", 0), i.get("txErrors", 0)) for i in physical
        }
        deltas = [
            sum(max(0, c[p] - self.errors.get(n, c)[p]) for n, c in errors.items())
            for p in (0, 1)
        ]
        self.errors = errors
        s["health"] = dict(
            rtt=round(statistics.median(rtts), 2) if rtts else None,
            p95=rtts[math.ceil(len(rtts) * 0.95) - 1] if rtts else None,
            samples=len(rtts),
            clock=list(self.clock),
            rateValidity=list(self.rate_validity),
            retrans=(sum(f.get("dretrans") or 0 for f in s["flows"])
                     if sources.get("retrans", True) else None),
            rxErrors=deltas[0],
            txErrors=deltas[1],
        )


def _match(q, end):
    conditions = []
    args = []
    for key in ("app", "remote", "scope"):
        if q.get(key) and not (
            key == "scope" and str(q[key]).lower() in ("all", "anywhere")
        ):
            conditions.append("c." + key + "=?")
            args.append(str(q[key])[:256])
    term = str(q.get("search") or "")[:150].lower()
    if term:
        cols = [
            "app",
            "name",
            "proto",
            "pid",
            "remote",
            "rport",
            "local",
            "lport",
            "scope",
            "interface",
        ]
        conditions.append(
            "("
            + " OR ".join(
                "instr(lower(CAST(c." + col + " AS TEXT)),?)>0" for col in cols
            )
            + " OR instr(lower(CASE WHEN c.last>? OR c.last<m.latest "
            "THEN 'UNKNOWN' ELSE c.state END),?)>0)"
        )
        args.extend([term] * len(cols))
        args.extend([end, term])
    return ((" AND " + " AND ".join(conditions)) if conditions else ""), args


def _related(q, signals):
    where = ""
    args = []
    if q.get("app"):
        where += " AND app=?"
        args.append(str(q["app"])[:256])
    if q.get("remote") or (
        q.get("scope") and str(q["scope"]).lower() not in ("all", "anywhere")
    ):
        where += " AND app IN (SELECT app FROM focus)"
    term = str(q.get("search") or "")[:150].lower()
    if term:
        cols = (
            ["app", "title", "body", "kind", "level"]
            if signals
            else ["app", "name", "pid", "ppid"]
        )
        where += (
            " AND (app IN (SELECT app FROM focus) OR "
            + " OR ".join("instr(lower(CAST(" + col + " AS TEXT)),?)>0" for col in cols)
            + ")"
        )
        args.extend([term] * len(cols))
    return where, args


def _series(e, start, end, filtered):
    step = max(3, math.ceil((end - start + 1) / 120))
    # Bin relative to the requested start, never to the machine's time zone.
    raw = e.rows(
        """
        SELECT ?+CAST((r.t-?)/? AS INTEGER)*? AS t,
               SUM(CASE WHEN i.t IS NULL THEN r.rx ELSE 0 END) AS rx,
               SUM(CASE WHEN i.t IS NULL THEN r.tx ELSE 0 END) AS tx,
               SUM(CASE WHEN i.t IS NULL THEN MIN(r.elapsed,15) ELSE 0 END) AS elapsed,
               AVG(r.cpu) AS cpu,AVG(r.peers) AS peers,
               SUM(CASE WHEN dt.t IS NOT NULL THEN MIN(r.elapsed,15) ELSE 0 END) AS detail
        FROM readings r LEFT JOIN detail_ticks dt ON dt.t=r.t
        LEFT JOIN interface_gaps i ON i.t=r.t
        WHERE r.t BETWEEN ? AND ? GROUP BY 1 ORDER BY 1
        """,
        (start, start, step, step, start, end),
    )
    if filtered:
        ticks = e.rows(
            """
            SELECT ?+CAST((d.t-?)/? AS INTEGER)*? AS t,SUM(d.rx) AS rx,SUM(d.tx) AS tx
            FROM socket_delta d JOIN focus f ON f.id=d.session
            JOIN detail_ticks dt ON dt.t=d.t JOIN readings r ON r.t=d.t
            WHERE d.t BETWEEN ? AND ? GROUP BY 1
            """,
            (start, start, step, step, start, end),
        )
        indexed = {r["t"]: r for r in ticks}
    results = []
    for r in raw:
        counts = indexed.get(r["t"], {}) if filtered else r
        rx, tx = counts.get("rx", 0), counts.get("tx", 0)
        denom = max(0.1, r["detail"] if filtered else r["elapsed"])
        results.append(
            dict(
                t=r["t"],
                rx=rx,
                tx=tx,
                down=round(rx / denom),
                up=round(tx / denom),
                cpu=round(r["cpu"] or 0, 1),
                peers=round(r["peers"] or 0),
                coverage=round(r["elapsed"], 2),
                detailedCoverage=round(r["detail"], 2),
            )
        )
    return results


def _destinations(e, only_new=False):
    # For a shared IP show the largest contributing app and count the rest.
    exclude = " AND remote NOT IN (SELECT remote FROM prior_peers)" if only_new else ""
    destinations = e.rows(
        """
       WITH busiest AS (
          SELECT remote,scope,COUNT(DISTINCT app) AS apps,COUNT(*) AS connections,
            MIN(first) AS first,MAX(last) AS last,GROUP_CONCAT(DISTINCT rport) AS ports,
            SUM(rx) AS rx,SUM(tx) AS tx FROM focus WHERE scope<>'Any'
          """
        + exclude
        + """
          GROUP BY remote ORDER BY SUM(rx+tx) DESC,MAX(last) DESC,remote LIMIT ?
       )
       SELECT b.*,(SELECT app FROM focus d WHERE d.remote=b.remote
            GROUP BY app ORDER BY SUM(rx+tx) DESC,app LIMIT 1) AS app
       FROM busiest b ORDER BY b.rx+b.tx DESC,b.last DESC,b.remote
       """,
        (LIMIT,),
    )
    for dest in destinations:
        ports = sorted(
            int(v) for v in (dest["ports"] or "").split(",") if v and v != "0"
        )
        dest["ports"] = ", ".join(map(str, ports[:16])) + (
            " …" if len(ports) > 16 else ""
        )
    return destinations


def _retain_comparison(e):
    # Retain two small summaries in the connection's in-memory TEMP schema,
    # rather than re-reading byte deltas or comparing already truncated lists.
    e.db.execute("""
        CREATE TEMP TABLE prior_apps AS
        SELECT app,SUM(rx) AS rx,SUM(tx) AS tx,
          COUNT(DISTINCT CASE WHEN scope<>'Any' THEN remote END) AS peers
        FROM focus GROUP BY app
    """)
    e.db.execute("""
        CREATE TEMP TABLE prior_peers AS
        SELECT DISTINCT remote FROM focus WHERE scope<>'Any' AND remote IS NOT NULL
    """)
    e.db.execute("CREATE UNIQUE INDEX prior_address ON prior_peers(remote)")


def _compare(e, result):
    rows = e.rows(
        """
        WITH periods AS (
          SELECT app,SUM(rx) AS rx,SUM(tx) AS tx,0 AS prevRx,0 AS prevTx,
            COUNT(DISTINCT CASE WHEN scope<>'Any' THEN remote END) AS peers,
            0 AS prevPeers FROM focus GROUP BY app
          UNION ALL
          SELECT app,0,0,rx,tx,0,peers FROM prior_apps
        ), combined AS (
          SELECT app,SUM(rx) AS rx,SUM(tx) AS tx,SUM(prevRx) AS prevRx,
            SUM(prevTx) AS prevTx,SUM(rx+tx-prevRx-prevTx) AS delta,
            SUM(peers) AS peers,SUM(prevPeers) AS prevPeers
          FROM periods GROUP BY app
        )
        SELECT * FROM combined WHERE rx<>prevRx OR tx<>prevTx OR peers<>prevPeers
        ORDER BY abs(delta) DESC,app LIMIT ?
        """,
        (LIMIT + 1,),
    )
    result["changes"] = rows[:LIMIT]
    result["newCount"] = e.val("""
        SELECT COUNT(DISTINCT remote) FROM focus
        WHERE scope<>'Any' AND remote NOT IN (SELECT remote FROM prior_peers)
        """)
    if result["newCount"]:
        result["newDestinations"] = _destinations(e, only_new=True)
    if len(rows) > LIMIT or result["newCount"] > LIMIT:
        result["truncated"] = True


def _lists(e, q, start, end, note_where, note_args, sample):
    apps = e.rows(
        """
       WITH busy AS (
         SELECT app,SUM(rx) AS rx,SUM(tx) AS tx,COUNT(CASE WHEN scope<>'Any' THEN 1 END) AS connections FROM focus
         GROUP BY app ORDER BY SUM(rx+tx) DESC,app LIMIT ?
       ), minutes AS (
         SELECT f.app,COUNT(DISTINCT d.t/60) AS minutes FROM socket_delta d
           JOIN focus f ON f.id=d.session
           JOIN detail_ticks dt ON dt.t=d.t JOIN readings r ON r.t=d.t
           WHERE d.t BETWEEN ? AND ? GROUP BY f.app
       )
       SELECT b.*,coalesce(m.minutes,0) AS minutes FROM busy b LEFT JOIN minutes m USING(app)
       ORDER BY b.rx+b.tx DESC,b.app
       """,
        (LIMIT, start, end),
    )
    destinations = _destinations(e)
    flows = e.rows(
        """
       SELECT f.id,f.first,f.last,c.app,c.name,c.pid,c.proto,c.local,c.lport,c.remote,c.rport,
        c.interface,CASE WHEN c.last>? OR c.last<f.last THEN 'UNKNOWN' ELSE c.state END AS state,c.scope,
        f.rx,f.tx,CASE WHEN c.last>? OR c.last<f.last THEN NULL ELSE c.rtt END AS rtt
       FROM (SELECT * FROM focus ORDER BY rx+tx DESC,last DESC,id LIMIT ?) f
       JOIN connections c ON c.id=f.id ORDER BY f.rx+f.tx DESC,f.last DESC,f.id
       """,
        (end, end, LIMIT),
    )
    signals = e.rows(
        "SELECT * FROM notes WHERE t BETWEEN ? AND ?"
        + note_where
        + " ORDER BY t DESC,id DESC LIMIT ?",
        [start, end] + note_args + [LIMIT],
    )
    where, args = _related(q, False)
    processes = e.rows(
        """
       SELECT id,MAX(first,?) AS first,MIN(last,?) AS last,app,name,pid,ppid,cpu,rss,
         (first<? OR last>?) AS partial
       FROM tasks WHERE last>=? AND first<=?"""
        + where
        + """
       ORDER BY cpu DESC,rss DESC,id LIMIT ?
       """,
        [start, end, start, end, sample["first"], sample["last"]] + args + [LIMIT + 1],
    )
    truncated = (
        len(processes) > LIMIT
        or e.val("SELECT COUNT(*) FROM focus") > LIMIT
        or e.val(
            "SELECT COUNT(*) FROM notes WHERE t BETWEEN ? AND ?" + note_where,
            [start, end] + note_args,
        )
        > LIMIT
    )
    return dict(
        apps=apps,
        destinations=destinations,
        flows=flows,
        signals=signals,
        processes=processes[:LIMIT],
        truncated=truncated,
    )


def _window(e, q, start, end, lists, compare=False):
    where, args = _match(q, end)
    sample = e.rows(
        """
        SELECT MIN(r.t) AS first, MAX(r.t) AS last, COUNT(*) AS n,
               COALESCE(SUM(CASE WHEN i.t IS NULL THEN r.rx ELSE 0 END),0) AS rx,
               COALESCE(SUM(CASE WHEN i.t IS NULL THEN r.tx ELSE 0 END),0) AS tx,
               COALESCE(SUM(CASE WHEN i.t IS NULL THEN MIN(r.elapsed,15) ELSE 0 END),0) AS duration,
               COUNT(i.t) AS gaps, COUNT(dt.t) AS good,
               COALESCE(SUM(CASE WHEN dt.t IS NOT NULL THEN MIN(r.elapsed,15) ELSE 0 END),0) AS detail
        FROM readings r
        LEFT JOIN interface_gaps i ON i.t=r.t
        LEFT JOIN detail_ticks dt ON dt.t=r.t WHERE r.t BETWEEN ? AND ?
        """,
        (start, end),
    )[0]
    # The transient table belongs to this SQLite connection. The engine lock
    # serializes reads, samples and retention changes during the investigation.
    try:
        # Endpoints are batched, while deltas are committed on every poll.
        # A restart between writes can leave c.last behind a durable delta.
        # Keep those bytes, mark the stale state unknown and never infer a
        # connection in an interval containing no recorded samples. A
        # session spanning a complete socket gap needs a first or last
        # sighting inside the window to count as evidence.
        e.db.execute(
            """
           CREATE TEMP TABLE focus AS
           WITH measured AS (
             SELECT d.session,MIN(d.t) AS earliest,MAX(d.t) AS latest,
                    SUM(d.rx) AS rx,SUM(d.tx) AS tx
             FROM socket_delta d
             JOIN detail_ticks dt ON dt.t=d.t JOIN readings r ON r.t=d.t
             WHERE d.t BETWEEN ? AND ? GROUP BY d.session
           )
           SELECT c.id,c.app,c.remote,c.scope,c.rport,
             MAX(?,MIN(c.first,coalesce(m.earliest,c.first))) AS first,
             MIN(?,MAX(c.last,coalesce(m.latest,c.last))) AS last,
             coalesce(m.rx,0) AS rx,coalesce(m.tx,0) AS tx
           FROM connections c LEFT JOIN measured m ON m.session=c.id
           WHERE ((c.last>=? AND c.first<=?
                   AND (? OR c.first>=? OR c.last<=?)) OR m.session IS NOT NULL)
           """
            + where,
            [
                start, end,
                sample["first"], sample["last"],
                sample["first"], sample["last"],
                sample["good"], start, end,
            ]
            + args,
        )
        ns, params = _related(q, True)
        alerts = e.val(
            "SELECT COUNT(*) FROM notes WHERE t BETWEEN ? AND ?" + ns,
            [start, end] + params,
        )
        cnt = e.rows("""
           SELECT COUNT(DISTINCT app) AS apps,
                  COUNT(CASE WHEN scope<>'Any' THEN 1 END) AS connections,
                  COUNT(DISTINCT CASE WHEN scope<>'Any' THEN remote END) AS destinations,
                  COALESCE(SUM(rx),0) AS rx,COALESCE(SUM(tx),0) AS tx
           FROM focus
           """)[0]
        if not where:
            cnt.update(rx=sample["rx"], tx=sample["tx"])
        cnt["alerts"] = alerts
        span = end - start + 1
        coverage = min(span, round(sample["duration"], 2))
        detail = min(span, round(sample["detail"], 2))
        if not lists:
            if detail >= MIN_COMPARISON * span:
                _retain_comparison(e)
            return dict(
                **cnt,
                # An unfiltered view also compares per-app socket metrics.
                # Keep those available through a physical counter outage.
                available=bool(detail or (not where and coverage)),
                start=start,
                end=end,
                coverage=coverage,
                detailedCoverage=detail,
            )
        e.db.execute("CREATE UNIQUE INDEX focus_id ON focus(id)")
        e.db.execute("CREATE INDEX focus_peer ON focus(remote)")
        result = _lists(e, q, start, end, ns, params, sample)
        result.update(
            start=start,
            end=end,
            series=_series(e, start, end, bool(where)),
            totals=cnt,
            coverage=coverage,
            detailedCoverage=detail,
            basis="sockets" if where else "interfaces",
        )
        info = (
            "Filtered totals and rates use sampled socket bytes."
            if where
            else "Totals use physical interfaces. App and peer totals use sampled sockets."
        )
        if sample["n"] > sample["good"]:
            info += " Socket detail is incomplete for this interval. Missing data contributes no bytes."
        if sample["gaps"]:
            info += " Physical counters were unavailable for part of this interval."
        info += " Bytes count at poll time. CPU and peer trends are system-wide. Process peaks may span the window."
        if q.get("remote") or q.get("scope"):
            info += " Alerts and processes are linked by app."
        result.update(changes=[], newDestinations=[], newCount=None)
        result["comparisonReady"] = compare and detail >= MIN_COMPARISON * span
        if result["comparisonReady"]:
            _compare(e, result)
        else:
            info += " App changes and new IPs need at least 90% socket coverage in both periods."
        result["provenance"] = info
        return result
    finally:
        e.db.execute("DROP TABLE IF EXISTS temp.focus")


def investigate(e, q, clock):
    floor = clock - e.retention

    def point(x):
        return max(floor, min(clock, int(x)))

    end = point(q.get("end", clock))
    start = (
        point(q["start"])
        if "start" in q
        else point(end - max(1, int(q.get("span", 3600))))
    )
    if end < start:
        raise ValueError("The end must follow the start.")
    e.flush()
    prior = start - (end - start + 1)
    try:
        if prior < floor:
            previous = dict(
                rx=0,
                tx=0,
                apps=0,
                connections=0,
                destinations=0,
                alerts=0,
                available=False,
                coverage=0,
                detailedCoverage=0,
            )
        else:
            previous = _window(e, q, prior, start - 1, False)
        # Compare socket activity even if the physical counters were missing.
        compare = previous["detailedCoverage"] >= MIN_COMPARISON * (end - start + 1)
        current = _window(e, q, start, end, True, compare)
        current["previous"] = previous
        return current
    finally:
        e.db.execute("DROP TABLE IF EXISTS temp.prior_apps")
        e.db.execute("DROP TABLE IF EXISTS temp.prior_peers")
