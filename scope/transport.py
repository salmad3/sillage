"""Passive browser observations. No connection, certificate or content probes.

The opt-in companion reports a hostname, an error or protocol transition,
and the available browser initiator. Clock proximity and shared hostnames
are correlations only. Generic review notes never copy browsing metadata.
"""

import json
import re
from itertools import islice

import browserlink

SCHEMA = """
CREATE TABLE IF NOT EXISTS transport_events(
    id INTEGER PRIMARY KEY, t INTEGER NOT NULL, tick INTEGER NOT NULL,
    host TEXT NOT NULL, port INTEGER NOT NULL, kind TEXT NOT NULL,
    source TEXT NOT NULL, signal TEXT NOT NULL, category TEXT NOT NULL,
    pattern TEXT NOT NULL DEFAULT '', window INTEGER NOT NULL,
    note INTEGER, noteTime INTEGER, app TEXT NOT NULL,
    UNIQUE(app,t,host,port,kind,source,signal)
);
CREATE INDEX IF NOT EXISTS transport_time ON transport_events(t);
CREATE INDEX IF NOT EXISTS transport_host ON transport_events(app,category,host,t);
CREATE INDEX IF NOT EXISTS transport_note ON transport_events(note,noteTime);
"""
CAP = 20000
PAGE = 60
DEFAULTS = {
    "enabled": True,
    "alerts": True,
    "cert": True,
    "tls": True,
    "redirect": True,
    "http": False,
    "repeat": 3,
    "hosts": 3,
    "window": 300,
}
LIMITS = {"repeat": [2, 20], "hosts": [2, 20], "window": [30, 1800]}
SIGNALS = {
    "ERR_CERT_COMMON_NAME_INVALID": "cert",
    "ERR_CERT_DATE_INVALID": "cert",
    "ERR_CERT_AUTHORITY_INVALID": "cert",
    "ERR_CERT_CONTAINS_ERRORS": "cert",
    "ERR_CERT_NO_REVOCATION_MECHANISM": "cert",
    "ERR_CERT_UNABLE_TO_CHECK_REVOCATION": "cert",
    "ERR_CERT_REVOKED": "cert",
    "ERR_CERT_INVALID": "cert",
    "ERR_CERT_WEAK_SIGNATURE_ALGORITHM": "cert",
    "ERR_CERT_WEAK_KEY": "cert",
    "ERR_CERT_NAME_CONSTRAINT_VIOLATION": "cert",
    "ERR_CERT_VALIDITY_TOO_LONG": "cert",
    "ERR_CERT_KNOWN_INTERCEPTION_BLOCKED": "cert",
    "ERR_SSL_PROTOCOL_ERROR": "tls",
    "ERR_SSL_VERSION_OR_CIPHER_MISMATCH": "tls",
    "ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN": "tls",
    "HTTP_REDIRECT": "redirect",
    "HTTP_RESPONSE": "http",
}
_DIRECT = {
    "ERR_CERT_KNOWN_INTERCEPTION_BLOCKED": "interception",
    "ERR_CERT_REVOKED": "revoked",
    "ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN": "pin",
    "HTTP_REDIRECT": "redirect",
}
# Priority order within a poll. Separate cooldowns allow a severe error
# through even after an unrelated redirect has already raised a note.
_ALERTS = {
    "interception": (
        "Known interception certificate blocked",
        "The browser reported a certificate associated with interception. Keep the warning in place.",
        600,
    ),
    "revoked": (
        "Revoked certificate",
        "The browser rejected a certificate reported as revoked. Keep the warning in place.",
        600,
    ),
    "pin": (
        "Certificate pin mismatch",
        "The browser reported a certificate chain that did not match an expected key. Keep the warning in place.",
        600,
    ),
    "cluster": (
        "Certificate errors on several hosts",
        "Certificate errors reached at least {hosts} distinct hostnames within {window} seconds. Subdomains count separately.",
        600,
    ),
    "fallback": (
        "HTTP response after a secure connection failed",
        "The browser saw an HTTP response on the same hostname within {window} seconds. The requests may be unrelated.",
        600,
    ),
    "repeat": (
        "Repeated secure connection errors",
        "The browser saw the same type of failure on one hostname in at least {repeat} different seconds over a {window}-second window.",
        1800,
    ),
    "redirect": (
        "HTTPS redirect requested HTTP",
        "An HTTPS response pointed to an HTTP address. The browser may have blocked or upgraded the next request.",
        1800,
    ),
}


def _host(value):
    return (
        type(value) is str
        and browserlink.valid_host(value)
        and not browserlink.canonical(value)
    )


def valid(row, now, since=0):
    """Strictly bound fields, allowlisted signals and browser timestamps."""
    if type(row) is not dict or row.keys() != {
        "host",
        "port",
        "kind",
        "source",
        "signal",
        "t",
    }:
        return False
    t, port, kind, src, signal = (
        row[k] for k in ("t", "port", "kind", "source", "signal")
    )
    if (
        type(t) is not int
        or not max(since, now - 8) <= t <= now
        or type(port) is not int
        or not 1 <= port <= 65535
        or type(signal) is not str
        or signal not in SIGNALS
        or not _host(row["host"])
        or type(kind) is not str
        or type(src) is not str
    ):
        return False
    return bool(
        (kind == "site" and _host(src))
        or (
            kind == "extension"
            and re.fullmatch("[a-p]{32}", src)
            and src != browserlink.EXT
        )
        or (kind in ("navigation", "unknown") and not src)
    )


def _options(base, changes):
    if type(changes) is not dict or changes.keys() - DEFAULTS.keys():
        raise ValueError("Choose a supported transport setting.")
    out = base.copy()
    for key, value in changes.items():
        if key in LIMITS:
            low, high = LIMITS[key]
            if type(value) is not int or not low <= value <= high:
                raise ValueError(
                    f"Choose a whole number from {low} to {high} for {key}."
                )
        elif type(value) is not bool:
            raise ValueError("Turn each transport check on or off.")
        out[key] = value
    return out


def settings(engine):
    raw = engine.val("SELECT value FROM settings WHERE key='transport'")
    if raw is None:
        return DEFAULTS.copy()
    try:
        return _options(DEFAULTS, json.loads(raw))
    except (ValueError, TypeError, RecursionError):
        # Do not silently expand collection if a saved preference is damaged.
        return dict(DEFAULTS, enabled=False)


def configure(engine, q):
    previous = settings(engine)
    if type(q.get("reset", False)) is not bool:
        raise ValueError("Use true or false to reset transport settings.")
    updated = _options(DEFAULTS if q.get("reset") else previous, q.get("settings", {}))
    if updated != previous:
        with engine.db:
            engine.db.execute(
                "INSERT OR REPLACE INTO settings VALUES('transport',?)",
                (json.dumps(updated, separators=(",", ":")),),
            )
        # Existing evidence stays available. Do not admit a queued event
        # from an earlier consent state under the new policy.
        engine.browser.signals.clear()
    return {"settings": updated, "defaults": DEFAULTS.copy(), "limits": LIMITS}


def _pattern(engine, row, cfg, clusters, repeats):
    direct = _DIRECT.get(row["signal"])
    if direct:
        return direct
    app, host, t, category = row["app"], row["host"], row["t"], SIGNALS[row["signal"]]
    start = t - cfg["window"]
    if category == "http":
        # A shared hostname does not prove an automatic fallback, and two
        # events rounded to the same second have no reliable ordering.
        if engine.val(
            """SELECT 1 FROM transport_events WHERE app=? AND host=? AND t>? AND t<?
               AND ((category='cert' AND ?) OR (category='tls' AND ?)) LIMIT 1""",
            (app, host, start, t, cfg["cert"], cfg["tls"]),
        ):
            return "fallback"
        return ""
    if category == "cert":
        key = app, t
        if key not in clusters:
            clusters[key] = engine.val(
                """SELECT COUNT(*) FROM (SELECT DISTINCT host FROM transport_events
                   WHERE app=? AND t>? AND t<=? AND category='cert' ORDER BY t DESC LIMIT ?)""",
                (app, start, t, cfg["hosts"]),
            )
        if clusters[key] >= cfg["hosts"]:
            return "cluster"
    key = app, category, host, t
    if key not in repeats:
        repeats[key] = engine.val(
            """SELECT COUNT(*) FROM (SELECT DISTINCT t FROM transport_events
               WHERE app=? AND category=? AND host=? AND t>? AND t<=? LIMIT ?)""",
            (app, category, host, start, t, cfg["repeat"]),
        )
    return "repeat" if repeats[key] >= cfg["repeat"] else ""


def _notify(engine, tick, app, candidates, cfg):
    if engine.val(
        "SELECT 1 FROM notes WHERE kind='transport' AND app=? AND t=? LIMIT 1",
        (app, tick),
    ):
        return
    for pattern, (title, body, cool) in _ALERTS.items():
        if pattern not in candidates:
            continue
        if engine.val(
            """SELECT 1 FROM notes WHERE kind='transport' AND app=? AND title=?
               AND t BETWEEN ? AND ? LIMIT 1""",
            (app, title, tick - cool, tick),
        ):
            continue
        note = engine.db.execute(
            """INSERT INTO notes(t,kind,app,title,body,level)
               VALUES(?,'transport',?,?,?,'Review')""",
            (tick, app, title, body.format(**cfg)),
        ).lastrowid
        engine.db.execute(
            "UPDATE transport_events SET note=?,noteTime=? WHERE id=?",
            (note, tick, candidates[pattern]),
        )
        break


def observe(engine, tick, raw_rows):
    """Insert a bounded batch inside the sampler's existing transaction."""
    if not engine.live or not engine.browser.enabled:
        return 0
    cfg = settings(engine)
    if not cfg["enabled"]:
        return 0
    batch = []
    for row in islice(raw_rows, 2048):
        # Only the receiver supplies app. Keep the extension wire schema
        # closed and never guess a browser when attribution is missing.
        if type(row) is not dict:
            continue
        fields = row.copy()
        app = fields.pop("app", None)
        if type(app) is not str or app not in browserlink.APPS:
            continue
        if valid(fields, tick) and cfg[SIGNALS[fields["signal"]]]:
            batch.append(row)
    if not batch:
        return 0
    batch.sort(key=lambda r: r["t"])
    added = []
    db = engine.db
    db.execute("SAVEPOINT transport_batch")
    try:
        for row in batch:
            cur = db.execute(
                """INSERT OR IGNORE INTO transport_events(
                       t,tick,host,port,kind,source,signal,category,window,app
                   ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (
                    row["t"],
                    tick,
                    row["host"],
                    row["port"],
                    row["kind"],
                    row["source"],
                    row["signal"],
                    SIGNALS[row["signal"]],
                    cfg["window"],
                    row["app"],
                ),
            )
            if cur.rowcount:
                added.append((cur.lastrowid, row))
        clusters, repeats, candidates = {}, {}, {}
        for ident, row in added:
            pattern = _pattern(engine, row, cfg, clusters, repeats)
            if pattern:
                db.execute(
                    "UPDATE transport_events SET pattern=? WHERE id=?", (pattern, ident)
                )
                candidates.setdefault(row["app"], {})[pattern] = ident
        if cfg["alerts"]:
            for app, alerts in candidates.items():
                _notify(engine, tick, app, alerts, cfg)
        if added:
            cleanup(engine, tick - min(604800, engine.retention))
    except BaseException:
        db.execute("ROLLBACK TO transport_batch")
        raise
    finally:
        db.execute("RELEASE transport_batch")
    return len(added)


def cleanup(engine, cutoff):
    db = engine.db
    db.execute("DELETE FROM transport_events WHERE t<?", (cutoff,))
    if engine.val("SELECT COUNT(*) FROM transport_events") > CAP:
        # Drop the entire boundary second, so no partly retained group is
        # mistaken for a complete set of simultaneous observations.
        db.execute(
            """DELETE FROM transport_events WHERE t<=(
               SELECT t FROM transport_events ORDER BY t DESC LIMIT 1 OFFSET ?)""",
            (CAP,),
        )


def erase(engine):
    """Invoked in the companion-disable and clear-history transactions."""
    engine.browser.signals.clear()
    engine.db.execute("DELETE FROM transport_events")
    engine.db.execute("DELETE FROM notes WHERE kind='transport'")


_SELECT = """
SELECT e.app,e.t,e.host,e.port,e.kind,e.source,e.signal,e.category,e.pattern,e.window,
       n.id AS note,n.t AS noteTime
FROM transport_events e LEFT JOIN notes n ON n.id=e.note AND n.t=e.noteTime
    AND n.kind='transport' AND n.app=e.app
"""


def report(engine, now, q):
    span = q.get("span", min(604800, engine.retention))
    offset = q.get("offset", 0)
    selected = q.get("filter", "all")
    search = q.get("search", "")
    app = q.get("browser", "")
    if (
        type(span) is not int
        or span < 1
        or type(offset) is not int
        or not 0 <= offset <= CAP
        or selected not in ("all", "cert", "tls", "redirect", "http", "flagged")
        or not isinstance(search, str)
        or type(app) is not str
        or (app and app not in browserlink.APPS)
    ):
        raise ValueError("Choose a valid transport history range and filter.")
    span = min(604800, engine.retention, span)
    condition = " WHERE e.t BETWEEN ? AND ? AND e.tick<=? AND ?"
    args = [now - span, now, now, engine.browser.enabled]
    if app:
        condition += " AND e.app=?"
        args.append(app)
    counts = {"cert": 0, "tls": 0, "redirect": 0, "http": 0, "flagged": 0}
    for category, count, flagged in engine.db.execute(
        "SELECT category,COUNT(*),SUM(pattern!='') FROM transport_events e"
        + condition
        + " GROUP BY category",
        args,
    ):
        counts[category] = count
        counts["flagged"] += flagged
    total = sum(counts.values()) - counts["flagged"]
    if selected == "flagged":
        condition += " AND e.pattern!=''"
    elif selected != "all":
        condition += " AND e.category=?"
        args.append(selected)
    if search.strip():
        term = search.strip().lower()[:253]
        fields = ("host", "source", "signal", "kind", "pattern", "port")
        condition += (
            " AND (" + " OR ".join(f"instr(lower(e.{f}),?)>0" for f in fields) + ")"
        )
        args.extend([term] * len(fields))
    filtered = engine.val("SELECT COUNT(*) FROM transport_events e" + condition, args)
    rows = engine.rows(
        _SELECT + condition + " ORDER BY e.t DESC,e.id DESC LIMIT ? OFFSET ?",
        args + [PAGE, offset],
    )
    return dict(
        configure(engine, {}),
        now=now,
        browser=engine.browser.status(),
        browsers=list(browserlink.APPS),
        selectedBrowser=app,
        live=engine.live,
        span=span,
        rows=rows,
        offset=offset,
        counts=counts,
        total=total,
        filteredTotal=filtered,
        hasMore=offset + len(rows) < filtered,
    )


def evidence(engine, note, now):
    """Return only same-host or same-category support for a saved alert."""
    app = note["app"]
    if app not in browserlink.APPS:
        return None
    end = note["t"]
    floor = now - min(604800, engine.retention)
    empty = {"rows": [], "pattern": "", "total": 0, "window": 0, "truncated": False}
    if not engine.browser.enabled or not floor <= end <= now:
        return empty
    anchor = None
    pattern, window = "", 60
    if note["kind"] == "transport":
        anchor = engine.db.execute(
            """SELECT * FROM transport_events WHERE app=? AND note=? AND noteTime=?
               AND t BETWEEN ? AND ?""",
            (app, note["id"], end, floor, end),
        ).fetchone()
        if not anchor:
            return empty
        pattern, window, end = anchor["pattern"], anchor["window"], anchor["t"]
    condition = " WHERE e.app=? AND e.t>? AND e.t<=? AND e.tick<=?"
    args = [app, max(floor - 1, end - window), end, note["t"]]
    if anchor:
        if pattern == "cluster":
            condition += " AND e.category='cert'"
        elif pattern == "repeat":
            condition += " AND e.host=? AND e.category=?"
            args.extend([anchor["host"], anchor["category"]])
        elif pattern == "fallback":
            condition += (
                " AND (e.id=? OR (e.host=? AND e.category IN ('cert','tls') AND e.t<?))"
            )
            args.extend([anchor["id"], anchor["host"], end])
        else:
            condition += " AND e.id=?"
            args.append(anchor["id"])
    total = engine.val("SELECT COUNT(*) FROM transport_events e" + condition, args)
    order = " ORDER BY (e.id=?) DESC,"
    order_args = [anchor["id"] if anchor else 0]
    if total > PAGE and pattern in ("cluster", "repeat"):
        # A single noisy origin can otherwise push the distinct hosts or
        # seconds that explain a pattern outside the bounded evidence list.
        column = "host" if pattern == "cluster" else "t"
        order += (
            " (e.id IN (SELECT MAX(e.id) FROM transport_events e"
            + condition
            + " GROUP BY e."
            + column
            + ")) DESC,"
        )
        order_args.extend(args)
    rows = engine.rows(
        _SELECT + condition + order + " e.t DESC,e.id DESC LIMIT ?",
        args + order_args + [PAGE],
    )
    return {
        "rows": rows,
        "pattern": pattern,
        "window": window,
        "total": total,
        "truncated": total > len(rows) or end - window + 1 < floor,
    }
