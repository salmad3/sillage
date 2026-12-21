"""Completed response measurements from explicitly monitored tabs.

These are encoded bytes reported by the browser. A multiplexed connection
can serve many tabs, so measured bytes never participate in socket matching.
"""

from itertools import islice
import re

import browserlink


SCHEMA = """
CREATE TABLE IF NOT EXISTS tab_requests(
    app TEXT NOT NULL, profile TEXT NOT NULL, tab TEXT NOT NULL,
    request TEXT NOT NULL, t INTEGER NOT NULL, site TEXT NOT NULL,
    host TEXT NOT NULL, rx INTEGER NOT NULL, protocol TEXT NOT NULL,
    UNIQUE(app,profile,tab,request)
);
CREATE INDEX IF NOT EXISTS tab_time ON tab_requests(t);
CREATE INDEX IF NOT EXISTS tab_scope ON tab_requests(app,profile,tab,t);
"""
CAP = 100000
LIMIT = 200
TOKEN = re.compile(r"[0-9a-f]{24}")
FIELDS = {"t", "profile", "tab", "request", "site", "host", "rx", "protocol"}


def _token(value):
    return type(value) is str and TOKEN.fullmatch(value) is not None


def _dns(host):
    return (
        type(host) is str
        and browserlink.valid_host(host)
        and not browserlink.canonical(host)
        and not re.fullmatch(r"0x[0-9a-f]*", host.rsplit(".", 1)[-1])
    )


def valid(row, now, since=0):
    """Validate the reduced wire record before adding the helper's app label."""
    return (
        type(row) is dict
        and row.keys() == FIELDS
        and type(row["t"]) is int
        and max(since, now - 8) <= row["t"] <= now
        and all(_token(row[key]) for key in ("profile", "tab", "request"))
        and _dns(row["site"])
        and _dns(row["host"])
        and type(row["rx"]) is int
        and 1 <= row["rx"] <= 1 << 40
        and row["protocol"] in ("h2", "h3", "http/1.1", "other")
    )


def observe(engine, tick, rows):
    """Use the sampler's transaction. Only a replay of the same request merges."""
    if not engine.live or not engine.browser.enabled:
        return
    batch = []
    for row in islice(rows, 2048):
        if type(row) is not dict or row.get("app") not in browserlink.APPS:
            continue
        fields = row.copy()
        del fields["app"]
        if valid(fields, tick):
            batch.append(row)
        elif type(fields.get("t")) is int and fields["t"] < tick - 8:
            engine.browser.request_gap = tick
    if batch:
        engine.db.executemany(
            """INSERT INTO tab_requests(app,profile,tab,request,t,site,host,rx,protocol)
               VALUES(:app,:profile,:tab,:request,:t,:site,:host,:rx,:protocol)
               ON CONFLICT(app,profile,tab,request) DO NOTHING""",
            batch,
        )
        prune(engine.db, tick - engine.retention)


def prune(db, cutoff):
    db.execute("DELETE FROM tab_requests WHERE t < ?", (cutoff,))
    excess = db.execute("SELECT count(*) FROM tab_requests").fetchone()[0] - CAP
    if excess > 0:
        db.execute(
            """DELETE FROM tab_requests WHERE rowid IN (
                   SELECT rowid FROM tab_requests ORDER BY t,rowid LIMIT ?
               )""",
            (excess,),
        )


def report(engine, now, q):
    """Keep each picker at its parent scope while drilling into one tab."""
    browser, profile, tab = (q.get(k, "") for k in ("browser", "profile", "tab"))
    span, end = q.get("span", 300), q.get("end", now)
    if type(browser) is not str or (browser and browser not in browserlink.APPS):
        raise ValueError("Choose a supported browser.")
    if profile != "" and (not browser or not _token(profile)):
        raise ValueError("Choose a profile in the selected browser.")
    if tab != "" and (not profile or not _token(tab)):
        raise ValueError("Choose a tab in the selected profile.")
    if (type(span) is not int or not 1 <= span <= 604800
            or type(end) is not int or not now - engine.retention <= end <= now):
        raise ValueError("Choose a time interval within retained history.")
    span = min(span, engine.retention)
    start = max(end - span, now - engine.retention)
    condition = "t BETWEEN :start AND :end"
    args = dict(start=start, end=end, browser=browser, profile=profile, tab=tab, limit=LIMIT + 1)
    if not engine.browser.enabled:
        condition += " AND 0"
    if browser:
        condition += " AND app=:browser"
    profiles = engine.rows(
        f"""SELECT app,profile,sum(rx) AS rx,count(*) AS requests,count(DISTINCT tab) AS tabs
            FROM tab_requests WHERE {condition}
            GROUP BY app,profile ORDER BY rx DESC,app,profile LIMIT :limit""",
        args,
    )
    if profile:
        condition += " AND profile=:profile"
    rows = engine.rows(
        f"""WITH ranked AS (
            SELECT app,profile,tab,sum(rx) AS rx,count(*) AS requests,min(t) AS first,max(t) AS last
            FROM tab_requests WHERE {condition} GROUP BY app,profile,tab
            ORDER BY rx DESC,last DESC,app,profile,tab LIMIT :limit
        )
        SELECT r.*, (SELECT m.site FROM tab_requests m
            WHERE m.app=r.app AND m.profile=r.profile AND m.tab=r.tab AND m.t=r.last
            ORDER BY m.rowid DESC LIMIT 1) AS site
        FROM ranked r ORDER BY rx DESC,last DESC,app,profile,tab""",
        args,
    )
    destinations = []
    if tab:
        condition += " AND tab=:tab"
        destinations = engine.rows(
            f"""SELECT host,protocol,sum(rx) AS rx,count(*) AS requests,min(t) AS first,max(t) AS last
                FROM tab_requests WHERE {condition} GROUP BY host,protocol
                ORDER BY rx DESC,last DESC,host,protocol LIMIT :limit""",
            args,
        )
    # Aggregate before limiting the lists. Tokens are scoped to their parents,
    # including when two browsers report the same local profile or tab token.
    summary, = engine.rows(
        f"""SELECT coalesce(sum(rx),0) AS rx,coalesce(sum(requests),0) AS requests,
                   coalesce(sum(tabs),0) AS tabs,count(*) AS profiles FROM (
                SELECT sum(rx) AS rx,count(*) AS requests,count(DISTINCT tab) AS tabs
                FROM tab_requests WHERE {condition} GROUP BY app,profile
            )""",
        args,
    )
    if any(group["rx"] >= 1 << 53 for group in [summary, *profiles]):
        raise ValueError("Choose a shorter interval for exact byte totals.")
    # Both limits are shared across browsers. Either can affect this period,
    # but neither proves a particular request or tab was lost.
    oldest_at_cap = engine.val(
        "SELECT t FROM tab_requests ORDER BY t DESC LIMIT 1 OFFSET ?", (CAP - 1,)
    )
    limited = engine.browser.enabled and (
        start <= engine.browser.request_gap <= end
        or (oldest_at_cap is not None and start <= oldest_at_cap)
    )
    return dict(
        browser=browser, browsers=list(browserlink.APPS), span=span, profile=profile, tab=tab,
        start=start, end=end, live=engine.live, link=engine.browser.status(), limited=limited, summary=summary,
        profiles=profiles[:LIMIT], rows=rows[:LIMIT], destinations=destinations[:LIMIT],
        truncated=any(len(items) > LIMIT for items in (profiles, rows, destinations)),
    )
