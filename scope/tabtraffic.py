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
CREATE TABLE IF NOT EXISTS tab_request_gaps(t INTEGER PRIMARY KEY);
CREATE INDEX IF NOT EXISTS tab_time ON tab_requests(t);
CREATE INDEX IF NOT EXISTS tab_scope ON tab_requests(app,profile,tab,t);
"""
CAP = 100000
LIMIT = 200
PAGE = 60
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
    expired = set()
    for row in islice(rows, 2048):
        if type(row) is not dict or row.get("app") not in browserlink.APPS:
            continue
        fields = row.copy()
        del fields["app"]
        if valid(fields, tick):
            batch.append(row)
        elif type(fields.get("t")) is int and tick - engine.retention <= fields["t"] < tick - 8:
            expired.add(fields["t"])
    if expired:
        engine.db.executemany("INSERT OR IGNORE INTO tab_request_gaps VALUES(?)",
                              ((t,) for t in expired))
    if batch:
        engine.db.executemany(
            """INSERT INTO tab_requests(app,profile,tab,request,t,site,host,rx,protocol)
               VALUES(:app,:profile,:tab,:request,:t,:site,:host,:rx,:protocol)
               ON CONFLICT(app,profile,tab,request) DO NOTHING""",
            batch,
        )
        prune(engine.db, tick - engine.retention)


def prune(db, cutoff):
    db.execute("DELETE FROM tab_request_gaps WHERE t < ?", (cutoff,))
    db.execute("DELETE FROM tab_requests WHERE t < ?", (cutoff,))
    excess = db.execute("SELECT count(*) FROM tab_requests").fetchone()[0] - CAP
    if excess > 0:
        db.execute(
            """DELETE FROM tab_requests WHERE rowid IN (
                   SELECT rowid FROM tab_requests ORDER BY t,rowid LIMIT ?
               )""",
            (excess,),
        )


def _limited(engine, start, end):
    # Both limits are shared across browsers. Either can affect this period,
    # but neither proves a particular request or tab was lost.
    if not engine.browser.enabled:
        return False
    oldest_at_cap = engine.val(
        "SELECT t FROM tab_requests ORDER BY t DESC LIMIT 1 OFFSET ?", (CAP - 1,)
    )
    return (
        engine.browser.has_request_gap(start, end)
        or engine.val("SELECT 1 FROM tab_request_gaps WHERE t BETWEEN ? AND ? LIMIT 1",
                      (start, end)) is not None
        or (oldest_at_cap is not None and start <= oldest_at_cap)
    )


def sample_responses(engine, start, end, browser, site, *, tab_limit, host_limit):
    """Summarize completions for one retained site pin, with sample-local labels.

    The caller supplies the graph's site, browser and inclusive time bounds.
    Window totals include all matching tabs before the display limit. Only
    those displayed need a second lookup by session in the tab_scope index.
    Reapply the site filter there because a tab may have navigated elsewhere.
    """
    missing = dict(state="unavailable", limited=False, tabs=[], rx=None, matches=None, total=None)
    if not engine.browser.enabled:
        return missing
    rows = engine.rows(
        """WITH ranked AS (
               SELECT app,profile,tab,sum(rx) AS tab_rx,count(*) AS tab_matches,max(t) AS last,
                      sum(sum(rx)) OVER () AS rx,sum(count(*)) OVER () AS matches,count(*) OVER () AS total
               FROM tab_requests
               WHERE t BETWEEN :start AND :end AND site=:site AND (:browser='' OR app=:browser)
               GROUP BY app,profile,tab
               ORDER BY tab_rx DESC,last DESC,app,profile,tab LIMIT :tab_limit
           ), hosts AS (
               SELECT r.*,q.host,sum(q.rx) AS host_rx,count(*) AS host_matches,
                      row_number() OVER (PARTITION BY r.app,r.profile,r.tab
                                         ORDER BY sum(q.rx) DESC,q.host) AS pos
               FROM ranked r JOIN tab_requests q USING(app,profile,tab)
               WHERE q.t BETWEEN :start AND :end AND q.site=:site
               GROUP BY r.app,r.profile,r.tab,q.host
           )
           SELECT * FROM hosts WHERE pos<=:host_limit+1
           ORDER BY tab_rx DESC,last DESC,app,profile,tab,pos""",
        dict(start=start, end=end, browser=browser, site=site, tab_limit=tab_limit, host_limit=host_limit),
    )
    limited = _limited(engine, start, end)
    if not rows:
        return dict(missing, state="empty", limited=limited)
    summary = rows[0]
    if summary["rx"] >= 1 << 53:
        # The desktop cannot represent these totals exactly.
        return dict(missing, limited=True)

    profiles, tabs = {}, []
    for row in rows:
        if row["pos"] == 1:
            profile = profiles.setdefault((row["app"], row["profile"]), len(profiles) + 1)
            tabs.append(dict(app=row["app"], profile=profile, tab=len(tabs) + 1, rx=row["tab_rx"],
                             matches=row["tab_matches"], hosts=[], more=False))
        if row["pos"] > host_limit:
            tabs[-1]["more"] = True
        else:
            tabs[-1]["hosts"].append(dict(name=row["host"], rx=row["host_rx"], matches=row["host_matches"]))
    return dict(state="observed", limited=limited, tabs=tabs, total=summary["total"],
                rx=summary["rx"], matches=summary["matches"])


def _page(rows, offset, key=None):
    """Follow a selected key as its rank changes, keeping only bounded pages."""
    requested, current, chosen = [], [], None
    count = 0
    for i, row in enumerate(rows):
        if i % PAGE == 0:
            current = []
        current.append(row)
        if offset <= i < offset + PAGE:
            requested.append(row)
        elif key and row["key"] == key:
            chosen = (i // PAGE * PAGE, current)
        count += 1
    if chosen:
        offset, requested = chosen
    elif not requested:
        offset, requested = max(0, count - 1) // PAGE * PAGE, current
    return count, offset, offset + PAGE < count, [dict(row) for row in requested]


def measured_sites(engine, start, end, browser, q):
    """Group completed downloads within Site traffic's retained interval.

    The page hostname comes from the measured tab, including for responses
    that have no socket sample. Never allocate a socket delta to these rows.
    """
    selection, tab_key = q.get("select"), q.get("tabKey")
    sort, desc, search = q.get("sort", "rx"), q.get("desc", True), q.get("search", "")
    offset, sub, hosts_at = (q.get(k, 0) for k in ("offset", "detailOffset", "hostOffset"))
    if (type(browser) is not str or (browser and browser not in browserlink.APPS)
            or type(start) is not int or type(end) is not int or not 0 <= start <= end < 1 << 53
            or end - start > min(604800, engine.retention)
            or sort not in ("rx", "name", "matches", "peers", "last", "tabs")
            or type(desc) is not bool or type(search) is not str or len(search) > 300
            or any(type(n) is not int or not 0 <= n <= CAP for n in (offset, sub, hosts_at))
            or (selection is not None and (type(selection) is not str
                or not selection.startswith("site:") or not _dns(selection[5:])))):
        raise ValueError("Choose a valid measured site, period and sort order.")
    if tab_key is not None and tab_key != "":
        parts = tab_key.split(":") if type(tab_key) is str and len(tab_key) <= 100 else []
        if len(parts) != 3 or parts[0] not in browserlink.APPS or not all(map(_token, parts[1:])):
            raise ValueError("Choose a tab in a measured profile.")

    condition = "t BETWEEN :start AND :end"
    if not engine.browser.enabled:
        condition += " AND 0"
    if browser:
        condition += " AND app=:browser"
    args = dict(start=start, end=end, browser=browser, term=search.lower().strip())
    # Count a session within its browser and profile, even when two copies
    # of the extension happen to report the same local labels.
    tab_id = "app || ':' || profile || ':' || tab"
    summary, = engine.rows(
        f"""SELECT coalesce(sum(rx),0) AS rx,count(*) AS requests,
                   count(DISTINCT {tab_id}) AS tabs,count(DISTINCT site) AS sites,
                   count(DISTINCT app || ':' || profile) AS profiles,
                   count(DISTINCT host) AS destinations
            FROM tab_requests WHERE {condition}""", args,
    )
    if summary["rx"] >= 1 << 53:
        raise ValueError("Choose a shorter interval for exact byte totals.")
    metrics = "sum(rx) AS rx,count(*) AS matches,count(DISTINCT host) AS peers,min(t) AS first,max(t) AS last"
    sites = engine.db.execute(
        f"""SELECT site AS name,'site:' || site AS key,{metrics},count(DISTINCT {tab_id}) AS tabs
            FROM tab_requests WHERE {condition} AND instr(site,:term)>0
            GROUP BY site ORDER BY {sort} {'DESC' if desc else 'ASC'},name""", args,
    )
    filtered, offset, more, rows = _page(sites, offset, selection)
    selected = next((r for r in rows if selection is None or r["key"] == selection), None)
    tabs, hosts, selected_tab = [], [], None
    if selected:
        condition += " AND site=:site"
        args["site"] = selected["name"]
        tabs = engine.db.execute(
            f"""SELECT app,profile,tab,{tab_id} AS key,{metrics}
                FROM tab_requests WHERE {condition} GROUP BY app,profile,tab
                ORDER BY rx DESC,last DESC,app,profile,tab""", args,
        )
    tab_count, sub, tab_more, details = _page(tabs, sub, tab_key)
    if tab_key:
        selected_tab = next((r for r in details if r["key"] == tab_key), None)
    # An expired selection must never fall back to all tabs.
    if selected and (not tab_key or selected_tab):
        if selected_tab:
            condition += " AND app=:app AND profile=:profile AND tab=:tab"
            args.update(selected_tab)
        hosts = engine.db.execute(
            f"""SELECT host AS name,sum(rx) AS rx,count(*) AS matches,
                       sum(CASE WHEN protocol='h3' THEN rx ELSE 0 END) AS h3Rx,
                       count(CASE WHEN protocol='h3' THEN 1 END) AS h3Requests
                FROM tab_requests WHERE {condition} GROUP BY host ORDER BY rx DESC,name""", args,
        )
    host_count, hosts_at, host_more, destinations = _page(hosts, hosts_at)
    return dict(
        summary=summary, total=summary["sites"], filtered=filtered, offset=offset, hasMore=more,
        rows=rows, selected=selected, detailTotal=tab_count, detailOffset=sub, detailHasMore=tab_more,
        details=details, selectedTab=selected_tab, hosts=destinations, hostOffset=hosts_at,
        hostTotal=host_count, hostHasMore=host_more, limited=_limited(engine, start, end),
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
    limited = _limited(engine, start, end)
    return dict(
        browser=browser, browsers=list(browserlink.APPS), span=span, profile=profile, tab=tab,
        start=start, end=end, live=engine.live, link=engine.browser.status(), limited=limited, summary=summary,
        profiles=profiles[:LIMIT], rows=rows[:LIMIT], destinations=destinations[:LIMIT],
        truncated=any(len(items) > LIMIT for items in (profiles, rows, destinations)),
    )
