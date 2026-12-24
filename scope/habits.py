"""Remember which networks each app contacts, one row per app, network and day.

The detailed history lasts at most a week, which is too short to know what is
normal. This record is far smaller and holds no addresses, ports, sites or
process details. It is kept only while history is set to seven days.
"""

import datetime
import ipaddress
import re

import companies
from addresses import classify

KEEP = 90  # Days
MAX_ROWS = 200_000
MAX_VERSIONS = 5_000
LOCAL = companies.LOCAL
_WEEK = 604800
_LONGEST = 15  # Seconds between samples. A longer gap was not monitored.
_QUARTER = 900  # Every time zone starts its day on a quarter of an hour.
# Windows tells same-name programs apart with a mark that changes each session.
_MARK = re.compile(r" · [0-9a-f]{8}$")
_UNOWNED = "Unverified PID "  # Windows shows this when a program could not be identified.
_NEARBY = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
# Providers, VPNs and proxies share these. A device there can be anywhere.
_SHARED = tuple(map(ipaddress.ip_network, ("100.64.0.0/10", "198.18.0.0/15")))

SCHEMA = """
CREATE TABLE IF NOT EXISTS habits(day INTEGER NOT NULL, app TEXT NOT NULL, place TEXT NOT NULL, name TEXT NOT NULL,
  first INTEGER NOT NULL, last INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL,
  PRIMARY KEY(day,app,place)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS habit_days(day INTEGER PRIMARY KEY, seconds REAL NOT NULL, exact INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS habit_versions(app TEXT NOT NULL, product TEXT NOT NULL, version TEXT NOT NULL,
  first INTEGER NOT NULL, last INTEGER NOT NULL, PRIMARY KEY(app,product,version)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS habit_services(app TEXT PRIMARY KEY, service INTEGER NOT NULL) WITHOUT ROWID;
"""
TABLES = ("habits", "habit_days", "habit_versions", "habit_services")
_ADD = """INSERT INTO habits VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(day,app,place) DO UPDATE SET
  name=excluded.name, first=MIN(first,excluded.first), last=MAX(last,excluded.last),
  rx=rx+excluded.rx, tx=tx+excluded.tx"""
# A day is exact while every byte was counted as it moved.
_WATCH = """INSERT INTO habit_days VALUES(?,?,?) ON CONFLICT(day) DO UPDATE SET
  seconds=seconds+excluded.seconds, exact=MIN(exact,excluded.exact)"""
# One other program with this name is enough to treat it as an app from then on.
_SERVICE = """INSERT INTO habit_services VALUES(?,?) ON CONFLICT(app) DO UPDATE SET
  service=0 WHERE service AND NOT excluded.service"""


def kept(retention):
    return retention >= _WEEK


def day_of(t):
    """Return the local calendar day as a number that can be subtracted."""
    return datetime.datetime.fromtimestamp(t).date().toordinal()


def _midnight(day):
    return int(datetime.datetime.fromordinal(day).timestamp())


def app_name(app):
    return _MARK.sub("", app)


def place(address):
    """Return the network an address belongs to, or None if it is no destination."""
    scope = classify(address)
    if scope == "Internet":
        return companies.lookup(address)
    if scope != "Private":
        return LOCAL if scope == "Link-local" else None
    found = ipaddress.ip_address(address.split("%")[0].strip("[]"))
    found = getattr(found, "ipv4_mapped", None) or found
    if any(found in network for network in _NEARBY):
        return LOCAL
    return companies.UNLISTED if any(found in network for network in _SHARED) else None


def _named(app):
    """Tell whether this is the name of an app.

    Without a verified process, it can be a number that no app will have again.
    macOS puts a cut-off name in brackets while a process is closing.
    """
    return not (app.startswith(_UNOWNED) or app == "<defunct>" or (app.startswith("(") and app.endswith(")")))


def _used(flow):
    # An idle or half-open socket is not contact.
    return (flow.get("started", 0) > 0 and _named(flow["app"])
            and (flow["drx"] or flow["dtx"] or flow["state"] in ("ESTABLISHED", "CONNECTED")))


def observe(db, t, elapsed, flows):
    """Add one sample. The caller holds the transaction."""
    day, totals = day_of(t), {}
    for flow in flows:
        found = _used(flow) and place(flow["remote"])
        if found:
            key = app_name(flow["app"]), found
            rx, tx = totals.get(key, (0, 0))
            totals[key] = rx + flow["drx"], tx + flow["dtx"]
    db.executemany(_ADD, [(day, app, found.key, found.name, t, t, rx, tx)
                          for (app, found), (rx, tx) in totals.items()])
    if 0 < elapsed <= _LONGEST:
        db.execute(_WATCH, (day, elapsed, 1))


def observe_version(db, started, app, product, version):
    """Note the version a process of this app was started with."""
    db.execute("""INSERT INTO habit_versions VALUES(?,?,?,?,?) ON CONFLICT(app,product,version) DO UPDATE SET
                  first=MIN(first,excluded.first), last=MAX(last,excluded.last)""",
               (app_name(app), product, version, started, started))


def observe_services(db, processes, flows):
    """Note which connected apps are part of the operating system."""
    online = {flow["app"] for flow in flows if _used(flow)}
    db.executemany(_SERVICE, [(app_name(process["app"]), int(process["system"])) for process in processes
                              if process.get("system") is not None and process["app"] in online])


def seed(db):
    """Start from the detailed history, so the first day is not a blank one.

    A saved session has one total for its whole life. How much moved on each
    day is unknown, so these days say who was contacted and never how much.
    """
    if db.execute("SELECT 1 FROM habit_days LIMIT 1").fetchone():
        return
    places = {}
    for address, app, first, last in db.execute("""SELECT remote,app,MIN(first),MAX(last) FROM connections
            WHERE (rx>0 OR tx>0 OR state IN ('ESTABLISHED','CONNECTED')) AND app IN (SELECT app FROM tasks)
            GROUP BY remote,app,first/?,last/?""", (_QUARTER, _QUARTER)).fetchall():
        if address not in places:
            places[address] = place(address)
        if places[address] and _named(app):
            _seed_session(db, app_name(app), places[address], first, last)
    # Old connections can be dropped before old readings. Such a day is unknown.
    begins = db.execute("SELECT MIN(day) FROM habits").fetchone()[0]
    for quarter, seconds in db.execute("""SELECT t/?,SUM(elapsed) FROM readings
            WHERE elapsed>0 AND elapsed<=? GROUP BY 1""", (_QUARTER, _LONGEST)).fetchall():
        day = day_of(quarter * _QUARTER)
        if begins and day >= begins:
            db.execute(_WATCH, (day, seconds, 0))


def _seed_session(db, app, found, first, last):
    begin, end = day_of(first), day_of(last)
    for day in range(begin, end + 1):
        since, until = max(first, _midnight(day)), min(last, _midnight(day + 1) - 1)
        db.execute(_ADD, (day, app, found.key, found.name, since, until, 0, 0))


def prune(db, t, retention):
    """Drop old days, or everything once the history setting is shorter."""
    if not kept(retention):
        return erase(db)
    oldest = day_of(t) - KEEP
    db.execute("DELETE FROM habits WHERE day<?", (oldest,))
    db.execute("DELETE FROM habit_days WHERE day<?", (oldest,))
    # Drop whole days, so the remaining ones stay complete.
    while db.execute("SELECT COUNT(*) FROM habits").fetchone()[0] > MAX_ROWS:
        db.execute("DELETE FROM habits WHERE day=(SELECT MIN(day) FROM habits)")
        db.execute("DELETE FROM habit_days WHERE day<(SELECT MIN(day) FROM habits)")
    db.execute("DELETE FROM habit_versions WHERE last<?", (t - KEEP * 86400,))
    db.execute("""DELETE FROM habit_versions WHERE (app,product,version) NOT IN
                  (SELECT app,product,version FROM habit_versions ORDER BY last DESC LIMIT ?)""", (MAX_VERSIONS,))
    db.execute("DELETE FROM habit_services WHERE app NOT IN (SELECT app FROM habits)")


def erase(db):
    for table in TABLES:
        db.execute("DELETE FROM " + table)
