"""Generate the popup example from synthetic SQLite rows. No browser or live history."""
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import sys
from unittest.mock import patch

ROOT = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(ROOT / "scope"))
import popup_site

END = int(datetime(2026, 12, 10, 14, 30, tzinfo=timezone.utc).timestamp())
START = END - 299
TICKS = range(START, END + 1, 3)
SITE = "studio.example"
APP = "Google Chrome"
HOSTS = (
    "media.studio.example", SITE, "api.studio.example", "cdn.type.example",
    "events.example", "images.example", "objects.example",
)
ADDRESSES = tuple(f"203.0.113.{i + 5}" for i in range(len(HOSTS)))
VOLUMES = (7664301, 3081766, 1146928, 461239, 51396, 13971, 0)
SESSIONS = (8, 6, 3, 2, 1, 2, 0)
MATCHES = (49, 36, 17, 6, 5, 4, 3)
WEIGHTS = (1, 2, 3, 5, 3, 0, 1, 5, 10, 28, 11, 5, 1, 1, 3, 7, 6, 2, 1, 0, 1, 3, 14, 21, 9, 6, 2, 0, 2, 3)
GRAPH = [n * sum(VOLUMES) // sum(WEIGHTS) for n in WEIGHTS]
GRAPH[-1] += sum(VOLUMES) - sum(GRAPH)

SCHEMA = """
PRAGMA temp_store=MEMORY;
PRAGMA trusted_schema=OFF;
CREATE TABLE prefs(key TEXT PRIMARY KEY, val INTEGER);
INSERT INTO prefs VALUES('brave',1);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE readings(t INTEGER PRIMARY KEY);
CREATE TABLE detail_ticks(t INTEGER PRIMARY KEY);
CREATE TABLE connections(id TEXT PRIMARY KEY, app TEXT, scope TEXT, remote TEXT, rport INTEGER);
CREATE TABLE socket_delta(t INTEGER, session TEXT, rx INTEGER, tx INTEGER, PRIMARY KEY(t,session));
CREATE TABLE browser_events(tick INTEGER,t INTEGER,ip TEXT,port INTEGER,host TEXT,kind TEXT,source TEXT,
    app TEXT NOT NULL, PRIMARY KEY(tick,app,t,ip,port,host,kind,source));
CREATE TABLE transport_events(t INTEGER,tick INTEGER,host TEXT,port INTEGER,kind TEXT,source TEXT,
    signal TEXT,pattern TEXT,app TEXT NOT NULL);
"""


def split(total, weights):
    """Distribute whole bytes with no rounding loss."""
    denom = sum(weights)
    sent = cumulative = 0
    for weight in weights:
        cumulative += weight
        target = total * cumulative // denom
        yield target - sent
        sent = target


def timeline():
    # Assign every byte to a real three-second poll in its ten-second bin.
    # The first bin is the navigation. The remaining media fills unused space.
    active = [i for i, n in enumerate(GRAPH) if n and i]
    bins = [
        sorted(active + active[:23]),
        sorted([0] + active + active[:9]),
        [1, 2, 3, 4, 7, 8, 9, 10, 11, 13, 15, 16, 21, 22, 23, 24, 29],
        [1, 4, 9, 15, 23, 28],
        [6, 9, 15, 23, 28],
        [7, 9, 23, 28],
        [7, 15, 27],
    ]
    remaining = GRAPH.copy()
    for i in (1, 2, 3, 4, 5, 0):
        slots = bins[i]
        assert len(slots) == MATCHES[i]
        if i == 0:
            sizes = []
            for b in sorted(set(slots)):
                sizes.extend(split(remaining[b], [1] * slots.count(b)))
        elif i == 1:
            sizes = [GRAPH[0], *split(VOLUMES[i] - GRAPH[0], [WEIGHTS[b] for b in slots[1:]])]
        else:
            sizes = list(split(VOLUMES[i], [WEIGHTS[b] for b in slots]))
        assert sum(sizes) == VOLUMES[i] and min(sizes) > 0
        outgoing = split((VOLUMES[i] * 65 + 999) // 1000, sizes)
        for j, (b, size, tx) in enumerate(zip(slots, sizes, outgoing)):
            remaining[b] -= size
            polls = [t for t in TICKS if (t - START) // 10 == b]
            tick = polls[slots[:j].count(b)]
            if i == 4 and j == 0:
                tick = END - 230
            if j == len(slots) - 1:
                tick = END - 2 - 3 * i
            assert tick in polls
            yield i, tick, j, size - tx, tx
    assert not any(remaining)


def load(db):
    db.executescript(SCHEMA)
    db.executemany("INSERT INTO readings VALUES (?)", ((t,) for t in TICKS))
    db.execute("INSERT INTO detail_ticks SELECT t FROM readings")
    for i, count in enumerate(SESSIONS):
        for k in range(count or 2):
            db.execute("INSERT INTO connections VALUES(?,?,'Internet',?,443)",
                       (f"{i}-{k}", APP, ADDRESSES[i]))

    def response(i, tick, navigation=False):
        kind, source = ("navigation", "") if navigation else ("site", SITE)
        db.execute("INSERT INTO browser_events VALUES(?,?,?,443,?,?,?,?)",
                   (tick, tick, ADDRESSES[i], HOSTS[i], kind, source, APP))

    for i, tick, j, rx, tx in timeline():
        response(i, tick, i == 1 and j == 0)
        sid = f"{i}-{j * SESSIONS[i] // MATCHES[i]}"
        db.execute("INSERT INTO socket_delta VALUES(?,?,?,?)", (tick, sid, rx, tx))
    # The same address and port have two simultaneous active sessions. Their
    # bytes must not appear in either the estimate or the plotted series.
    for tick in (END - 227, END - 149, END - 20):
        response(6, tick)
        for sid in ("6-0", "6-1"):
            db.execute("INSERT INTO socket_delta VALUES(?,?,120,25)", (tick, sid))
    db.execute("""INSERT INTO transport_events VALUES(?,?,?,443,'site',?,
                  'HTTP_REDIRECT','redirect',?)""", (END - 14, END - 14, HOSTS[4], SITE, APP))
    db.commit()
    db.execute("PRAGMA query_only=ON")


def make_site():
    with closing(sqlite3.connect(":memory:")) as db:
        load(db)
        assert db.execute("SELECT COUNT(*) FROM browser_events JOIN detail_ticks ON tick=detail_ticks.t"
                          " WHERE browser_events.t=tick").fetchone()[0] == sum(MATCHES)
        assert db.execute("SELECT SUM(rx+tx) FROM socket_delta").fetchone()[0] == sum(VOLUMES) + 6 * 145
        # Production excludes non-routable addresses. In this fixture only,
        # accept exactly these seven TEST-NET-3 values and reject everything else.
        with patch.object(popup_site, "_ip", lambda ip: ip if ip in ADDRESSES else ""):
            result = popup_site.read_site(db, SITE, END, APP)

    assert result["host"] == SITE and result["enabled"] and result["checks"]
    assert result["first"] == START and result["last"] == result["sampled"] == END - 2
    assert result["series"] == GRAPH and sum(GRAPH) == result["rx"] + result["tx"] == 12419601
    assert (result["rx"], result["tx"]) == (11612324, 807277)
    assert (result["total"], result["connections"], result["sharedConnections"]) == (7, 22, 2)
    assert result["matches"] == 120 and result["navigations"] == result["signals"] == result["flags"] == 1
    rows = {row["host"]: row for row in result["rows"]}
    assert set(rows) == set(HOSTS) and not result["truncated"]
    for i, host in enumerate(HOSTS):
        row = rows[host]
        assert row["rx"] + row["tx"] == VOLUMES[i]
        assert (row["connections"], row["matches"]) == (SESSIONS[i], MATCHES[i])
        assert row["ips"] == [ADDRESSES[i]] and row["ports"] == [443]
        assert row["last"] == END - 2 - 3 * i
    assert rows["objects.example"]["sharedConnections"] == 2
    assert rows["events.example"]["events"] == [
        dict(t=END - 14, port=443, signal="HTTP_REDIRECT", pattern="redirect")
    ]
    return result


if __name__ == "__main__":
    print(json.dumps(make_site(), allow_nan=False, separators=(",", ":")))
