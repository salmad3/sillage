"""Synthetic history for disposable desktop copies. No data from the user's profile."""

from contextlib import closing
from pathlib import Path

WEEK = 7 * 86400
COHORT = 6 * 86400
LIMITS = dict(tasks=100000, connections=500000)
APP = "Fixture churn"
PER_POLL = 8


def seed(workbench, host, folder):
    """Populate a new database before the app opens it and builds its counters."""
    folder = Path(folder)
    # The Windows opener can migrate old schemas as soon as it connects.
    if any(folder.glob("*.sqlite*")):
        raise AssertionError("Populated sampling needs a fresh database")
    _, connection = host.open_history(folder)
    with closing(connection) as db, db:
        if db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
            raise AssertionError("Populated sampling needs a fresh database")
        db.executescript("PRAGMA cache_size=-32768; BEGIN;" + workbench.SCHEMA + workbench.insights.SCHEMA)
        _fill(db, workbench.now())


def _fill(db, now):
    # Older releases generated unrelated keys, so evicting adjacent timestamps
    # can dirty widely separated primary-key pages. Use a fixed permutation
    # with the version nibble from the first 16 hex digits of a v4 UUID.
    # Keep both cohorts a day inside retention to isolate size-based eviction.
    series = """
        WITH RECURSIVE seq(n) AS (
            VALUES(0) UNION ALL SELECT n+1 FROM seq WHERE n+1 < :rows
        ), records AS (
            SELECT n, printf('%08x%04x4%03x', ((n+:offset)*2654435761)&4294967295,
                              ((n+:offset)*44491)&65535, ((n+:offset)*697)&4095) AS k,
                   :start + (n * :ticks / :rows) * 3 AS t FROM seq
        )
    """
    params = dict(start=now - COHORT, ticks=COHORT // 3)
    db.execute("""
        WITH RECURSIVE seq(t) AS (
            VALUES(?) UNION ALL SELECT t+3 FROM seq WHERE t+3 < ?
        ) INSERT INTO readings SELECT t,3,1024,512,0,0,0 FROM seq
    """, (now - WEEK, now))
    db.execute(series + """
        INSERT INTO tasks SELECT k,t,t,'Fixture','worker',n,1,0,0 FROM records
    """, dict(params, rows=LIMITS["tasks"], offset=0))
    db.execute(series + """
        INSERT INTO connections
        SELECT k,t,t,'Fixture','worker',n/5,'TCP','192.0.2.1',50000+n%10000,
               '198.51.100.'||(1+n%254),443,'fixture','CLOSED','Public',100,25,NULL
        FROM records
    """, dict(params, rows=LIMITS["connections"], offset=LIMITS["tasks"]))
    db.execute("INSERT INTO socket_delta SELECT last,id,rx,tx FROM connections")
    db.execute("INSERT INTO detail_ticks SELECT t FROM readings WHERE t>=:start", params)


def churn(engine, t):
    # Write completed, zero-byte sessions inside the real ingestion transaction.
    # Only the native collector can supply the test socket's bytes and coverage.
    engine.write_tasks((next(engine._ids), t, t, APP, "worker", i, 1, 0, 0)
                       for i in range(PER_POLL))
    engine.write_flows((next(engine._ids), t, t, APP, "worker", i, "TCP", "192.0.2.1",
                        50000 + i, "198.51.100.1", 443, "fixture", "CLOSED", "Public", 0, 0, None)
                       for i in range(PER_POLL))


def baseline(db):
    # Allow for up to ten minutes of expiration during setup, load and drain.
    if db.execute("SELECT count(*) FROM readings").fetchone()[0] < (WEEK - 600) // 3:
        raise AssertionError("Missing seven-day history")
    oldest = {}
    for table, limit in LIMITS.items():
        if db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] != limit:
            raise AssertionError(f"{table} is not at its row limit")
        # Verify the upgrade even if this runner's disk can absorb random writes.
        groups = db.execute(f"""SELECT count(DISTINCT substr(id,1,12)) FROM
                                (SELECT id FROM {table} ORDER BY last,rowid LIMIT 256)""").fetchone()[0]
        if groups > 2:
            raise AssertionError(f"Oldest {table} keys are still scattered")
        oldest[table] = db.execute(f"SELECT min(last) FROM {table}").fetchone()[0]
    return oldest


def verify(db, before, start, end):
    after = baseline(db)
    bounds = (int(start), int(end))
    ticks = db.execute("SELECT t FROM readings WHERE t BETWEEN ? AND ? ORDER BY t", bounds).fetchall()
    for table in LIMITS:
        if not end - WEEK < before[table] < after[table] < start:
            raise AssertionError(f"Expected size-based eviction in {table}")
        churned = db.execute(f"""SELECT last AS t FROM {table} WHERE app=? AND last BETWEEN ? AND ?
                                  GROUP BY last HAVING count(*)=? ORDER BY last""",
                             (APP, *bounds, PER_POLL)).fetchall()
        if not ticks or churned != ticks:
            raise AssertionError(f"Missing per-poll churn in {table}")
    for table in ("socket_delta", "detail_ticks"):
        oldest = db.execute(f"SELECT min(t) FROM {table}").fetchone()[0]
        if oldest is None or not before["connections"] < oldest < start:
            raise AssertionError(f"Expected socket eviction to prune {table}")
