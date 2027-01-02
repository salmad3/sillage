"""Sillage local engine. Private dashboard pipe and optional local browser receiver."""

import collections
import json
import queue
import secrets
import sqlite3
import sys
import threading
import time
import zlib
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import insights
import alert_snapshots
import snapshot_evidence
import triage
import browserlink
import changes
import habits
import tabtraffic
import transport
import traffic
import investigations
import investigator
import agent_access
import check
import pathmap
import platforms
import pending
import poll_codec
import protection
import provider
import run_compare
import runs
import versions
from addresses import classify

PERIOD = 3
WRITE_BATCH = 8
# Live catch-up can reuse dirty pages across several staging batches.
MAX_CATCH_UP_POLLS = 48
MAX_CATCH_UP_BYTES = 2 * 1024 * 1024
# Five minutes at normal cadence. Only the first waiting poll stays unpacked.
MAX_PENDING_POLLS = 100
MAX_PENDING_BYTES = 16 * 1024 * 1024
WEEK = 604800
# Close events record connections that a poll never sees. On a busy computer
# these outnumber the polled ones, so the limit leaves room for both.
MAX_CONNECTIONS = 500000
MAX_TASKS = 100000
COUNTED_TABLES = ("connections", "tasks", "activity", "readings", "notes",
                  "socket_delta", "browser_events", "tab_requests")
LATE_CLOSE = 15  # Seconds in which a close event can still finish a session


def now():
    return int(time.time())


def bound(x, low, high):
    return max(low, min(int(x), high))


def keyflow(f):
    return tuple(
        f.get(k, "")
        for k in (
            "app",
            "name",
            "pid",
            "proto",
            "local",
            "lport",
            "remote",
            "rport",
            "interface",
            "family",
            "id",
        )
    )


def keyproc(p):
    return (p["pid"], p.get("lifetime", p.get("started", 0)), p["name"])


def _physical_rates(rx, tx, elapsed):
    """Round a single poll to whole bytes per second before choosing display units."""
    seconds = max(0.1, elapsed)
    return round(rx / seconds), round(tx / seconds)


def _poll_rates(point):
    if point["coverage"]:
        point["down"], point["up"] = _physical_rates(point["rx"], point["tx"], point["coverage"])
    else:
        point["down"] = point["up"] = None
    return point


def graph_point(sample):
    """Copy just the Monitor tracks before ingestion mutates the poll."""
    sources = sample.get("sources", {})
    links = [i for i in sample.get("interfaces", []) if i["kind"] == "physical"]
    elapsed = sample["elapsed"]
    measured = not sources.get("gap") and 0 < elapsed <= 15
    rates = measured and links and sources.get("interfaces", True) and sources.get("physicalRates")
    peers = None
    if measured and sources.get("networkRates") and sources.get("network", True) and sources.get("processes", True):
        peers = sum(not f.get("closed") and f["state"] != "LISTEN" and classify(f["remote"]) != "Any"
                    for f in sample["flows"])
    return _poll_rates(dict(t=int(sample["ts"]), coverage=elapsed if rates else 0,
                            rx=sum(i["drx"] for i in links) if rates else 0,
                            tx=sum(i["dtx"] for i in links) if rates else 0,
                            cpu=sample["system"].get("cpu"), peers=peers))


@dataclass
class Poll:
    epoch: int
    payload: object
    error: object
    ready: bool

    def read(self):
        if isinstance(self.payload, bytes):
            return json.loads(zlib.decompress(self.payload))
        return self.payload


class PollQueue:
    """Single producer and writer, protected by the engine's poll condition."""

    def __init__(self):
        self._items = collections.deque()
        self.clear()

    def __len__(self):
        return len(self._items)

    def clear(self):
        self._items.clear()
        self._bytes = 0
        self._lost = False
        self._borrowed = 0

    def ready(self):
        return bool(self._items) and self._items[0].ready

    def waiting(self):
        return [item for item in self._items if not item.ready][:WRITE_BATCH]

    def append(self, epoch, reading, error, packed=None, *, stage=False):
        # One unusually large poll can still use the unpacked slot.
        if packed is not None and len(packed) > MAX_PENDING_BYTES:
            lost = self._lost or len(self) > self._borrowed
            self.clear()
            self._lost = lost
            packed = None
        size = len(packed) if packed is not None else 0
        while len(self) >= MAX_PENDING_POLLS or self._bytes + size > MAX_PENDING_BYTES:
            self.popleft()
            if self._borrowed:
                # This reading is already in the writer's transaction.
                self._borrowed -= 1
            else:
                self._lost = True
        self._items.append(Poll(epoch, packed if packed is not None else reading, error, not stage))
        self._bytes += size

    def following(self, epoch, remaining):
        if self._lost or self._borrowed >= len(self):
            return None
        item = self._items[self._borrowed]
        if not item.ready or item.epoch != epoch or item.error is not None:
            return None
        if remaining is None:
            return self.popleft()[1]
        # Keep any extension inside the queue's count and byte limits until
        # COMMIT. A blocked writer still has at most WRITE_BATCH polls outside
        # the queue, which is the extra space reserved in the recovery journal.
        if not isinstance(item.payload, bytes) or len(item.payload) > remaining:
            return None
        self._borrowed += 1
        return item.payload

    def finish(self, committed):
        if committed:
            for _ in range(self._borrowed):
                self.popleft()
        self._borrowed = 0

    def popleft(self):
        item = self._items.popleft()
        epoch, payload, error = item.epoch, item.payload, item.error
        if isinstance(payload, bytes):
            self._bytes -= len(payload)
        lost = self._lost
        if error is None:
            self._lost = False
        return epoch, payload, error, lost


def getapp(name):
    return dict(
        app=name,
        cpu=0,
        rss=0,
        processes=0,
        rx=0,
        tx=0,
        down=0,
        up=0,
        connections=0,
        listeners=0,
        pid=0,
        pids=[],
        public=0,
    )


def aggregate(sample):
    elapsed = max(0.1, float(sample["elapsed"]))
    socket_elapsed = max(0.1, float(sample.get("socketElapsed", elapsed)))
    apps = {}
    for p in sample["processes"]:
        a = apps.setdefault(p["app"], getapp(p["app"]))
        a["processes"] += 1
        a["cpu"] += p["cpu"]
        a["rss"] += p["rss"]
        a["pids"].append(p["pid"])
        if not a["pid"] or p["name"] == p["app"]:
            a["pid"] = p["pid"]
    for f in sample["flows"]:
        a = apps.setdefault(f["app"], getapp(f["app"]))
        if not a["pid"]:
            a["pid"] = f["pid"]
        f["scope"] = classify(f["remote"])
        f["listen"] = f["state"] == "LISTEN"
        f["peer"] = f["scope"] != "Any" and not f["listen"]
        f["up"] = round(f["dtx"] / socket_elapsed)
        f["down"] = round(f["drx"] / socket_elapsed)
        if "measured" in f:
            a["measured"] = a.get("measured", False) or f["measured"]
            if f["peer"] and not f["measured"]:
                a["partial"] = True
        if f["listen"]:
            a["listeners"] += 1
        # A closed socket adds its last bytes but is no longer a connection.
        if f["peer"] and not f.get("closed"):
            a["connections"] += 1
            a["public"] += f["scope"] == "Internet"
        for k in ("rx", "tx", "down", "up"):
            a[k] += f[k]
    for a in apps.values():
        a["cpu"] = round(a["cpu"], 1)
    for i in sample["interfaces"]:
        i["down"] = round(i["drx"] / elapsed)
        i["isUp"] = bool(i.get("isUp", i.get("up", True)))
        i["up"] = round(i["dtx"] / elapsed)
    return apps


SCHEMA = """
CREATE TABLE IF NOT EXISTS readings(t INTEGER PRIMARY KEY,elapsed REAL,rx INTEGER,tx INTEGER,cpu REAL,ram INTEGER,peers INTEGER);
CREATE TABLE IF NOT EXISTS connections(id TEXT PRIMARY KEY,first INTEGER,last INTEGER,app TEXT,name TEXT,pid INTEGER,proto TEXT,local TEXT,lport INTEGER,remote TEXT,rport INTEGER,interface TEXT,state TEXT,scope TEXT,rx INTEGER,tx INTEGER,rtt REAL);
CREATE INDEX IF NOT EXISTS clast ON connections(last);
CREATE INDEX IF NOT EXISTS cfirst ON connections(first);
CREATE INDEX IF NOT EXISTS capp ON connections(app,last);
CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY,first INTEGER,last INTEGER,app TEXT,name TEXT,pid INTEGER,ppid INTEGER,cpu REAL,rss INTEGER);
CREATE INDEX IF NOT EXISTS tlast ON tasks(last);
CREATE INDEX IF NOT EXISTS tfirst ON tasks(first);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY,t INTEGER,kind TEXT,app TEXT,title TEXT,body TEXT,level TEXT,reviewed INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ntime ON notes(t);
CREATE INDEX IF NOT EXISTS nkey ON notes(kind,app,t);
CREATE TABLE IF NOT EXISTS activity(t INTEGER NOT NULL, app TEXT NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL, PRIMARY KEY(t,app));
CREATE INDEX IF NOT EXISTS a_time ON activity(app,t);
CREATE TABLE IF NOT EXISTS prefs(key TEXT PRIMARY KEY,val INTEGER);
"""


def _history_ids(db):
    # A burst of random primary keys dirties a different index page per insert.
    # Keep the existing 16 hex digits and pick an unused range under the single
    # writer lock. These are local join keys, never access credentials.
    while True:
        prefix = secrets.token_hex(6)
        bounds = (prefix + "0000", prefix + "ffff")
        if any(db.execute(f"SELECT 1 FROM {table} WHERE id BETWEEN ? AND ? LIMIT 1",
                          bounds).fetchone() for table in ("connections", "tasks")):
            continue
        for i in range(65536):
            yield f"{prefix}{i:04x}"


def _cluster_history_keys(db):
    """Group legacy join keys by eviction order before any live or replayed poll."""
    # An old UUID per row can make a single poll copy hundreds of index
    # pages into the rollback journal. Check two bounded windows so a few
    # remaining old IDs don't trigger a rewrite of an otherwise grouped table.
    def scattered(table, offset):
        return db.execute(f"""
            SELECT count(DISTINCT substr(id,1,12)) FROM
                (SELECT id FROM {table} ORDER BY last,rowid LIMIT 256 OFFSET ?)
            WHERE length(id)=16 AND substr(id,13,1)='4'
        """, (offset,)).fetchone()[0] > 128

    tables = [table for table in ("connections", "tasks")
              if scattered(table, 0) and scattered(table, 4096)]
    if not tables:
        return
    with db:
        db.execute("BEGIN IMMEDIATE")
        for table in tables:
            # A detached delta must never acquire a new owner. Reserve a
            # disjoint range even when its former connection has expired.
            while True:
                prefix = secrets.token_hex(4)
                bounds = (prefix + "00000000", prefix + "ffffffff")
                if any(db.execute(f"SELECT 1 FROM {name} WHERE id BETWEEN ? AND ? LIMIT 1",
                                  bounds).fetchone() for name in ("connections", "tasks")):
                    continue
                if table != "connections" or not db.execute(
                    "SELECT 1 FROM socket_delta WHERE session BETWEEN ? AND ? LIMIT 1", bounds
                ).fetchone():
                    break
            db.execute("CREATE TEMP TABLE rekey(old TEXT PRIMARY KEY, fresh TEXT NOT NULL) WITHOUT ROWID")
            db.execute(f"""INSERT INTO rekey
                SELECT id, ? || printf('%08x',row_number() OVER (ORDER BY last,rowid))
                FROM {table} WHERE id IS NOT NULL""", (prefix,))
            db.execute(f"UPDATE {table} SET id=(SELECT fresh FROM rekey WHERE old=id) WHERE id IS NOT NULL")
            if table == "connections":
                db.execute("""UPDATE socket_delta SET session=(SELECT fresh FROM rekey WHERE old=session)
                              WHERE session IN (SELECT old FROM rekey)""")
            db.execute("DROP TABLE temp.rekey")


def _size_trigger(db, table, event, delta):
    db.execute(f"""CREATE TEMP TRIGGER count_{table}_{event} AFTER {event} ON main.{table}
                   BEGIN UPDATE history_sizes SET n=n{delta} WHERE name='{table}'; END""")


def _track_history_sizes(db):
    # Initialize once per writer. TEMP lives in memory but participates in
    # the same rollback as the rows, including a failed catch-up transaction.
    with db:
        db.execute("CREATE TEMP TABLE history_sizes(name TEXT PRIMARY KEY, n INTEGER NOT NULL) WITHOUT ROWID")
        for table in COUNTED_TABLES:
            db.execute(f"INSERT INTO history_sizes SELECT ?, count(*) FROM main.{table}", (table,))
            _size_trigger(db, table, "INSERT", "+1")
            _size_trigger(db, table, "DELETE", "-1")


@contextmanager
def _clearing_history(db):
    # Preserve SQLite's bulk delete. Start the transaction before changing
    # triggers so a failed Clear restores both the counters and the triggers.
    with db:
        db.execute("UPDATE temp.history_sizes SET n=0")
        for table in COUNTED_TABLES:
            db.execute(f"DROP TRIGGER temp.count_{table}_DELETE")
        yield
        for table in COUNTED_TABLES:
            _size_trigger(db, table, "DELETE", "-1")


class Engine:
    def __init__(self, folder, *, host=None, collector_factory=None):
        self.host = platforms.native() if host is None else host
        self._collector_factory = collector_factory
        self.collector = None
        self.base = Path(folder)
        self.lock = threading.RLock()
        self.history_path, self.db = self.host.open_history(self.base)
        self.db.row_factory = sqlite3.Row
        self._batch = None
        self.db.executescript(
            "PRAGMA secure_delete=ON; PRAGMA journal_mode=DELETE; PRAGMA temp_store=MEMORY;"
            # Keep ordinary maintenance writes in cache until commit. A spill
            # takes the exclusive SQLite lock while the transaction is still busy.
            "PRAGMA cache_size=-32768; PRAGMA synchronous=NORMAL; BEGIN;"
            + SCHEMA
            + alert_snapshots.SCHEMA
            + insights.SCHEMA
            + habits.SCHEMA
            + provider.SCHEMA
            + "COMMIT;"
        )
        browserlink.initialize_schema(self.db)
        retention = self.val("SELECT val FROM prefs WHERE key='retention'")
        self.retention = retention if retention in (3600, 86400, WEEK) else WEEK
        self.snapshots = alert_snapshots.Store(self)
        self.thresholds = insights.load_setting(
            self, "rules", insights.DEFAULTS, insights.validate_rules
        )
        self.preferences = insights.load_setting(
            self, "preferences", insights.EMPTY_PREFS, insights.validate_prefs
        )
        self.identity_slots = threading.BoundedSemaphore(2)
        self.runs = runs.Store(self.base)
        self.survey = pathmap.Survey(self.host.routes)
        self.check = check.Check(self.host.routes, self.survey, lambda: self.current)
        self.scanner = protection.Scanner(self.base)
        self.live = True
        self._polls = threading.Condition()
        self._pending = PollQueue()
        self._journal = pending.Journal(self.history_path)
        self._stager = None
        self._version_worker = None
        self._acknowledged = set()
        self._journal_error = ""
        self._pending_floor = 0
        self._recovering = False
        # Include the poll already taken by the writer.
        self._graph = collections.deque(maxlen=MAX_PENDING_POLLS + 1)
        self._stops = 0
        self.done = threading.Event()
        self.tick = 0
        self.epoch = 0
        self.graphs = investigations.Graphs()
        self.investigator = investigator.Desk()
        self.saved_evidence = snapshot_evidence.Views(self)
        self.agents = agent_access.Access(self, lambda: now())
        self.start = now()
        self.error = ""
        self.reset()
        self.browser = self.host.browser(self.base)
        self.browser.enabled = self.val("SELECT val FROM prefs WHERE key='brave'") == 1
        self.provider = provider.Recorder(self, lambda: now())
        try:
            _track_history_sizes(self.db)
            self.clean(self.start)
            try:
                _cluster_history_keys(self.db)
            except sqlite3.OperationalError as exc:
                # Recovery takes priority over this optional optimization.
                if self.db.in_transaction or str(exc) not in ("database is locked", "database or disk is full"):
                    raise
                self.error = "History optimization deferred until the next launch."
            self._recover()
            if habits.kept(self.retention):
                with self.db:
                    habits.seed(self.db)
            if collector_factory is not None:
                self.collector = collector_factory()
            self.browser.start()
            self.provider.start()
        except BaseException:
            self._pause()
            self._journal.close()
            self.db.close()
            raise

    def rows(self, q, args=()):
        return [dict(r) for r in self.db.execute(q, args)]

    def val(self, q, args=()):
        row = self.db.execute(q, args).fetchone()
        return row[0] if row else None

    def history_size(self, table):
        return self.val("SELECT n FROM temp.history_sizes WHERE name=?", (table,))

    def reset(self):
        self._ids = _history_ids(self.db)
        self.saved_evidence.clear()
        self.agents.disable(clear=True)
        self.versions = versions.Reader(self.host.app_version)  # Running apps are noted again.
        self.graphs.clear()
        self.investigator.clear()
        self.check.clear()
        self.survey.clear()  # After sleep the computer can be on another network.
        self.coverage_cache = ()
        self.current = None
        self.apps = {}
        self.opened = {}
        self.departed = {}  # Recent sessions that a late close event can finish
        self.tasks = {}
        self.task_conflicts = {}
        self.foreign_closes = {}
        self.first = True
        self.last_write = 0
        self.last_prune = 0
        self.high = {}
        self.baselines = {}
        self.health = insights.SessionHealth()
        self.targets = collections.defaultdict(dict)
        self.listeners = set()
        self.observed = set()
        self.previous = None
        self.network_ready = False
        self.physical_ready = False
        self.flushed_tick = -1
        classify.cache_clear()

    def _expire_memory(self, cutoff):
        if self.current is not None and self.current["ts"] < cutoff:
            self.reset()
            return
        # A long-running connection may straddle the retention cutoff.
        # Preserve its latest observation but never keep its old byte totals.
        # Restart process peaks from the most recent measured values.
        by_pid = {keyproc(p): p for p in (self.current or {}).get("processes", [])}
        live_flows = {keyflow(f): f for f in (self.current or {}).get("flows", [])}
        for records in (self.opened, self.tasks):
            for k, record in list(records.items()):
                if record[2] < cutoff:
                    del records[k]
                elif record[1] < cutoff:
                    record[1] = record[2]
                    if records is self.opened:
                        record[14] = record[15] = 0
                        if k in live_flows:
                            live_flows[k].update(since=record[1], seenRx=0, seenTx=0)
                    else:
                        current = by_pid.get(k, {})
                        record[7] = current.get("cpu", 0)
                        record[8] = current.get("rss", 0)
        self.high = {k: max(v, cutoff) for k, v in self.high.items()}

    def _trim_excess(self, table, col, limit):
        excess = self.history_size(table) - limit
        if excess <= 0:
            return False
        # Walk only the oldest excess rows, breaking ties in index order.
        order = "t,app" if table == "activity" else col + ",rowid"
        self.db.execute(
            f"DELETE FROM {table} WHERE rowid IN "
            f"(SELECT rowid FROM {table} ORDER BY {order} LIMIT ?)",
            (excess,),
        )
        return True

    def clean(self, t):
        cutoff = t - self.retention
        self.graphs.prune(cutoff)
        self.investigator.prune(now(), self.retention)
        self.browser.save_request_gaps(self.db, cutoff)
        self._expire_memory(cutoff)
        classify.cache_clear()
        cutoff_detail = cutoff
        with self.db:
            for table, col, limit in [
                ("connections", "last", MAX_CONNECTIONS),
                ("tasks", "last", MAX_TASKS),
                ("activity", "t", 250000),
                ("readings", "t", 210000),
                ("notes", "t", 10000),
            ]:
                self.db.execute(
                    "DELETE FROM " + table + " WHERE " + col + " < ?", (cutoff,)
                )
                # Closed sessions spanning the cutoff retain only their last
                # in-window observation. Earlier totals cannot be apportioned.
                if table == "connections":
                    self.db.execute(
                        "UPDATE connections SET first=last,rx=0,tx=0 WHERE first<?",
                        (cutoff,),
                    )
                elif table == "tasks":
                    self.db.execute(
                        "UPDATE tasks SET first=last,cpu=0,rss=0 WHERE first<?",
                        (cutoff,),
                    )
                if self._trim_excess(table, col, limit):
                    if table == "connections":
                        # Never claim complete detail after associated endpoint
                        # identities have been evicted by the session cap.
                        cutoff_detail = (
                            self.val("SELECT MIN(last) FROM connections") + 1
                        )
                    elif table == "notes":
                        # The delete trigger can remove a snapshot before its
                        # deadline. Invalidate any in-flight desktop reply.
                        self.snapshots.revision += 1
                    elif table == "readings":
                        self.coverage_cache = ()
            self.snapshots.prune(t, self.retention)
            insights.prune(self, cutoff_detail)
            self.browser.prune(self.db, cutoff, count=self.history_size)
            tabtraffic.prune(self, cutoff)
            transport.cleanup(self,cutoff)
            habits.prune(self.db, t, self.retention)
            provider.prune(self.db, t, self.retention)
        self.last_prune = t
        self.saved_evidence.prune(now())

    def alert(self, t, kind, app, title, body, level="Review", cool=3600):
        if not self.thresholds.get(kind, {}).get("enabled", True):
            return
        if self.db.execute(
            "SELECT 1 FROM notes WHERE kind=? AND app=? AND t BETWEEN ? AND ? LIMIT 1",
            (kind, app, t - cool, t),
        ).fetchone():
            return
        self.db.execute(
            "INSERT INTO notes(t,kind,app,title,body,level) VALUES(?,?,?,?,?,?)",
            (t, kind, app, title, body, level),
        )

    def rules(self, t, apps, flows, network_ok=True, rates_ok=True):
        limits = self.thresholds
        burst = limits["burst"]
        public_up = collections.Counter()
        exposed = set()
        connected = set()
        for f in flows if network_ok else ():
            name = f["app"]
            if f["listen"] and classify(f["local"]) != "Loopback" and f["lport"]:
                k = (name, f["proto"], f["lport"])
                exposed.add(k)
                if self.network_ready and k not in self.listeners:
                    self.alert(
                        t,
                        "listen",
                        name,
                        "New listening port",
                        f"{f['proto']} port {f['lport']} opened on {f['local']}. A firewall may still limit access.",
                        cool=600,
                    )
            if f["scope"] == "Internet":
                public_up[name] += f["up"]
                # A retained idle socket or TIME_WAIT row is not fresh
                # contact. Count transfers and transitions into a connected
                # state, without treating a pending SYN as a completed link.
                established = f["state"] in ("ESTABLISHED", "CONNECTED")
                transfer = f["drx"] or f["dtx"]
                if established or transfer:
                    connected.add(name)
                if transfer:
                    self.targets[name][f["remote"]] = t
                elif established and self.network_ready and f.get("started", 1):
                    prior = self.opened.get(keyflow(f))
                    if prior is None or prior[12] not in ("ESTABLISHED", "CONNECTED"):
                        self.targets[name][f["remote"]] = t
        for name in connected - self.observed:
            if (
                self.network_ready
                and not self.db.execute(
                    """SELECT 1 FROM connections WHERE app=? AND scope='Internet'
                    AND last BETWEEN ? AND ? AND
                    (state IN ('ESTABLISHED','CONNECTED') OR rx>0 OR tx>0) LIMIT 1""",
                    (name, t - self.retention, t),
                ).fetchone()
            ):
                self.alert(
                    t,
                    "first",
                    name,
                    "New app online",
                    "First public IP connection observed for this app in retained history.",
                    "Info",
                    86400,
                )
        # Losing sight of sockets is not evidence that they closed.
        # Re-establish a clean baseline after a failed poll.
        self.network_ready = network_ok
        self.listeners = exposed
        self.observed = connected
        if not network_ok:
            self.targets.clear()
        for name, dests in list(self.targets.items()):
            self.targets[name] = {a: s for a, s in dests.items() if s > t - 60}
            n = len(self.targets[name])
            if not n:
                del self.targets[name]
            elif n >= limits["spread"]["threshold"] and t - self.start >= 60:
                self.alert(
                    t,
                    "spread",
                    name,
                    "Many public addresses",
                    f"{n} distinct public IPs observed in the last minute. Browsers and sync apps can do this normally.",
                    cool=1800,
                )
        # Compare public-IP uploads with the same app's recent baseline.
        # Exclude the current burst. Keep only this session in memory.
        if not network_ok or not rates_ok:
            self.baselines.clear()
        self.baselines = {
            name: samples for name, samples in self.baselines.items() if name in apps
        }
        sustained = set()
        for name, a in apps.items():
            if network_ok and rates_ok and (name in public_up or name in self.baselines):
                samples = self.baselines.setdefault(name, collections.deque(maxlen=106))
                rate = public_up[name]
                while samples and samples[0][0] < t - 300:
                    samples.popleft()
                if rate >= 1024**2 and samples and t - samples[0][0] >= 180:
                    past = [x for when, x in samples if when < t - 15]
                    if len(past) >= 45:
                        baseline = sum(past) / len(past)
                        if burst["enabled"] and rate >= burst["threshold"] * baseline:
                            k = ("burst", name)
                            sustained.add(k)
                            if t - self.high.setdefault(k, t) >= burst["seconds"]:
                                self.alert(
                                    t,
                                    "burst",
                                    name,
                                    "Unusual upload for this app",
                                    f"Public-IP uploads reached {rate / 1024**2:.1f} MiB/s. Recent average {baseline / 1024:.1f} KiB/s. Elevated for at least {burst['seconds']} seconds.",
                                    cool=1800,
                                )
                samples.append((t, rate))
            checks = (
                (
                    "cpu",
                    a["cpu"],
                    "Sustained CPU use",
                    f"{a['cpu']:.0f}% of one core",
                    "%",
                ),
                (
                    "ram",
                    a["rss"] / 1024**3,
                    "High resident memory",
                    f"{a['rss'] / 1024**3:.1f} GiB across {a['processes']} processes",
                    " GiB",
                ),
                (
                    "upload",
                    a["up"] / 1024**2 if network_ok and rates_ok else 0,
                    "Sustained outgoing traffic",
                    f"{a['up'] / 1024**2:.1f} MiB/s",
                    " MiB/s",
                ),
            )
            for kind, value, title, reading, units in checks:
                cfg = limits[kind]
                delay = cfg["seconds"]
                if cfg["enabled"] and value >= cfg["threshold"]:
                    detail = f"{reading} now. At least {cfg['threshold']:g}{units} for {delay} seconds."
                    if kind == "ram":
                        detail += " Shared pages may overlap."
                    if kind == "upload":
                        detail += " Includes local sockets."
                    k = (kind, name)
                    sustained.add(k)
                    if t - self.high.setdefault(k, t) >= delay:
                        self.alert(t, kind, name, title, detail, cool=1800)
        self.high = {k: v for k, v in self.high.items() if k in sustained}

    def ingest(self, s):
        try:
            self._ingest(s)
        except Exception:
            # A failed SQLite transaction rolls back disk changes, not the
            # in-memory counters and alert timers. Do not let a later flush
            # reintroduce data from the failed poll.
            self.reset()
            self.start = now()
            raise

    @contextmanager
    def _sample_transaction(self):
        # The receiver cannot replay drained requests. A later write in this
        # poll (or the commit itself) can still roll back their saved rows.
        if self._batch is not None:
            yield self._batch
            return
        try:
            self.browser.save_request_gaps(self.db, now() - self.retention)
        except sqlite3.Error:
            self.browser.error = "Could not save tab measurement gaps."
        completions = set()
        try:
            with self.db:
                yield completions
        except Exception:
            self.browser.mark_request_gaps(completions)
            raise

    def _write_boundary(self, statement):
        # A writer can block BEGIN and a reader can block COMMIT. Retry the
        # boundary while the transaction is intact, never the byte increments.
        while True:
            try:
                self.db.execute(statement)
                return
            except sqlite3.OperationalError as exc:
                if str(exc) != "database is locked" or self._stops or self.done.wait(.1):
                    raise

    def _ingest(self, s):
        if self._batch is not None and not self.db.in_transaction:
            self._write_boundary("BEGIN IMMEDIATE")
        t = int(s["ts"])
        sources = s.setdefault("sources", {})
        if self.previous == t or self.val("SELECT 1 FROM readings WHERE t=?", (t,)):
            # A rapid relaunch can hit the same whole-second key. Replacing
            # that tick would silently erase its socket deltas but keep its
            # app-minute totals. Preserve the completed reading.
            if self.previous is not None and self.previous > t:
                self.flush()
                self.reset()
                self.start = t
            return
        if self.coverage_cache and t < self.coverage_cache[1]:
            self.coverage_cache = ()
        gap = sources.get("gap") or s["elapsed"] > 15 or (
            self.previous is not None and (t - self.previous > 15 or t < self.previous)
        )
        if gap:
            self.flush()
            self.reset()
            self.start = t
            s["elapsed"] = 0.0
        elif self.previous is not None and t - self.previous > PERIOD + 1:
            # The rate may still be measurable, but a missed poll cannot
            # count toward any rule requiring *sustained* observations.
            self.high.clear()
        s.setdefault("interfaces", [])
        s.setdefault("warnings", [])
        network_ok = sources.get(
            "network",
            not any("socket sample unavailable" in w.lower() for w in s["warnings"]),
        )
        process_ok = sources.get("processes", True)
        physical = [i for i in s["interfaces"] if i["kind"] == "physical"]
        has_physical = bool(physical) and sources.get("interfaces", True)
        # Live collectors report delta availability independently of current
        # source presence. A recovered cumulative counter needs two polls.
        socket_rates = (
            network_ok and process_ok and s["elapsed"] > 0
            and sources.get("networkRates", True)
            and (self.first or self.network_ready)
        )
        physical_rates = (
            has_physical and s["elapsed"] > 0
            and sources.get("physicalRates", True)
            and (self.first or self.physical_ready)
        )
        baseline = self.first and not self._recovering
        if baseline and self.collector is not None:
            physical_rates = socket_rates = False
        sources.update(networkRates=socket_rates, physicalRates=physical_rates)
        self.physical_ready = has_physical
        if baseline or not socket_rates:
            if "retrans" in sources:
                sources["retrans"] = False
            for row in s["flows"]:
                row["drx"] = row["dtx"] = 0
                if "dretrans" in row:
                    row["dretrans"] = None if "retrans" in sources else 0
        if baseline or not physical_rates:
            for row in s["interfaces"]:
                if baseline or row["kind"] == "physical":
                    row["drx"] = row["dtx"] = 0
        apps = aggregate(s)
        rx = sum(i["drx"] for i in physical)
        tx = sum(i["dtx"] for i in physical)
        if not physical:
            s["warnings"].append("No physical network interface counters available.")
        s["down"], s["up"] = _physical_rates(rx, tx, s["elapsed"])
        s["peers"] = sum(f["peer"] and not f.get("closed") for f in s["flows"])
        s["listeners"] = sum(f["listen"] for f in s["flows"])
        s["online"] = sum(bool(a["connections"]) for a in apps.values())
        self.health.update(s, apps, physical)
        sysinfo = s["system"]
        with self._sample_transaction() as completions:
            last_note = self.val("SELECT MAX(id) FROM notes") or 0
            previous_listeners = self.listeners
            self.rules(t, apps, s["flows"], network_ok and process_ok, socket_rates)
            # Sparse minute totals let a time filter split a long-lived socket.
            totals = {}
            for f in s["flows"]:
                if f["drx"] or f["dtx"]:
                    v = totals.setdefault(f["app"], [0, 0])
                    v[0] += f["drx"]
                    v[1] += f["dtx"]
            self.db.executemany(
                "INSERT INTO activity VALUES(?,?,?,?) ON CONFLICT(t,app) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx",
                [(t - t % 60, name, rx0, tx0) for name, (rx0, tx0) in totals.items()],
            )
            self.db.execute(
                "INSERT INTO readings VALUES(?,?,?,?,?,?,?)",
                (
                    t,
                    max(0.0, s["elapsed"]),
                    rx,
                    tx,
                    sysinfo.get("cpu", 0),
                    sysinfo.get("usedRam", 0),
                    s["peers"],
                ),
            )
            sessions = []
            fresh = {} if network_ok and process_ok else self.opened.copy()
            write = []
            flush = t - self.last_write >= 15
            for f in s["flows"]:
                k = keyflow(f)
                old = self.opened.get(k)
                if old is None and f.get("closed"):
                    old = self.departed.get(k)
                if not network_ok or not process_ok:
                    f["since"] = old[1] if old else t
                    f["seenRx"], f["seenTx"] = old[14:16] if old else (0, 0)
                    continue
                if old is None:
                    old = [
                        next(self._ids),
                        t,
                        t,
                        f["app"],
                        f["name"],
                        f["pid"],
                        f["proto"],
                        f["local"],
                        f["lport"],
                        f["remote"],
                        f["rport"],
                        f["interface"],
                        f["state"],
                        f["scope"],
                        0,
                        0,
                        0,
                    ]
                elif old[1] < t - self.retention:
                    old[1] = t
                    old[14] = old[15] = 0
                old[2] = t
                old[12] = f["state"]
                old[14] += f["drx"]
                old[15] += f["dtx"]
                old[16] = f.get("rtt", 0)
                f["since"] = old[1]
                f["seenRx"], f["seenTx"] = old[14:16]
                sessions.append(old)
                fresh[k] = old
                # Persist transfers in the same commit as the poll receipt,
                # including a socket that goes idle before the end of a batch.
                if flush or old[1] == t or (self._batch is not None and (f["drx"] or f["dtx"])):
                    write.append(old)
            write.extend(v for k, v in self.opened.items() if k not in fresh)
            self.write_flows(write)
            insights.record(self, t, s["flows"], sessions, socket_rates, physical_rates)
            if network_ok and process_ok and habits.kept(self.retention):
                habits.observe(self.db, t, s["elapsed"], s["flows"])
                habits.observe_services(self.db, s["processes"], s["flows"])
            if self.browser.enabled and not self._recovering:
                # A completed request can be measured even if the sampler missed
                # its socket. Never feed these counts into socket estimates.
                if self.browser.requests:
                    requests = self.browser.drain_requests(t)
                    completions.update(row["t"] for row in requests)
                    try:
                        tabtraffic.observe(self, t, requests)
                    except (ValueError, sqlite3.Error):
                        self.browser.mark_request_gaps(completions)
                        self.browser.error = "A tab measurement was skipped."
                try:
                    self.browser.record(self.db, t, s["flows"], socket_rates, s["elapsed"])
                    if self.browser.signals:
                        transport.observe(self,t,self.browser.drain_signals(t))
                except (OSError, ValueError, sqlite3.Error):
                    self.browser.error = "A browser sample was skipped."
            self.departed = {k: v for k, v in {**self.departed, **self.opened}.items()
                             if k not in fresh and v[2] >= t - LATE_CLOSE}
            self.opened = fresh
            tasks = {} if process_ok else self.tasks.copy()
            writes = []
            for p in s["processes"]:
                k = keyproc(p)
                prev = self.tasks.get(k)
                if prev is None:
                    prev = [
                        next(self._ids),
                        t,
                        t,
                        p["app"],
                        p["name"],
                        p["pid"],
                        p["ppid"],
                        0,
                        0,
                    ]
                elif prev[1] < t - self.retention:
                    prev[1] = t
                    prev[7] = prev[8] = 0
                prev[2] = t
                prev[7] = max(p["cpu"], prev[7])
                prev[8] = max(p["rss"], prev[8])
                tasks[k] = prev
                if prev[1] == t or (flush and t // 60 != self.last_write // 60):
                    writes.append(prev)
            writes.extend(v for k, v in self.tasks.items() if k not in tasks)
            self.write_tasks(writes)
            self.tasks = tasks
            self._check_socket_owners(s, t)
            self.snapshots.record(self, s, t, last_note, previous_listeners)
            if flush:
                self.last_write = t
        self.current = s
        self.apps = apps
        self.previous = t
        self.tick += 1
        # The collector can finish after a desktop read with a newer clock.
        # Authorizations follow wall time, never a delayed sample timestamp.
        wall = now()
        self.saved_evidence.prune(wall)
        self.agents.tick(wall)
        self.first = False
        if self._batch is None and t - self.last_prune >= 60:
            self.clean(t)

    def write_flows(self, data):
        self.db.executemany(
            "INSERT INTO connections VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET first=excluded.first,last=excluded.last,state=excluded.state,rx=excluded.rx,tx=excluded.tx,rtt=excluded.rtt",
            data,
        )

    def write_tasks(self, data):
        self.db.executemany(
            "INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET first=excluded.first,last=excluded.last,cpu=excluded.cpu,rss=excluded.rss",
            data,
        )

    def flush(self):
        if self._batch is None:
            self.browser.save_request_gaps(self.db, now() - self.retention)
        if self.flushed_tick == self.tick:
            return
        self._expire_memory(now() - self.retention)
        with self.db if self._batch is None else nullcontext():
            self.write_flows(self.opened.values())
            self.write_tasks(self.tasks.values())
        self.flushed_tick = self.tick

    def _background_cleanup(self):
        # A failed maintenance write must not terminate the worker. Keep
        # last_prune unchanged so the next pass retries the retention policy.
        t = now()
        if t - self.last_prune >= 60:
            try:
                self.clean(t)
            except (sqlite3.Error, OSError):
                self.error = "Local history unavailable. Retrying cleanup."

    def note_versions(self, epoch):
        """Allow one file lookup batch at a time, without queueing old processes."""
        with self.lock:
            if (self.done.is_set() or not self.live or epoch != self.epoch or not self.current
                    or not habits.kept(self.retention)
                    or (self._version_worker and self._version_worker.is_alive())):
                return
            waiting = self.versions.pending(self.current)
            if waiting:
                self._version_worker = threading.Thread(
                    target=self._read_versions, args=(epoch, self.versions, waiting), daemon=True
                )
                self._version_worker.start()

    def _read_versions(self, epoch, reader, waiting):
        # Disk access can outlive the recording or a retention change. A reset
        # replaces the reader even if the user restores the original policy.
        def active():
            return (not self.done.is_set() and not self._stops and self.live
                    and epoch == self.epoch and reader is self.versions and habits.kept(self.retention))

        def processes():
            for process in waiting:
                with self.lock:
                    if not active():
                        return
                yield process

        try:
            found = reader.read(processes())
        except Exception:
            found = None
        with self.lock:
            if not active():
                return
            if found is None:
                self.error = "Could not read app versions."
            elif found:
                try:
                    with self.db:
                        for row in found:
                            habits.observe_version(self.db, *row)
                except sqlite3.Error:
                    self.error = "Could not save app versions."

    def _hold_polls(self):
        # A Pause or Clear can arrive while the writer holds the history
        # lock. Stop at receipt, even if an earlier request is still pending.
        with self._polls:
            self._stops += 1
            self._pending.clear()
            self._graph.clear()
            self._polls.notify_all()
        # The command may be behind a slow history transaction. Invalidate
        # its recovery rows on receipt, without taking the history lock.
        try:
            self._journal.purge()
        except (sqlite3.Error, OSError, ValueError):
            self._journal_error = "Could not discard pending readings."
            # The command handler will retry and report any persistent error.

    def _release_polls(self):
        with self._polls:
            self._stops -= 1
            self._polls.notify_all()

    def _collect(self):
        # Never acquire the history lock here. The writer can be waiting for
        # disk while the next set of cumulative network counters is due.
        while True:
            with self._polls:
                self._polls.wait_for(
                    lambda: self.done.is_set() or (self.live and not self._stops)
                )
                if self.done.is_set():
                    return
                epoch, instance = self.epoch, self.collector
                backlog = bool(self._pending)
            began = time.monotonic()
            packed = None
            try:
                reading, error = instance.sample(), None
                # The writer can only shrink the queue during this poll.
                # This copy stays in memory. The journal has a smaller field allowlist.
                if backlog:
                    packed = zlib.compress(json.dumps(reading, separators=(",", ":")).encode("ascii"), 1)
            except Exception as exc:
                reading, error = None, type(exc).__name__
            finally:
                instance = None
            with self._polls:
                if self.done.is_set():
                    return
                if self._stops or self.epoch != epoch:
                    reading = packed = None
                    continue
                if reading is not None:
                    # Classifying peers populates the address cache. A late
                    # poll must pass the session check before touching it.
                    try:
                        point = graph_point(reading)
                    except (KeyError, ValueError, TypeError, OverflowError):
                        # Leave validation and error reporting to ingestion.
                        point = None
                    if point:
                        if self._graph and point["t"] < self._graph[-1]["t"]:
                            self._graph.clear()
                        if not self._graph or point["t"] > self._graph[-1]["t"]:
                            self._graph.append(point)
                self._pending.append(epoch, reading, error, packed, stage=reading is not None)
                reading = packed = None
                self._polls.notify_all()
                self._polls.wait_for(
                    lambda: self.done.is_set() or self.epoch != epoch,
                    timeout=max(PERIOD / 10, PERIOD - (time.monotonic() - began)),
                )

    def _stage_polls(self):
        # The collector never waits for either SQLite connection.
        while True:
            with self._polls:
                self._polls.wait_for(lambda: self.done.is_set() or self._pending.waiting())
                items = self._pending.waiting()
                if not items:
                    return
                acknowledged = self._acknowledged
                self._acknowledged = set()
            self._journal_batch(items, acknowledged)
            with self._polls:
                for item in items:
                    item.ready = True
                self._polls.notify_all()
            items.clear()

    def _journal_batch(self, items, acknowledged):
        records = []
        warning = ""
        for item in items:
            try:
                sample = item.read()
                records.append((int(sample["ts"]), poll_codec.pack(sample), False))
            except (ValueError, TypeError, KeyError, OverflowError, zlib.error):
                warning = "A reading could not be protected against an unexpected exit."
        try:
            with self._journal.lock:
                with self._polls:
                    if self._stops or items[0].epoch != self.epoch:
                        return
                    cutoff = max(self._pending_floor, now() - self.retention)
                self._journal.stage(records, acknowledged, cutoff,
                                    MAX_PENDING_POLLS + WRITE_BATCH, MAX_PENDING_BYTES)
        except (ValueError, OSError, sqlite3.Error):
            # A full disk must not disable sampling. Keep the in-memory
            # path and tell the user which guarantee was lost.
            warning = "Recovery unavailable. Unsaved readings may be lost on exit."
        if warning:
            with self._polls:
                if items[0].epoch == self.epoch:
                    self._journal_error = warning

    def _recover(self):
        # Startup owns both databases. No native sources or previous grants
        # are active. A committed timestamp is also the replay receipt.
        self._recovering = True
        try:
            batch = []
            gap = False
            for sample, lost in self._journal.recover(self.start - self.retention, self.start):
                if sample is None:
                    gap = True
                    self._journal_error = "A damaged recovery record was skipped."
                    continue
                t = int(sample["ts"])
                if self.val("SELECT 1 FROM readings WHERE t=?", (t,)):
                    continue
                batch.append((sample, gap or lost))
                gap = False
                if len(batch) == WRITE_BATCH:
                    self._save_polls(batch)
                    batch.clear()
            if batch:
                self._save_polls(batch)
            self._journal.purge()
            if self.current:
                self.reset()
                self.start = now()
                self.clean(self.start)
        except pending.Unavailable:
            self._journal_error = "Recovery journal unreadable. Some readings may be missing."
            self.reset()
        finally:
            self._recovering = False

    def _save_polls(self, polls):
        # Nested sqlite connection contexts would commit the outer transaction.
        # Keep browser gap markers and all counter updates on one commit boundary.
        try:
            saved = set()
            with self._sample_transaction() as completions:
                self._batch = completions
                for reading, lost in polls:
                    if isinstance(reading, bytes):
                        reading = json.loads(zlib.decompress(reading))
                    if reading["ts"] < max(self._pending_floor, now() - self.retention):
                        continue
                    if lost:
                        reading.setdefault("sources", {})["gap"] = True
                        reading.setdefault("warnings", []).append(
                            "History fell behind. Some readings could not be saved."
                        )
                    self.ingest(reading)
                    saved.add(int(reading["ts"]))
                if self._recovering:
                    self.flush()
                # Evict with each batch. A minute of accumulated session churn
                # otherwise rewrites hundreds of older index pages in one go.
                if self._trim_excess("connections", "last", MAX_CONNECTIONS):
                    # Eviction invalidates socket coverage through the oldest
                    # remaining second, including ties. Keep physical readings.
                    insights.prune(self, self.val("SELECT MIN(last) FROM connections") + 1)
                self._trim_excess("tasks", "last", MAX_TASKS)
                if self.db.in_transaction:
                    self._write_boundary("COMMIT")
            return saved
        except Exception:
            # The commit itself can fail after ingest has advanced the caches.
            self.reset()
            self.start = now()
            raise
        finally:
            self._batch = None

    def _live_batch(self, epoch, reading, lost, waiting):
        # The first write copies existing pages into SQLite's rollback journal.
        # With a full batch waiting, amortize that cost across the usual eight
        # polls. Budget one sampling period after the first write for catch-up.
        limit = min(waiting + 1, MAX_CATCH_UP_POLLS)
        deadline = time.monotonic() + PERIOD
        yield reading, lost
        if lost or limit == 1:
            return
        if limit >= WRITE_BATCH:
            deadline = time.monotonic() + PERIOD
        remaining = MAX_CATCH_UP_BYTES
        for count in range(1, limit):
            if (limit < WRITE_BATCH or count >= WRITE_BATCH) and time.monotonic() >= deadline:
                return
            if isinstance(reading, bytes):
                remaining -= len(reading)
            with self._polls:
                if self._stops or self.done.is_set() or self.epoch != epoch or not self.live:
                    return
                reading = self._pending.following(epoch, remaining if count >= WRITE_BATCH else None)
            if reading is None:
                return
            # Never hold the collector condition across an ingest or commit.
            yield reading, False

    def _write_poll(self, epoch, reading, error, lost):
        try:
            with self.lock:
                with self._polls:
                    if self.done.is_set() or self._stops or not self.live or self.epoch != epoch:
                        return
                    waiting = len(self._pending)
                if error is None:
                    saved = None
                    try:
                        saved = self._save_polls(self._live_batch(epoch, reading, lost, waiting))
                    finally:
                        with self._polls:
                            self._pending.finish(saved is not None)
                            if saved:
                                self._acknowledged.update(saved)
                    self.error = ""
                    # Catch up by wall time, not by rerunning maintenance for
                    # every minute the writer spent waiting on disk.
                    self._background_cleanup()
            if error is None:
                with self._polls:
                    caught_up = not self._pending
                if caught_up or self.tick == 1:
                    self.note_versions(epoch)
                return
        except Exception as exc:
            error = type(exc).__name__
        with self.lock:
            if not self.done.is_set() and self.live and epoch == self.epoch:
                self.error = "Sampling interrupted. " + error + " · retrying automatically."
                self._background_cleanup()

    def loop(self):
        self._stager = threading.Thread(target=self._stage_polls, daemon=True)
        self._stager.start()
        threading.Thread(target=self._collect, daemon=True).start()
        while True:
            with self._polls:
                self._polls.wait_for(lambda: self.done.is_set() or self._pending.ready(), timeout=15)
                if self.done.is_set():
                    return
                item = self._pending.popleft() if self._pending.ready() else None
                self._polls.notify_all()
            if item is not None:
                self._write_poll(*item)
                item = None
            else:
                with self.lock:
                    if not self.done.is_set() and not self.live:
                        self._background_cleanup()

    def _stop_sampling(self):
        with self._polls:
            self.done.set()
            self._graph.clear()
            self._polls.notify_all()

    def trend(self, span, t):
        step = max(3, span // 120)
        readings = """
            SELECT r.t, r.cpu, r.peers,
                   CASE WHEN i.t IS NULL THEN MIN(r.elapsed,15) ELSE 0 END AS coverage,
                   CASE WHEN d.t IS NOT NULL THEN MIN(r.elapsed,15) ELSE 0 END AS detailedCoverage,
                   CASE WHEN i.t IS NULL THEN r.rx ELSE 0 END AS rx,
                   CASE WHEN i.t IS NULL THEN r.tx ELSE 0 END AS tx
            FROM readings r
            LEFT JOIN interface_gaps i ON i.t=r.t
            LEFT JOIN detail_ticks d ON d.t=r.t
            WHERE r.t BETWEEN ? AND ?
        """
        bounds = (t - span, t)
        series = self.rows(f"""
            WITH samples AS ({readings}), buckets AS (
              SELECT CAST(t/? AS INTEGER)*? AS t,
                     SUM(coverage) AS coverage, SUM(detailedCoverage) AS detailedCoverage,
                     SUM(coverage>0) AS measured, SUM(detailedCoverage>0) AS detailed,
                     SUM(rx) AS rx, SUM(tx) AS tx, COUNT(*) AS polls,
                     SUM(cpu) AS cpuTotal, SUM(peers) AS peerTotal
              FROM samples GROUP BY 1
            )
            SELECT *,ROUND(cpuTotal/polls,1) AS cpu, ROUND(1.0*peerTotal/polls) AS peers,
                     ROUND(rx/NULLIF(coverage,0)) AS down,
                     ROUND(tx/NULLIF(coverage,0)) AS up
            FROM buckets ORDER BY t
        """, (*bounds, step, step))
        # A live graph can advance while the writer is blocked. Keep enough
        # individual polls to trim a partial bucket, plus one to detect a cut
        # beyond that prefix. Single-poll buckets need only their timestamp.
        buckets = {}
        for row in series:
            # SQLite rounds half bytes away from zero. A single reading
            # must show the same rate on inspection as on the live label.
            if row["polls"] == 1:
                _poll_rates(row)
            buckets[row["t"]] = row
        for poll in self.rows(readings + " ORDER BY r.t LIMIT ?", (*bounds, MAX_PENDING_POLLS + 2)):
            row = buckets[poll["t"] // step * step]
            if row["polls"] == 1:
                row["at"] = poll["t"]
            else:
                edge = row.setdefault("edge", [])
                edge.append(poll)
                # Only the final poll can remain alone after trimming.
                if len(edge) == row["polls"]:
                    _poll_rates(poll)
        return series

    def query(self, q):
        # Make the latest user-requested history match the live view, while
        # keeping ordinary polling on the lower-write batching schedule.
        self.flush()
        span = bound(q.get("span", 3600), 60, self.retention)
        t = now()
        mode = q.get("view", "connections")
        if mode == "totals":
            where = "t BETWEEN ? AND ?"
            args = [t - span, t]
            if q.get("app"):
                where += " AND app=?"
                args.append(str(q["app"])[:256])
            if q.get("search"):
                where += " AND instr(lower(app),?)>0"
                args.append(str(q["search"]).lower()[:150])
            off = bound(q.get("offset", 0), 0, 250000)
            total = self.val(
                "SELECT COUNT(DISTINCT app) FROM activity WHERE " + where, args
            )
            results = self.rows(
                "SELECT app, SUM(rx) AS rx,SUM(tx) AS tx,SUM(rx+tx) AS bytes, COUNT(*) AS minutes,MAX(t) AS last FROM activity WHERE "
                + where
                + " GROUP BY app ORDER BY bytes DESC,app LIMIT 150 OFFSET ?",
                args + [off],
            )
            return dict(rows=results, total=total, offset=off, span=span)
        table, cols, sort = {
            "connections": (
                "connections",
                [
                    "app",
                    "name",
                    "pid",
                    "proto",
                    "remote",
                    "rport",
                    "lport",
                    "local",
                    "interface",
                    "state",
                    "scope",
                ],
                "last DESC,first DESC",
            ),
            "processes": ("tasks", ["app", "name", "pid", "ppid"], "first DESC"),
            "signals": ("notes", ["app", "title", "body", "level"], "t DESC,id DESC"),
        }.get(
            mode,
            (
                "connections",
                [
                    "app",
                    "name",
                    "pid",
                    "proto",
                    "remote",
                    "rport",
                    "local",
                    "lport",
                    "state",
                ],
                "last DESC",
            ),
        )
        where = ("t" if mode == "signals" else "last") + " BETWEEN ? AND ?"
        params = [t - span, t]
        if q.get("app"):
            where += " AND app=?"
            params.append(str(q["app"])[:256])
        if q.get("search"):
            where += (
                " AND ("
                + " OR ".join("instr(lower(CAST(" + c + " AS TEXT)),?)>0" for c in cols)
                + ")"
            )
            params += [str(q["search"]).lower()[:150]] * len(cols)
        if mode == "signals" and q.get("onlyNew"):
            where += " AND reviewed=0"
        off = bound(q.get("offset", 0), 0, MAX_CONNECTIONS)
        total = self.val("SELECT COUNT(*) FROM " + table + " WHERE " + where, params)
        results = self.rows(
            "SELECT * FROM "
            + table
            + " WHERE "
            + where
            + " ORDER BY "
            + sort
            + " LIMIT 150 OFFSET ?",
            params + [off],
        )
        # Guard the short interval between background prune passes.
        for item in results:
            if item.get("first", t) < t - self.retention:
                item["first"] = item["last"]
                if table == "connections":
                    item["rx"] = item["tx"] = 0
                else:
                    item["cpu"] = item["rss"] = 0
        return dict(rows=results, total=total, offset=off, span=span)

    def _check_socket_owners(self, sample, t):
        # A PID can change hands between Windows socket and process reads.
        # Keep the conflict with the live task, even after the socket closes.
        if self.task_conflicts:
            self.task_conflicts = {k: v for k, v in self.task_conflicts.items() if k in self.tasks}
        if self.foreign_closes:
            self.foreign_closes = {k: v for k, v in self.foreign_closes.items() if k in self.tasks}
        live = {p["pid"]: p for p in sample["processes"]}
        for flow in sample["flows"]:
            p = live.get(flow["pid"])
            if not p or flow["app"] != p["app"] or flow["name"] != p["name"]:
                continue
            if flow.get("closed"):
                # A delayed close is legitimate, even after PID reuse. Its
                # final bytes cannot verify the replacement task's identity.
                field = "lifetime" if "lifetime" in p else "started"
                if not p.get(field) or flow.get(field) != p[field]:
                    self.foreign_closes[keyproc(p)] = t
            elif p.get("lifetime") and flow.get("lifetime") != p["lifetime"]:
                self.task_conflicts[keyproc(p)] = t

    def current_task(self, process):
        key = keyproc(process)
        task = self.tasks.get(key)
        conflict = max(self.task_conflicts.get(key, 0), self.foreign_closes.get(key, 0))
        return (task[0] if task else None), conflict or None

    def inspect(self, q):
        pid, started = int(q["pid"]), int(q["started"])

        def current():
            if self.live and self.current and now() - self.current["ts"] <= 15:
                return next((p for p in self.current["processes"]
                             if p["pid"] == pid and p.get("started") == started), None)

        if not self.identity_slots.acquire(blocking=False):
            raise ValueError(
                "Two process inspections are already running. Try again shortly."
            )
        try:
            with self.lock:
                process = current()
                if (not process or pid <= 0 or started <= 0
                        or process.get("lifetime") != q.get("lifetime")):
                    raise ValueError(
                        "Select a running process from the latest live sample."
                    )
                epoch = self.epoch
            if "lifetime" in process:
                result = self.host.inspect_process(pid, started, process["lifetime"])
            else:
                result = self.host.inspect_process(pid, started)
            with self.lock:
                latest = current()
                if epoch != self.epoch or not latest or keyproc(latest) != keyproc(process):
                    raise ValueError(
                        "The process or monitoring session changed during inspection."
                    )
            return result
        finally:
            self.identity_slots.release()

    def _pause(self):
        # Invalidate an in-flight sample before touching storage. An error
        # pruning or flushing history must never leave the collector running.
        with self._polls:
            self.live = False
            self.epoch += 1
            self._pending.clear()
            self._graph.clear()
            self._polls.notify_all()
        self.saved_evidence.clear()
        self.agents.disable(clear=True)
        self.graphs.clear()
        self.investigator.clear()
        self.check.cancel()
        self.survey.cancel()
        self.provider.stop()
        previous, self.collector = self.collector, None
        try:
            self.browser.stop()
        finally:
            close = getattr(previous, "close", None)
            if close:
                close()

    def handle(self, q, *, scan_controls_queued=False):
        action = q["action"]
        if action == "liveGraph":
            with self._polls:
                # The hidden timer can fire just before collection. Only the
                # graph worker waits, and only while the screen is up to date.
                after, epoch = q.get("after"), q.get("epoch")
                if type(after) is int and type(epoch) is int:
                    self._polls.wait_for(
                        lambda: self.done.is_set() or self._stops or not self.live or self.epoch != epoch
                        or not self._graph or self._graph[-1]["t"] != after,
                        timeout=PERIOD,
                    )
                # Give a newly arrived point its journal commit before the
                # first reply. Never let a stalled drive freeze the live graph.
                if self._pending.waiting():
                    self._polls.wait_for(lambda: not self._pending.waiting() or self.done.is_set(), timeout=.25)
                t = now()
                return dict(epoch=self.epoch, points=[p for p in self._graph if t - self.retention <= p["t"] <= t])
        if action == "identity":
            return self.inspect(q)
        if action == "pickScan":
            return self.scanner.start(q.get("path"))
        if action == "scanStatus":
            return self.scanner.status()
        if action == "cancelScan":
            return self.scanner.cancel()
        if not scan_controls_queued and action in ("clear", "windowClosed"):
            self.scanner.cancel(clear=True)
        if action in ("pickTrace", "demoTrace"):
            return self.host.analyze(
                q["path"]
                if action == "pickTrace"
                else str(Path(__file__).resolve().with_name("Network-demo.pcapng"))
            )
        if action == "runs":
            return self.runs.listing()
        if action == "run":
            return run_compare.load(self.runs, q.get("run"), q.get("against") or None)
        if action == "removeRun":
            self.runs.remove(q.get("run"))
            return self.runs.listing()
        with self.lock:
            t = now()
            if action == "agentAccess":
                # Permission changes must still work if storage is unavailable.
                return self.agents.control(q)
            if action == "windowClosed":
                self.investigator.cancel_snapshot()
                self.agents.disable()
                return
            if action in ("pause", "clear"):
                try:
                    self._pause()
                finally:
                    self._journal.purge()
                    self._acknowledged.clear()
                    self._journal_error = ""
            if action != "clear" and (
                t - self.last_prune >= 60
                or (self.current is not None and self.current["ts"] < t - self.retention)
            ):
                self.clean(t)
                t = now()
            if action == "siteTraffic":
                return self.graphs.remember(traffic.report(self, t, q), q.get("displayed"))
            if action == "spikeDetail":
                return self.agents.remember(self.graphs.detail(self, t, q))
            if action == "tabTraffic":
                return tabtraffic.report(self, t, q)
            if action == "transportOptions":
                return transport.configure(self,q)
            if action == "transportReport":
                data=transport.report(self,t,q)
                floor=t-data["span"]
                data["link"]=self.browser.status()
                data["sources"]=self.rows(
                    """SELECT b.t,b.tick,b.ip,b.port,b.host,b.source,b.kind,b.app
                       FROM browser_events b JOIN detail_ticks d ON d.t=b.tick
                       WHERE b.tick BETWEEN ? AND ? AND b.t BETWEEN ? AND ?
                         AND (?='' OR b.app=?)
                       ORDER BY b.tick DESC,b.t DESC,b.app LIMIT 100""",
                    (floor,t,floor,t,data["selectedBrowser"],data["selectedBrowser"])
                ) if self.browser.enabled else []
                return data
            if action == "eventDetail":
                self.flush()
                report = self.investigator.remember(self, investigations.alert(self, t, q))
                self.agents.remember(report, self.investigator.checks(report["revision"]))
                # Ordinary cases never inherit a snapshot. Only a separately
                # approved read can use this revision's redacted view.
                saved = self.snapshots.read(report["note"], t, self.retention)
                if saved:
                    self.saved_evidence.remember(report, saved)
                return dict(report, saved=saved) if saved else report
            if action == "investigator":
                return self.investigator.handle(self, q, t)
            if action == "braveLink":
                self.saved_evidence.clear()
                self.agents.disable(clear=True)
                self.graphs.clear()
                self.investigator.clear()
                return self.browser.configure(self, q.get("enabled"))
            if action == "investigate":
                return insights.investigate(self, q, t)
            if action in ("rules", "preferences"):
                return insights.configure(self, q)
            if action == "history":
                return self.query(q)
            if action == "changes":
                return dict(changes.report(self.db, habits.day_of(t), q.get("day")), kept=habits.kept(self.retention))
            if action == "map":
                return pathmap.report(self, t, q)
            if action == "check":
                return check.report(self, t, q)
            if action == "provider":
                return self.provider.report(t, q)
            if action == "triage":
                return triage.queue(self, t, q)
            if action == "ackGroup":
                return triage.acknowledge(self, t, q)
            if action == "review":
                with self.db:
                    self.db.execute(
                        "UPDATE notes SET reviewed=? WHERE id=?",
                        (int(bool(q.get("value", True))), int(q["note"])),
                    )
                return True
            if action == "pause":
                try:
                    self.flush()
                except (sqlite3.Error, OSError):
                    self.error = "Monitoring paused. Sillage could not save the latest session totals."
            elif action == "resume" and not self.live:
                self.start = now()
                if self._collector_factory is not None:
                    self.collector = self._collector_factory()
                self.reset()
                self.error = ""
                with self._polls:
                    self.epoch += 1
                    self.live = True
                    self._polls.notify_all()
                self.browser.start()
                self.provider.start()
            elif action == "alertSnapshots":
                self.snapshots.configure(q, t)
                self.saved_evidence.prune(t)
            elif action == "clear":
                self.runs.clear()
                self.reset()
                self.provider.watch.forget()
                self.error = ""
                self.start = now()
                with _clearing_history(self.db):
                    for table in (
                        *COUNTED_TABLES,
                        "alert_snapshots",
                        "detail_ticks",
                        "interface_gaps",
                        "browser_clips",
                        "tab_request_gaps",
                        *habits.TABLES,
                        *provider.TABLES,
                    ):
                        self.db.execute("DELETE FROM " + table)
                    transport.erase(self)
                    self.db.execute("DELETE FROM settings WHERE key='preferences'")
                self.snapshots.revision += 1
                self.snapshots.skipped = False
                self.browser.request_gaps.clear()
                self.preferences = {"pins": [], "saved": []}
                # The deletion is already committed. Compaction can require
                # extra disk space and cannot roll that transaction back.
                try:
                    self.db.execute("VACUUM")
                except sqlite3.Error:
                    self.error = "History cleared. Sillage could not reclaim unused disk space."
            elif action == "retention":
                r = int(q["seconds"])
                if r not in (3600, 86400, WEEK):
                    raise ValueError("Unknown retention period")
                if r > self.retention:
                    # Lengthening a policy must not resurrect stale rows.
                    self.clean(now())
                # Also fence readings that are still being encoded when a
                # short policy is followed immediately by a longer one.
                with self._polls:
                    self._pending_floor = max(self._pending_floor, now() - min(self.retention, r))
                    while self._graph and self._graph[0]["t"] < self._pending_floor:
                        self._graph.popleft()
                self._journal.purge(self._pending_floor)
                self.retention = r
                if not habits.kept(r):
                    # Stop external checks before any fallible disk operation.
                    self.provider.stop()
                    self.provider.watch.forget()
                self.saved_evidence.clear()
                self.agents.disable(clear=True)
                self.versions = versions.Reader(self.host.app_version)
                self.graphs.clear()
                self.investigator.clear()
                self.coverage_cache = ()
                with self.db:
                    self.db.execute(
                        "INSERT OR REPLACE INTO prefs VALUES('retention',?)", (r,)
                    )
                    self.snapshots.prune(t, r)
                self.snapshots.revision += 1
                self.flushed_tick = -1
                self.flush()
                self.clean(now())
                if habits.kept(r):
                    self.provider.start()
            elif action not in ("snapshot", "resume"):
                raise ValueError("Unsupported request")
            t = now()
            span = bound(q.get("span", 300), 60, self.retention)
            if self.live and self.current and t - self.current["ts"] > 12:
                self.error = "Sampling delayed. Showing the last successful reading."
            dbsize = self.history_path.stat().st_size
            self.saved_evidence.prune(t)
            self.agents.tick(t)
            return dict(
                agentAccess=self.agents.badge(),
                alertSnapshots=self.snapshots.status(t, self.retention),
                providerEnabled=self.provider.enabled,
                live=self.live,
                epoch=self.epoch,
                error=self.error or self._journal_error,
                tick=self.tick,
                now=t,
                start=self.start,
                interval=PERIOD,
                retention=self.retention,
                sample=self.current,
                apps=list(self.apps.values()),
                preferences=self.preferences,
                triage=triage.queue(self, t),
                brave=self.browser.status(),
                series=self.trend(span, t),
                span=span,
                signals=self.rows(
                    "SELECT * FROM notes WHERE t BETWEEN ? AND ? ORDER BY reviewed ASC,t DESC,id DESC LIMIT 10",
                    (t - self.retention, t),
                ),
                new=self.val(
                    "SELECT COUNT(*) FROM notes WHERE reviewed=0 AND t BETWEEN ? AND ?",
                    (t - self.retention, t),
                ),
                size=dbsize,
                first=self.val(
                    "SELECT MIN(t) FROM readings WHERE t BETWEEN ? AND ?", (t - self.retention, t)
                ),
                tools=self.host.tools(),
            )

    def stop(self):
        self._stop_sampling()
        self.scanner.close()
        if self._stager is not None:
            self._stager.join()
        with self.lock:
            try:
                self._pause()
            finally:
                try:
                    self.flush()
                finally:
                    self.reset()
                    self.db.close()
                    self._journal.close(self._acknowledged)


def main(host, folder, *, reader=None, writer=None):
    engine = Engine(folder, host=host, collector_factory=host.collector)
    thread = threading.Thread(target=engine.loop, daemon=True)
    thread.start()
    out = threading.Lock()

    def respond(q):
        try:
            resp = dict(id=q["id"], ok=True, data=engine.handle(q, scan_controls_queued=True))
            raw = json.dumps(
                resp, allow_nan=False, ensure_ascii=True, separators=(",", ":")
            )
        except Exception as e:
            error = ("File check unavailable." if q.get("action") in ("pickScan", "scanStatus", "cancelScan")
                     else str(e)[:350])
            failure = dict(id=q.get("id"), ok=False, error=error)
            # Recording may have changed before building the snapshot failed.
            if q.get("action") in ("pause", "resume", "clear"):
                failure["live"] = engine.live
            raw = json.dumps(failure)
        with out:
            print(raw, file=writer, flush=True)

    # Keep replies in order, but let the input pipe interrupt collection
    # without waiting for a snapshot or for SQLite to finish a transaction.
    commands = queue.Queue(maxsize=16)
    graphs = queue.Queue(maxsize=1)

    def serve_graph():
        while True:
            request = graphs.get()
            if request is None:
                return
            respond(request)

    threading.Thread(target=serve_graph, daemon=True).start()

    # File checks have no history dependency. Preserve order between picks,
    # status and cancellation even while a snapshot holds the database lock.
    # Closing a window must cancel the old selection exactly once, before
    # a reopened window can submit another one.
    scans = queue.Queue(maxsize=4)
    forget = object()

    def serve_scans():
        while True:
            request = scans.get()
            if request is None:
                engine.scanner.cancel(clear=True)
                return
            if request is forget:
                engine.scanner.cancel(clear=True)
            else:
                respond(request)

    def read_commands():
        scan_thread = None
        try:
            for line in (sys.stdin if reader is None else reader):
                try:
                    q = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(q, dict):
                    continue
                if q.get("action") == "quit":
                    break
                # Keep pipe writes off both the collector and the input thread.
                if q.get("action") == "liveGraph":
                    graphs.put(q)
                    continue
                if q.get("action") in ("pickScan", "scanStatus", "cancelScan"):
                    if scan_thread is None:
                        scan_thread = threading.Thread(target=serve_scans, daemon=True)
                        scan_thread.start()
                    scans.put(q)
                    continue
                if scan_thread and q.get("action") in ("clear", "windowClosed"):
                    scans.put(forget)
                hold = q.get("action") in ("pause", "clear") and "id" in q
                if hold:
                    engine._hold_polls()
                commands.put((q, hold))
        finally:
            engine._stop_sampling()
            graphs.put(None)
            if scan_thread:
                scans.put(None)
                scan_thread.join()
            commands.put(None)

    threading.Thread(target=read_commands, daemon=True).start()
    try:
        while True:
            item = commands.get()
            if item is None:
                break
            q, hold = item
            if q.get("action") == "windowClosed":
                # The host can keep collecting with no visible dashboard.
                # End all external access before processing another request.
                engine.handle(q, scan_controls_queued=True)
                continue
            if q.get("action") in ("pickTrace", "demoTrace", "identity"):
                threading.Thread(target=respond, args=(q,), daemon=True).start()
            else:
                try:
                    respond(q)
                finally:
                    if hold:
                        engine._release_polls()
    finally:
        engine.stop()


if __name__ == "__main__":
    host = platforms.native()
    folder = host.prepare()
    try:
        with host.exclusive_session(folder):
            main(host, folder)
    except host.SessionInUse:
        print(json.dumps(dict(
            id=0, ok=False, code="already_running",
            error="Sillage is already monitoring this history folder. Close the other copy before starting a new session.",
        )), flush=True)
        sys.exit(73)
