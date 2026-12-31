"""Validate browser events and correlate them with local traffic history."""

from collections import deque
import ipaddress
import json
import re
import sqlite3
import threading
import time

# These labels are stored in history and identify browser families on the wire.
# Each native host must establish the parent application's identity separately.
LEGACY_APP = "Brave Browser"
APPS = (
    LEGACY_APP, "Google Chrome", "Chromium", "Microsoft Edge", "Vivaldi",
    "Arc", "Dia", "Google Chrome for Testing",
)
EXT = "mcfgfbcobllidefogjblgbkkjbemmnen"
CAP = 100000
MAX_HISTORY = 7 * 86400
SCHEMA = """
CREATE TABLE IF NOT EXISTS browser_events(
    tick INTEGER, t INTEGER, ip TEXT, port INTEGER, host TEXT, kind TEXT, source TEXT,
    app TEXT NOT NULL, PRIMARY KEY(tick,app,t,ip,port,host,kind,source)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS browser_clips(
    tick INTEGER, app TEXT, ip TEXT, port INTEGER, reason TEXT, mixed_host INTEGER,
    PRIMARY KEY(tick,app,ip,port)
) WITHOUT ROWID;
"""
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def initialize_schema(db):
    """Add request measurements and atomically upgrade both Brave-only tables."""
    import tabtraffic
    import transport

    legacy = []
    for table in ("browser_events", "transport_events"):
        columns = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
        if columns and "app" not in columns:
            legacy.append(table)
    before = "".join(f"ALTER TABLE {t} RENAME TO {t}_legacy;" for t in legacy)
    if "transport_events" in legacy:
        before += "DROP INDEX IF EXISTS transport_host; DROP INDEX IF EXISTS transport_note;"
    try:
        db.executescript("BEGIN IMMEDIATE;" + before + SCHEMA + transport.SCHEMA + tabtraffic.SCHEMA)
        for table in legacy:
            # The original schema only accepted Brave. Preserve the original
            # columns in order, including transport note references.
            db.execute(f"INSERT INTO {table} SELECT *, ? FROM {table}_legacy", (LEGACY_APP,))
            db.execute(f"DROP TABLE {table}_legacy")
        db.commit()
    except sqlite3.Error:
        db.rollback()
        raise


def poll_source(events):
    """Resolve an initiator without turning a direct visit into a referrer."""
    source = events[0][1]
    if source[0] in ("site", "extension") and all(e[1] == source for e in events):
        return source
    # A direct main-frame visit to A and a reported request A → A in
    # the same poll corroborate one another. A missing initiator, a second
    # site or a different navigation target must still veto the session.
    site = next((src for _, src, dest in events
                 if src[0] == "site" and src[1] == dest[1]), None)
    if site and all(src == site or (src == ("navigation", "") and dest[1] == site[1])
                    for _, src, dest in events):
        return site
    return None


def ambiguity(events):
    """Summarize a complete endpoint poll without retaining any expired names."""
    reason = ""
    if poll_source(events) is None:
        if any(e[1][0] == "unknown" for e in events):
            reason = "unknown"
        elif all(e[1][0] == "navigation" for e in events):
            reason = "navigation"
        else:
            reason = "conflict"
    return reason, any(e[2] != events[0][2] for e in events)


def canonical(ip):
    if type(ip) is not str or len(ip) > 45 or "%" in ip:
        return ""
    try:
        a = ipaddress.ip_address(ip)
        a = getattr(a, "ipv4_mapped", None) or a
        return str(a) if a.is_global and not a.is_multicast else ""
    except ValueError:
        return ""


def valid_host(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 253:
        return False
    if canonical(value):
        return True
    if "." not in value or value.endswith(
        (
            ".local",
            ".localhost",
            ".internal",
            ".lan",
            ".home.arpa",
            ".home",
            ".localdomain",
            ".intranet",
            ".corp",
        )
    ):
        return False
    return not value.split(".")[-1].isdigit() and all(
        LABEL.fullmatch(x) for x in value.split(".")
    )


def _unique(fields):
    result = dict(fields)
    if len(result) != len(fields):
        raise ValueError
    return result


def decode_packet(data, now, since, requests=None):
    # Legacy untagged batches cannot safely be assigned to any browser.
    if not data or len(data) > 2048:
        return [], []
    try:
        packet = json.loads(data.decode("ascii"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return [], []
    if (type(packet) is not dict or set(packet) != {"app", "rows"}
            or packet["app"] not in APPS):
        return [], []
    app, batch = packet["app"], packet["rows"]
    if type(batch) is not list or len(batch) > 64:
        return [], []
    signals = []
    valid = []
    for row in batch:
        if isinstance(row, dict) and "request" in row:
            import tabtraffic

            if requests is not None and tabtraffic.valid(row, now, since):
                requests.append(dict(row, app=app))
            continue
        if isinstance(row, dict) and "signal" in row:
            import transport

            if transport.valid(row, now, since):
                signals.append(dict(row, app=app))
            continue
        if type(row) is not dict or set(row) != {
            "ip",
            "port",
            "source",
            "kind",
            "t",
            "host",
        }:
            continue
        t, port, host, kind, src = (
            row[k] for k in ("t", "port", "host", "kind", "source")
        )
        ip = canonical(row["ip"])
        if (
            not ip
            or type(t) is not int
            or not max(since, now - 8) <= t <= now
            or type(port) is not int
            or not 1 <= port <= 65535
            or not valid_host(host)
            or type(src) is not str
        ):
            continue
        if (
            (kind == "site" and valid_host(src))
            or (kind == "extension" and re.fullmatch("[a-p]{32}", src) and src != EXT)
            or (kind in ("navigation", "unknown") and not src)
        ):
            valid.append((t, ip, port, host, kind, src, app))
    return valid, signals


class History:
    """Browser evidence and retention without a native receiver."""

    listening = False

    def __init__(self):
        self.enabled = False
        self.last = 0
        self.error = ""
        self.pending = deque(maxlen=2048)
        self.signals = deque(maxlen=2048)
        self.requests = deque(maxlen=2048)
        self.request_lock = threading.Lock()
        self.request_gaps = set()
        self.recent = deque(maxlen=3)

    def install(self):
        raise ValueError("Site Inspector setup requires a native host.")

    def start(self):
        """Only native hosts can open a receiver."""

    def unregister(self):
        """Offline history has no native registrations."""

    def configure(self, engine, value):
        if type(value) is not bool:
            raise ValueError("Choose whether to enable Site Inspector.")
        if value:
            self.install()
        else:
            self.stop()
        with engine.db:
            engine.db.execute(
                "INSERT OR REPLACE INTO prefs VALUES('brave',?)", (int(value),)
            )
            if not value:
                engine.db.execute("DELETE FROM browser_events")
                engine.db.execute("DELETE FROM browser_clips")
                engine.db.execute("DELETE FROM tab_requests")
                engine.db.execute("DELETE FROM tab_request_gaps")
                import transport

                transport.erase(engine)
        if not value:
            self.request_gaps.clear()
        self.enabled = value
        self.error = ""
        if value and engine.live:
            self.start()
        if not value:
            self.unregister()
        return self.status()

    def status(self):
        return dict(
            enabled=self.enabled,
            listening=self.listening,
            last=self.last,
            error=self.error,
        )

    def stop(self):
        self.last = 0
        self.signals.clear()
        with self.request_lock:
            self.requests.clear()
        self.pending.clear()
        self.recent.clear()

    @staticmethod
    def _drain(queue, tick):
        items = []
        # A slow history write can leave several polls waiting. Keep newer
        # events for their own poll, without widening the matching window.
        through = max(tick + 3, int(time.time()))
        for _ in range(len(queue)):
            row = queue.popleft()
            if row["t"] <= tick:
                items.append(row)
            elif row["t"] <= through:
                queue.append(row)
        return items

    def drain_signals(self, tick):
        return self._drain(self.signals, tick)

    def drain_requests(self, tick):
        with self.request_lock:
            return self._drain(self.requests, tick)

    def _remember_gap_locked(self, second):
        self.request_gaps.add(second)
        # Even if SQLite stays unavailable for over a week, keep every
        # reportable second. Batch expiry to avoid a full scan per packet.
        if len(self.request_gaps) > MAX_HISTORY + 3600:
            now = int(time.time())
            self.request_gaps = {t for t in self.request_gaps if now - MAX_HISTORY <= t <= now}

    def mark_request_gaps(self, seconds):
        with self.request_lock:
            for second in seconds:
                self._remember_gap_locked(second)

    def has_request_gap(self, start, end):
        with self.request_lock:
            return any(start <= t <= end for t in self.request_gaps)

    def save_request_gaps(self, db, cutoff):
        with self.request_lock:
            pending = self.request_gaps.copy()
        if pending:
            with db:
                db.executemany("INSERT OR IGNORE INTO tab_request_gaps VALUES(?)",
                               ((t,) for t in pending if t >= cutoff))
            with self.request_lock:
                self.request_gaps.difference_update(pending)

    def record(self, db, tick, flows, valid, elapsed):
        if not self.enabled:
            return
        through = max(tick + 3, int(time.time()))
        if not valid or not 0 < elapsed <= 4:
            self.recent.clear()
            for _ in range(len(self.pending)):
                row = self.pending.popleft()
                if tick < row[0] <= through:
                    self.pending.append(row)
            return
        pairs = {
            (f["app"], canonical(f["remote"]), f["rport"])
            for f in flows
            if f["app"] in APPS and f["scope"] == "Internet" and (f["drx"] or f["dtx"])
        }
        # A measured UDP transfer can share the endpoint of a TCP connection
        # whose counters are unavailable. A webRequest supplies no transport
        # identifier. Do not silently award that response to the UDP peer.
        if pairs:
            pairs.difference_update(
                (f["app"], canonical(f["remote"]), f["rport"])
                for f in flows
                if f.get("measured") is False and f["app"] in APPS and f["scope"] == "Internet"
            )
        self.recent.append((tick, max(1, min(3, round(elapsed))), pairs))
        records = set()
        # A browser event can arrive one poll late. Keep only events that match
        # an actual transfer in the corresponding interval. Seconds are rounded.
        for _ in range(len(self.pending)):
            row = self.pending.popleft()
            t, ip, port = row[:3]
            if t > tick:
                if t <= through:
                    self.pending.append(row)
                continue
            for poll, duration, endpoints in self.recent:
                if poll - duration <= t <= poll and (row[-1], ip, port) in endpoints:
                    records.add((poll,) + row)
                    break
            else:
                if t >= tick - 2:
                    self.pending.append(row)
        if records:
            db.executemany(
                "INSERT OR IGNORE INTO browser_events VALUES(?,?,?,?,?,?,?,?)", records
            )

    @staticmethod
    def prune(db, cutoff, *, count=None):
        db.execute("DELETE FROM browser_events WHERE tick < ?", (cutoff,))
        db.execute("DELETE FROM browser_clips WHERE tick < ?", (cutoff,))
        # A response can precede the poll by up to three seconds. Keep the
        # in-range observations (including evidence of later socket reuse),
        # but never let removing a competitor create a unique owner.
        boundary = {}
        for tick, app, ip, port, t, kind, source, host in db.execute(
            """SELECT tick,app,ip,port,t,kind,source,host FROM browser_events
               WHERE tick BETWEEN ? AND ?""", (cutoff, cutoff + 3)
        ):
            boundary.setdefault((tick, app, ip, port), []).append(
                (t, (kind, source), ("destination", host))
            )
        for key, events in boundary.items():
            if not any(e[0] < cutoff for e in events):
                continue
            if any(e[0] >= cutoff for e in events):
                # Repeated pruning must preserve the original full-poll veto.
                db.execute("INSERT OR IGNORE INTO browser_clips VALUES(?,?,?,?,?,?)",
                           (*key, *ambiguity(events)))
            else:
                db.execute("DELETE FROM browser_clips WHERE (tick,app,ip,port)=(?,?,?,?)", key)
        db.execute("DELETE FROM browser_events WHERE tick BETWEEN ? AND ? AND t < ?",
                   (cutoff, cutoff + 3, cutoff))
        size = count("browser_events") if count else db.execute("SELECT count(*) FROM browser_events").fetchone()[0]
        if size > CAP:
            through = db.execute(
                "SELECT tick FROM browser_events ORDER BY tick LIMIT 1 OFFSET ?", (size - CAP - 1,)
            ).fetchone()[0]
            db.execute("DELETE FROM browser_events WHERE tick <= ?", (through,))
            db.execute("DELETE FROM browser_clips WHERE tick <= ?", (through,))

    def matches(self, engine, note, peers, now=None):
        if note["app"] not in APPS:
            return None
        out = dict(self.status(), matches=[], truncated=False)
        # Failed handshakes often have no socket we can identify. The only
        # initiators for connection alerts come from the linked report rows.
        # Nearby successful requests may belong to unrelated windows.
        if not self.enabled or dict(note).get("kind") == "transport":
            return out
        endpoints = {}
        for peer in peers:
            if peer["scope"] != "Internet" or not (peer["rx"] or peer["tx"]):
                continue
            ip = canonical(peer["remote"])
            if ip:
                ports = endpoints.setdefault(ip, {})
                for port in peer["ports"]:
                    ports[port] = ports.get(port, False) or bool(peer.get("arrived"))
        if not endpoints:
            return out
        end = note["t"]
        floor = (end if now is None else now) - engine.retention
        after = max(end - 60, floor - 1)
        addresses = ",".join("?" for _ in endpoints)
        rows = engine.db.execute(
            f"""SELECT ip,port,host,kind,source,min(b.t) AS first,max(b.t) AS last,
            count(*) AS observations,max(tick)=? AS atEvent FROM browser_events b
            JOIN detail_ticks d ON d.t=b.tick
            WHERE b.app=? AND tick>? AND tick<=? AND b.t>? AND b.t<=?
              AND ip IN ({addresses})
            GROUP BY ip,port,host,kind,source ORDER BY atEvent DESC,last DESC,ip,host,port,kind,source""",
            (end, note["app"], after, end, after, end, *endpoints),
        )
        for r in rows:
            ports = endpoints[r["ip"]]
            if r["port"] not in ports:
                continue
            if len(out["matches"]) == 100:
                out["truncated"] = True
                break
            out["matches"].append(dict(r, appeared=bool(ports[r["port"]] and r["atEvent"])))
        return out
