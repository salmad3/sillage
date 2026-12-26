"""Bounded evidence for the desktop only. Never reconstitute expired socket rows."""

from collections import Counter
import json
import sqlite3

import alert_minute
import evidence
import routing

LIMIT = 256
MODES = ("off", "totals", "details")
SCHEMA = """
CREATE TABLE IF NOT EXISTS alert_snapshots(
    note INTEGER PRIMARY KEY, at INTEGER NOT NULL, expires INTEGER NOT NULL,
    mode INTEGER NOT NULL CHECK(mode IN (1,2)), tracking INTEGER NOT NULL,
    payload TEXT NOT NULL CHECK(length(CAST(payload AS BLOB)) <= 8192)
);
CREATE TRIGGER IF NOT EXISTS snapshot_deleted AFTER DELETE ON notes
BEGIN DELETE FROM alert_snapshots WHERE note=OLD.id; END;
CREATE TRIGGER IF NOT EXISTS snapshot_replaced AFTER INSERT ON notes
BEGIN DELETE FROM alert_snapshots WHERE note=NEW.id; END;
CREATE TRIGGER IF NOT EXISTS snapshot_changed AFTER UPDATE OF id,t,kind,app ON notes
BEGIN DELETE FROM alert_snapshots WHERE note=OLD.id; END;
"""


def _pack(data):
    return json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def _count(value):
    return type(value) is int and 0 <= value < 2**53


def _duration(value, maximum):
    return type(value) in (float, int) and 0 <= value <= maximum


def _rows(rows, fields):
    return (type(rows) is list and len(rows) <= alert_minute.ROWS
            and all(type(p) is dict and p.keys() == fields for p in rows))


def _valid(data, at, detailed):
    # A persisted object is not a desktop reply. Check the exact field set
    # and both byte margins before displaying it or adding to its counters.
    counts = {"rx", "tx", "publicRx", "publicTx", "active", "samples", "good"}
    if (type(data) is not dict or data.keys() != counts | {
            "scope", "coverage", "limited", "peers", "processes", "listeners", "trace"}
            or not all(_count(data[k]) for k in counts)
            or not _duration(data["coverage"], 60) or type(data["limited"]) is not bool
            or data["scope"] not in ("Internet", "All") or data["good"] > data["samples"]
            or data["publicRx"] > data["rx"] or data["publicTx"] > data["tx"]):
        return False
    peers, procs, listeners, trace = (data[k] for k in ("peers", "processes", "listeners", "trace"))
    if not detailed:
        return peers == procs == listeners == [] and trace is None
    if (not _rows(peers, {"remote", "rx", "tx"})
            or not _rows(procs, {"pid", "name", "cpu", "rss"})
            or not _rows(listeners, {"pid", "port", "proto"})):
        return False
    for p in peers:
        if not (alert_minute.public_ip(p["remote"]) and _count(p["rx"]) and _count(p["tx"])):
            return False
    if (len({p["remote"] for p in peers}) != len(peers)
            or sum(p["tx"] for p in peers) > data["publicTx"]
            or sum(p["rx"] for p in peers) > data["publicRx"]):
        return False
    for p in procs:
        if not (alert_minute.valid_sender(p["pid"], p["name"]) and _count(p["rss"])
                and _duration(p["cpu"], 2**53)):
            return False
    for p in listeners:
        if not (p["proto"] in ("TCP", "UDP") and _count(p["port"]) and 1 <= p["port"] <= 65535
                and _count(p["pid"]) and 0 < p["pid"] < 2**32):
            return False
    if trace is None:
        return True
    if (type(trace) is not dict or trace.keys() != {
            "remote", "tx", "later", "until", "coverage", "senders", "otherTx", "otherLater"}
            or not all(_count(trace[k]) for k in ("tx", "later", "otherTx", "otherLater", "until"))
            or not _duration(trace["coverage"], trace["until"] - at)
            or trace["until"] > at + evidence.FOLLOW_SECONDS
            or not _count(trace["tx"] + trace["later"]) or not trace["tx"]
            or data["limited"] or data["coverage"] < 54
            or not peers or trace["remote"] != peers[0]["remote"] or trace["tx"] != peers[0]["tx"]
            or any(p["tx"] >= trace["tx"] for p in peers[1:])
            or not _rows(trace["senders"], {"pid", "name", "tx", "later"})):
        return False
    senders = trace["senders"]
    return (all(alert_minute.valid_sender(p["pid"], p["name"]) and _count(p["tx"]) and _count(p["later"])
                for p in senders)
            and len({(p["pid"], p["name"]) for p in senders}) == len(senders)
            and trace["tx"] == trace["otherTx"] + sum(p["tx"] for p in senders)
            and trace["later"] == trace["otherLater"] + sum(p["later"] for p in senders))


class Store:
    def __init__(self, engine):
        self.db = engine.db
        prefs = dict(self.db.execute(
            "SELECT key,val FROM prefs WHERE key IN ('alertSnapshots','snapshotSince')"))
        mode = prefs.get("alertSnapshots", 1)
        self.since = prefs.get("snapshotSince", 0)
        valid = (type(mode) is int and 0 <= mode < len(MODES) and _count(self.since)
                 and (mode != 2 or self.since > 0))
        self.mode = MODES[mode] if valid else "off"
        self.revision = 1
        self.skipped = not valid

    def status(self, t, retention):
        count, = self.db.execute(
            "SELECT COUNT(*) FROM alert_snapshots WHERE at<=? AND expires>=? AND tracking<=?", (t, t, t)
        ).fetchone()
        return dict(mode=self.mode, seconds=retention, count=count, limit=LIMIT,
                    skipped=self.skipped, revision=self.revision)

    def configure(self, query, now):
        fields = query.keys() - {"action", "id", "span"}
        clear = fields == {"clear"} and query["clear"] is True
        if not clear and (fields != {"mode"} or query["mode"] not in MODES):
            raise ValueError("Choose Off, Totals or Details, or clear saved snapshots.")
        mode = query.get("mode", self.mode)
        if not clear and mode == self.mode:
            return
        # Only subsequent completed polls qualify. Never look back into
        # records made before consent, including across a quick restart.
        since = now + 1
        with self.db:
            if clear or mode == "off":
                self.db.execute("DELETE FROM alert_snapshots")
            elif mode == "totals":
                self.db.execute("DELETE FROM alert_snapshots WHERE mode=2")
            self.db.executemany("INSERT OR REPLACE INTO prefs VALUES(?,?)",
                                [("alertSnapshots", MODES.index(mode)), ("snapshotSince", since)])
        self.mode, self.since = mode, since
        self.skipped = False
        self.revision += 1

    def prune(self, t, retention):
        # The oldest boundary governs the whole record, including any later
        # counts. Increasing retention never extends a previous deadline.
        self.db.execute("DELETE FROM alert_snapshots WHERE expires<? OR at<? OR mode>?",
                        (t, t - retention + 60, MODES.index(self.mode)))
        self.db.execute("UPDATE alert_snapshots SET expires=at+? WHERE expires>at+?",
                        (retention - 60, retention - 60))

    def _decode(self, row):
        try:
            data = json.loads(row["payload"])
            if (_valid(data, row["at"], row["mode"] == 2)
                    and row["tracking"] == (data["trace"]["until"] if data["trace"] else 0)):
                return data
        except (ValueError, TypeError, RecursionError, OverflowError):
            pass
        self.skipped = True
        return None

    def read(self, note, now, retention):
        row = self.db.execute(
            """SELECT * FROM alert_snapshots WHERE note=? AND at=? AND mode<=?
               AND expires>=? AND at>=? AND tracking<=?""",
            (note["id"], note["t"], MODES.index(self.mode), now, now - retention + 60, now),
        ).fetchone()
        if not row:
            return None
        data = self._decode(row)
        if not data:
            return None
        for peer in data["peers"]:
            peer["operator"] = (routing.lookup(peer["remote"]) or {}).get("name", "")
        if data["trace"]:
            data["trace"]["operator"] = data["peers"][0]["operator"]
        return dict(data, mode=MODES[row["mode"]], at=row["at"], expires=row["expires"],
                    revision=self.revision)

    def _follow(self, sample, t):
        # Index only the original public recipients. A later sender outside
        # the recorded PID/name pairs contributes to the remainder, never
        # a new persistent identifier. No claim of process continuity.
        pending = []
        targets = {}
        for row in self.db.execute(
            """SELECT s.*,n.app FROM alert_snapshots s JOIN notes n ON n.id=s.note
               WHERE s.mode=2 AND s.at>=? AND s.expires>=? AND s.tracking BETWEEN 1 AND ?""",
            (t - evidence.FOLLOW_SECONDS, t, t - 1),
        ):
            data = self._decode(row)
            if not data:
                continue
            key = row["app"], data["trace"]["remote"]
            pending.append((row["note"], data, targets.setdefault(key, Counter())))
        if not pending:
            return
        for f in sample["flows"]:
            amounts = targets.get((f["app"], f["remote"]))
            if amounts is not None and f["scope"] == "Internet" and f["dtx"]:
                if not _count(f["dtx"]):
                    raise ValueError("Invalid upload counter.")
                amounts[f["pid"], f["name"]] += f["dtx"]
        for note, data, amounts in pending:
            trace = data["trace"]
            elapsed = min(15, sample["elapsed"], t - trace["until"])
            trace["coverage"] = round(trace["coverage"] + elapsed, 2)
            trace["until"] = t
            trace["later"] += sum(amounts.values())
            if not _count(trace["tx"] + trace["later"]):
                self.skipped = True
                continue
            for p in trace["senders"]:
                p["later"] += amounts[p["pid"], p["name"]]
            trace["otherLater"] = trace["later"] - sum(p["later"] for p in trace["senders"])
            self.db.execute("UPDATE alert_snapshots SET tracking=?,payload=? WHERE note=?",
                            (t, _pack(data), note))

    def _first_poll(self, t):
        # Consent times and poll timestamps use whole seconds. A poll that
        # ends after the change can still contain earlier socket transfers.
        if not self.since or self.since <= t - 75:
            return self.since
        last, = self.db.execute(
            "SELECT MAX(t) FROM readings WHERE t BETWEEN ? AND ? AND t-elapsed<?",
            (self.since, t, self.since - 1),
        ).fetchone()
        return last + 1 if last else self.since

    def record(self, engine, sample, t, previous_id, previous_listeners):
        """Optional work in the sampler transaction. Never commit a partial poll."""
        if self.mode == "off" or t < self.since:
            return
        notes = engine.rows(
            """SELECT id,app,kind,t FROM notes WHERE id>? AND t=? AND kind!='transport'
               ORDER BY id DESC LIMIT ?""", (previous_id, t, LIMIT))
        detailed = self.mode == "details"
        follow = detailed and sample["sources"]["networkRates"]
        if not notes and not follow:
            return
        self.db.execute("SAVEPOINT save_evidence")
        try:
            if follow:
                self._follow(sample, t)
            if notes:
                captured = alert_minute.capture(engine, sample, t, notes, detailed,
                                                since=self._first_poll(t),
                                                previous_listeners=previous_listeners)
                for note, data in captured.items():
                    if not _valid(data, t, detailed):
                        self.skipped = True
                        continue
                    self.db.execute(
                        "INSERT INTO alert_snapshots VALUES(?,?,?,?,?,?)",
                        (note, t, t - 60 + engine.retention, MODES.index(self.mode),
                         t if data["trace"] else 0, _pack(data)),
                    )
                if self.db.execute(
                    """DELETE FROM alert_snapshots WHERE note IN (
                        SELECT note FROM alert_snapshots ORDER BY at DESC,note DESC LIMIT -1 OFFSET ?)""",
                    (LIMIT,),
                ).rowcount:
                    self.revision += 1
        except (ValueError, TypeError, OverflowError, sqlite3.Error):
            if not self.db.in_transaction:
                raise
            self.db.execute("ROLLBACK TO save_evidence")
            self.skipped = True
        self.db.execute("RELEASE save_evidence")
