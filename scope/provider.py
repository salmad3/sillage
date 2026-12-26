"""Keep when the internet was slow or down, and read it back by day.

A stretch is a time that was watched without a break. A spell is a time in
which something was wrong. The record holds no addresses and no companies.
"""

import datetime
import sqlite3

import check
import habits
import pathmap
import watch

KEEP = habits.KEEP  # Days
SHOWN = (14, 90)
SHORT = 60  # A slow spell needs a minute to count
JOIN = 120  # Seconds between two stretches that are shown as one
MAX_ROWS = 20_000
HOURS = 4  # Length of the part of the day in which trouble can gather
PART, CALM, DAYS = 0.6, 0.4, 3  # It holds most of the trouble, little of the watched time, and more than two days.

SCHEMA = """
CREATE TABLE IF NOT EXISTS net_stretches(first INTEGER PRIMARY KEY, last INTEGER NOT NULL, isp TEXT NOT NULL, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS net_spells(first INTEGER PRIMARY KEY, last INTEGER NOT NULL, isp TEXT NOT NULL, kind TEXT NOT NULL,
  place TEXT NOT NULL, app TEXT, stop TEXT, ms REAL, usual REAL, lost REAL NOT NULL);
"""
TABLES = ("net_stretches", "net_spells")


def save_stretch(db, first, last, isp):
    db.execute("INSERT INTO net_stretches VALUES(?,?,?,?) ON CONFLICT(first) DO UPDATE SET last=excluded.last",
               (first, last, isp.key if isp else "", isp.name if isp else ""))


def save_spell(db, spell, isp):
    if spell.kind == "slow" and spell.end - spell.start < SHORT:
        # It can have looked longer before its end was known.
        db.execute("DELETE FROM net_spells WHERE first=?", (spell.start,))
        return
    db.execute("INSERT OR REPLACE INTO net_spells VALUES(?,?,?,?,?,?,?,?,?,?)",
               (spell.start, spell.end, isp.key if isp else "", *spell[2:]))


STALE = 120  # Seconds without a round after which the recorder is not watching
SAVE = dict(stretch=save_stretch, spell=save_spell)


def prune(db, t, retention):
    if not habits.kept(retention):
        return erase(db)
    for table in TABLES:
        db.execute(f"DELETE FROM {table} WHERE last<?", (t - KEEP * 86400,))
        db.execute(f"DELETE FROM {table} WHERE first NOT IN (SELECT first FROM {table} ORDER BY first DESC LIMIT ?)", (MAX_ROWS,))


def erase(db):
    for table in TABLES:
        db.execute("DELETE FROM " + table)


def _providers(db, since, now):
    """Return every provider in use since then, the most watched first. The latest name counts."""
    rows = db.execute("""SELECT isp,name,min(last,?)-max(first,?) FROM net_stretches
                         WHERE last>=? AND first<=? ORDER BY first""", (now, since, since, now))
    found = {}
    for key, name, seconds in rows:
        found[key] = dict(key=key, name=name, watched=found.get(key, {}).get("watched", 0) + seconds)
    return sorted(found.values(), key=lambda row: -row["watched"])


def _joined(stretches):
    found = []
    for first, last in stretches:
        if found and first - found[-1][1] <= JOIN:
            found[-1] = [found[-1][0], max(last, found[-1][1])]
        else:
            found.append([first, last])
    return found


def _local(t):
    return datetime.datetime.fromtimestamp(t)


def _by_hour(ranges):
    """Return the seconds in each hour of the day, and the days on which any fell."""
    seconds, days = [0] * 24, [set() for _ in range(24)]
    for first, last in ranges:
        while first < last:
            at = _local(first)
            until = min(last, first + 3600 - at.minute * 60 - at.second)
            seconds[at.hour] += until - first
            days[at.hour].add(at.toordinal())
            first = until
    return seconds, days


def gathered(trouble, watched):
    """Return the hours in which most of the trouble fell, or None if it could be chance."""
    (bad, days), (seen, _) = _by_hour(trouble), _by_hour(watched)
    if not sum(bad) or not sum(seen):
        return None
    spans = [[(start + step) % 24 for step in range(HOURS)] for start in range(24)]
    best = max(spans, key=lambda span: sum(bad[hour] for hour in span))
    share = sum(bad[hour] for hour in best) / sum(bad)
    if share < PART or sum(seen[hour] for hour in best) > CALM * sum(seen) or len(set().union(*(days[hour] for hour in best))) < DAYS:
        return None
    return dict(start=best[0], end=(best[-1] + 1) % 24, share=round(share, 2))


def _totals(spells, stretches):
    """Count what began behind the router, and apart from it what may have."""
    def total(place):
        def of(kind):
            lengths = [row["last"] - row["first"] for row in spells if row["place"] == place and row["kind"] == kind]
            return dict(count=len(lengths), seconds=sum(lengths))
        return dict(down=of("down"), slow=of("slow"))
    return dict(total("beyond"), watched=sum(last - first for first, last in stretches), unclear=total("either"))


def report(db, t, days, chosen):
    """Return the days, and what is on record for one provider."""
    if days not in SHOWN:
        raise ValueError("Unknown time range")
    today = habits.day_of(t)
    edges = [habits.midnight(today - days + 1 + index) for index in range(days + 1)]
    providers = _providers(db, edges[0], t)
    if chosen not in [row["key"] for row in providers]:
        chosen = providers[0]["key"] if providers else None
    where = "WHERE last>=? AND first<=? AND isp=? ORDER BY first"
    args = edges[0], t, chosen
    stretches = db.execute("SELECT first,min(last,?) FROM net_stretches " + where, (t, *args)).fetchall()
    rows = db.execute("SELECT first,min(last,?),kind,place,app,stop,ms,usual,lost FROM net_spells " + where, (t, *args)).fetchall()
    names = ("first", "last", "kind", "place", "app", "stop", "ms", "usual", "lost")
    # Join nearby marks for legibility only. Gaps are never observed time.
    stretches = [tuple(row) for row in stretches]
    found = [dict(zip(names, row)) for row in rows]
    # A long stretch or spell can begin before the first day shown.
    shown = [(max(first, edges[0]), last) for first, last in stretches]
    part = [dict(row, first=max(row["first"], edges[0])) for row in found]
    trouble = [(row["first"], row["last"]) for row in part if row["place"] == "beyond"]
    return dict(
        now=t, days=days, edges=edges, providers=providers, provider=chosen, stretches=_joined(stretches), spells=found,
        since=db.execute("SELECT MIN(first) FROM net_stretches WHERE isp=?", (chosen,)).fetchone()[0],
        recorded=db.execute("SELECT EXISTS(SELECT 1 FROM net_stretches)").fetchone()[0] == 1,
        totals=_totals(part, shown), gathered=gathered(trouble, shown),
    )


class Recorder:
    """Connect the watch to the engine. Its methods run under the engine's lock."""

    def __init__(self, engine, now):
        self._engine, self._now = engine, now
        self.enabled = engine.val("SELECT val FROM prefs WHERE key='provider'") == 1
        self.watch = watch.Watch(engine.host.routes, lambda: engine.current, self._choose, self._save)

    def start(self, wait=watch.SETTLE):
        """Begin if the user turned this on and the history setting allows it."""
        if self.enabled and self._engine.live and habits.kept(self._engine.retention):
            self.watch.start(wait)

    def stop(self):
        self.watch.stop()

    def configure(self, enabled):
        if not isinstance(enabled, bool):
            raise ValueError("Choose on or off.")
        if enabled:
            if not habits.kept(self._engine.retention):
                raise ValueError("Choose seven days of history before recording.")
            self._engine.host.routes()  # Raises an error where this is unavailable.
        with self._engine.db:
            self._engine.db.execute("INSERT OR REPLACE INTO prefs VALUES('provider',?)", (int(enabled),))
        self.enabled = enabled
        if enabled:
            self.start(0)
        else:
            self.stop()
            self.watch.forget()

    def _choose(self):
        """Return companies that apps used lately, and the best rates on record."""
        engine = self._engine
        with engine.lock:
            t = self._now()
            found, _ = pathmap.recent(engine, t, check.SPAN)
            if len(check.choices(found)) <= watch.ANCHORS:
                found, _ = pathmap.recent(engine, t, check.DAY)
            return check.ends(engine, t, found, None), check.peak(engine, t)

    def _save(self, stop, name, *values):
        engine = self._engine
        with engine.lock:
            if stop.is_set() or not self.enabled or not engine.live or not habits.kept(engine.retention):
                return
            try:
                with engine.db:
                    SAVE[name](engine.db, *values)
            except sqlite3.Error:
                engine.error = "Sillage could not save the provider history. Retrying."

    def report(self, t, q):
        if "enabled" in q:
            self.configure(q["enabled"])
        status = self.watch.status()
        if status["phase"] == "watching" and t - status["at"] > STALE:
            status = dict(phase="settling")
        return dict(report(self._engine.db, t, q.get("days", SHOWN[0]), q.get("provider")),
                    enabled=self.enabled, kept=habits.kept(self._engine.retention), live=self._engine.live, status=status)
