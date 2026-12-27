"""A redacted, frozen view of a saved minute. The desktop owns all approvals.

Neither the ordinary investigator nor a shared case inherits this view. Only
the desktop revision can select it. Revalidate storage on use, never refresh
the figures under an existing approval when new follow-up bytes arrive.
"""

from dataclasses import dataclass
import json
import sqlite3

from alert_snapshots import MODES


@dataclass(frozen=True)
class Proof:
    # The first five fields are internal revocation metadata.
    note: int
    at: int
    as_of: int
    expires: int
    policy: int
    rule: str
    mode: str
    _summary: str
    _sections: str

    @property
    def summary(self):
        return json.loads(self._summary)

    @property
    def sections(self):
        return json.loads(self._sections)


def _project(note, now, saved):
    # Store.read validated the scalar types, row bounds and byte margins.
    # Never use a caller's labels, addresses, ports, operators or identifiers.
    measured = saved["good"] > 0 and not saved["limited"]
    window = dict(period="during", samples=saved["samples"], good=saved["good"],
                  coverage=saved["coverage"])
    for key in ("rx", "tx", "publicRx", "publicTx", "active"):
        window[key] = saved[key] if measured else None
    summary = dict(
        scope="all" if saved["scope"] == "All" else "public",
        limited=saved["limited"],
        units="Bytes, seconds sampled, CPU percent and resident bytes. Null means unavailable.",
        limits="One frozen minute and any sampled follow-up to the leading recipient. "
               "Labels are ranks within this snapshot. Gaps do not prove inactivity. "
               "A sender label cannot prove process continuity or identify a service.",
    )
    sections = dict(windows=[window])
    if saved["mode"] == "details":
        if saved["peers"] and not saved["limited"]:
            sections["peers"] = [
                dict(destination=f"peer-{i}", rx=p["rx"] if measured else None,
                     tx=p["tx"] if measured else None)
                for i, p in enumerate(saved["peers"], 1)]
        trace = saved["trace"]
        if measured and trace:
            later = trace["coverage"] > 0
            summary["trace"] = dict(
                destination="peer-1", tx=trace["tx"], otherTx=trace["otherTx"],
                coverage=trace["coverage"], elapsed=trace["until"] - saved["at"],
                later=trace["later"] if later else None,
                otherLater=trace["otherLater"] if later else None)
            sections["processes"] = [
                dict(process=f"sender-{i}", destination="peer-1", tx=p["tx"],
                     later=p["later"] if later else None)
                for i, p in enumerate(trace["senders"], 1)]
        elif saved["processes"]:
            sections["processes"] = [
                dict(process=f"process-{i}", cpu=p["cpu"], rss=p["rss"])
                for i, p in enumerate(saved["processes"], 1)]
        if saved["listeners"]:
            sections["listeners"] = [dict(protocol=p["proto"]) for p in saved["listeners"]]
    return Proof(note["id"], saved["at"], now, saved["expires"], saved["revision"],
                 note["kind"], saved["mode"], json.dumps(summary), json.dumps(sections))


class Views:
    """Called under the engine lock. Keep at most six recent desktop replies."""

    def __init__(self, engine):
        self.engine = engine
        self.views = {}
        self.last = 0

    def _forget(self, revision):
        self.views.pop(revision)
        self.engine.investigator.cancel_snapshot(revision)

    def clear(self):
        for revision in list(self.views):
            self._forget(revision)

    def prune(self, now):
        engine = self.engine
        rollback = now < self.last
        self.last = now
        for revision, view in list(self.views.items()):
            if (rollback or not engine.live or not view.as_of <= now < view.expires
                    or view.at - 60 < now - engine.retention
                    or view.policy != engine.snapshots.revision):
                self._forget(revision)

    def remember(self, report, saved):
        now = report["asOf"]
        self.prune(now)
        if (not self.engine.live or now >= saved["expires"] or report["note"]["kind"] not in
                ("first", "burst", "upload", "spread", "cpu", "ram", "listen")):
            return
        if len(self.views) >= 6:
            self._forget(next(iter(self.views)))
        self.views[report["revision"]] = _project(report["note"], now, saved)

    def get(self, revision, now):
        self.prune(now)
        proof = self.views.get(revision)
        if proof is None:
            return None
        try:
            # The delete trigger also handles alert replacement and ID reuse.
            row = self.engine.db.execute(
                """SELECT 1 FROM alert_snapshots
                   WHERE note=? AND at=? AND expires=? AND mode=? AND tracking<=?""",
                (proof.note, proof.at, proof.expires, MODES.index(proof.mode), now),
            ).fetchone()
        except sqlite3.Error:
            row = None
        if row is None:
            self._forget(revision)
            return None
        return proof
