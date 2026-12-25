"""A fictional record of an internet connection, read back by the real rules."""
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import provider
from companies import Network
from spells import Spell

MAPLE, BIRCH = Network("name:maple cable inc", "Maple Cable Inc."), Network("name:birch mobile", "Birch Mobile")
FIRST = datetime(1970, 1, 1).toordinal()
MINUTE, HOUR, DAY = 60, 3600, 86400


def _down(isp="silent", place="beyond"):
    return dict(kind="down", place=place, app=None, isp=isp, ms=None, usual=31.0, lost=1.0)


def _slow(ms, isp="late", lost=0.04, place="beyond", app=None):
    return dict(kind="slow", place=place, app=app, isp=isp, ms=ms, usual=31.0, lost=lost)


# Days ago, start in minutes after midnight, length in minutes
EVENINGS = ((1, 20 * 60 + 14, 27, _down()), (2, 19 * 60 + 40, 96, _slow(184.0)), (5, 21 * 60 + 5, 74, _slow(161.0, lost=0.12)), (6, 20 * 60 + 31, 6, _down("fine")),
            (8, 19 * 60 + 52, 118, _slow(203.0)), (11, 20 * 60 + 3, 49, _slow(148.0, "fine")), (13, 21 * 60 + 40, 11, _down(None)))
HOME = ((3, 9 * 60 + 12, 3, _down(None, "home")), (4, 15 * 60 + 20, 22, _slow(240.0, "late", place="app", app="Rook Sync")),
        (9, 11 * 60 + 2, 8, _slow(130.0, None, 0.31, "home")), (10, 16 * 60, 5, _slow(170.0, None, place="either")))


def _record(now, days, spells, isp=MAPLE, nights=True):
    db = sqlite3.connect(":memory:")
    db.executescript(provider.SCHEMA)
    midnight = now - now % DAY
    for ago in range(days):
        start = midnight - ago * DAY
        for first, last in ((7 * HOUR + 11 * MINUTE + ago * 97, 12 * HOUR + 20 * MINUTE), (13 * HOUR + ago * 53, 23 * HOUR + 25 * MINUTE)) if nights else ((8 * HOUR, 18 * HOUR),):
            if start + first < now:
                provider.save_stretch(db, start + first, min(now - 4, start + last), isp)
    for ago, first, length, spell in spells:
        start = midnight - ago * DAY + first * MINUTE
        provider.save_spell(db, Spell(start=start, end=start + length * MINUTE, **spell), isp)
    return db


def reports(now):
    """Return one page for every state."""
    watching = dict(phase="watching", at=now - 4, kind="fine", ms=32.4, provider="Maple Cable Inc.")
    def page(db, days=14, chosen=None, enabled=True, kept=True, live=True, status=watching):
        return dict(provider.report(db, now, days, chosen), enabled=enabled, kept=kept, live=live, status=status)
    long = tuple((ago + 14 * turn, *rest) for turn in range(6) for ago, *rest in (*EVENINGS, *HOME) if (ago + turn) % 3)
    both = _record(now, 14, EVENINGS)
    for ago in (4, 7):
        provider.save_stretch(both, now - ago * DAY, now - ago * DAY + 2 * HOUR, BIRCH)
    going = _record(now, 3, ())
    provider.save_spell(going, Spell(start=now - 9 * MINUTE, end=now - 4, **_down()), MAPLE)
    nothing, history = _record(now, 0, ()), _record(now, 14, (*EVENINGS, *HOME))
    utc = dict(day_of=lambda t: FIRST + t // DAY, midnight=lambda day: (day - FIRST) * DAY)
    with patch.multiple(provider.habits, **utc), patch.object(provider, "_local", lambda t: datetime.fromtimestamp(t, timezone.utc)):
        return dict(
            new=page(nothing, enabled=False, status=dict(phase="off")), short=page(nothing, enabled=False, kept=False, status=dict(phase="off")),
            started=page(nothing, status=dict(phase="finding")), history=page(history), long=page(_record(now, 80, long), 90), young=page(_record(now, 1, ())),
            calm=page(_record(now, 9, HOME[:3])), slow=page(_record(now, 9, [row for row in EVENINGS if row[3]["kind"] == "slow"][:2])),
            now=page(going, status=dict(watching, kind="down", ms=None)), both=page(both), birch=page(both, chosen=BIRCH.key),
            stopped=page(history, enabled=False, status=dict(phase="off")), tunnel=page(history, status=dict(phase="tunnel")),
            unclear=page(_record(now, 6, ((2, 20 * 60, 12, _down("silent", "either")), (3, 9 * 60, 3, _down("silent", "either"))))),
            unknown=page(_record(now, 5, ((2, 20 * 60, 12, _down(None)),), None), status=dict(watching, provider="")),
        )
