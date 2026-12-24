"""Two synthetic weeks that pass through the real record and comparison."""
import datetime
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import changes
import habits
from companies import Network

DAY = 86400
# Invented companies, apart from the fixed names for local and unlisted networks.
LATTICE, FORGE, PAGES, PARCEL, MERIDIAN = (
    Network(f"as{64500 + index}", name)
    for index, name in enumerate(("Lattice CDN", "Forge Hosting", "Pages Edge", "Parcel Cloud", "Meridian Audience Network")))
# App, usual companies, days used before today, usual bytes sent
APPS = (
    ("Prism Roll", (LATTICE, PARCEL), (13, 12, 10, 9, 8, 6, 5, 3, 2, 1), 210_000),
    ("Rook Sync", (PARCEL,), range(13, 0, -1), 21_000_000),
    ("Cedar Edit", (FORGE,), (12, 11, 9, 8, 5, 4, 2, 1), 90_000),
    ("Fieldnote FM", (LATTICE,), (13, 11, 10, 8, 6, 5, 4, 3, 1), 60_000),
    ("Trellis Chat", (LATTICE, PAGES), range(13, 0, -1), 700_000),
    ("Atlas Inbox", (PAGES,), range(13, 0, -1), 300_000),
    ("Folio Shelf", (PARCEL,), (9, 6, 2, 1), 20_000),
    ("Tide Sound", (LATTICE,), (13, 12, 11, 8, 7, 5, 4, 2, 1), 80_000),
    ("Birch DNS", (FORGE,), range(13, 0, -1), 40_000),
    ("Arch Tunnel", (FORGE,), range(13, 0, -1), 500_000),
    ("Blink Relay", (PAGES,), (12, 9, 7, 4, 3, 1), 30_000),
    ("Quill Notes", (PAGES,), (2, 1), 10_000),
)
OFF = 7  # A day without monitoring


def _add(db, t, app, found, rx, tx):
    db.execute(habits._ADD, (habits.day_of(t), app, found.key, found.name, t, t, rx, tx))


def _record(db, now):
    db.executescript(habits.SCHEMA)
    morning = now - 5 * 3600
    for ago in range(13, -1, -1):
        if ago != OFF:
            db.execute(habits._WATCH, (habits.day_of(now) - ago, 19_380 if not ago else 28_800 + ago * 420, 1))
    for app, usual, days, sent in APPS:
        for ago in (*(ago for ago in days if ago != OFF), 0):
            for found in usual:
                share = 1 if not ago else (3 + ago * 7 % 5) / 5  # No two days are alike.
                _add(db, morning - ago * DAY, app, found, sent * 6, int(sent * share) // len(usual))
    for ago in range(13, -1, -1):
        if ago != OFF:
            _add(db, morning - ago * DAY, "Loam Browser", Network(f"as{64600 + ago}", f"Site network {ago}"), 90_000_000, 4_000_000)
    # Prism Roll changes after an update, and reached a nearby device once before.
    habits.observe_version(db, morning - 13 * DAY, "Prism Roll", "example.prism", "4.1")
    habits.observe_version(db, now - 9 * 3600 // 2, "Prism Roll", "example.prism", "4.2")
    _add(db, now - 4 * 3600, "Prism Roll", MERIDIAN, 96_000, 41_800_000)
    _add(db, now - 4 * 3600 + 60, "Prism Roll", FORGE, 1_310_000, 18_400)
    for ago in (5, 2, 1):
        _add(db, now - ago * DAY, "Fieldnote FM", habits.LOCAL, 52_000, 1_900_000)
    _add(db, now - 3 * 3600, "Rook Sync", PARCEL, 4_000_000, 171_000_000)
    _add(db, now - 2 * 3600, "Hollow Paint", LATTICE, 8_200_000, 61_000)
    _add(db, now - 3600, "weathersyncd", PAGES, 40_000, 3_000)
    habits.observe_services(db, [dict(app="weathersyncd", system=True)],
                            [dict(app="weathersyncd", started=1, drx=1, dtx=1, state="ESTABLISHED")])
    habits.observe_version(db, morning - 12 * DAY, "Cedar Edit", "example.cedar", "2.9.1")
    habits.observe_version(db, morning, "Cedar Edit", "example.cedar", "2.10")


def reports(now):
    """Return the page for each of the last two weeks, by day, and the first day of use."""
    assert habits.day_of(now) == datetime.datetime.fromtimestamp(now, datetime.timezone.utc).toordinal()
    db = sqlite3.connect(":memory:")
    _record(db, now)
    today = habits.day_of(now)
    days = {str(day): dict(changes.report(db, today, day), kept=True) for day in range(today - changes.STRIP + 1, today + 1)}
    first = sqlite3.connect(":memory:")
    first.executescript(habits.SCHEMA)
    first.execute(habits._WATCH, (today, 2_520, 1))
    for app in ("Loam Browser", "Trellis Chat"):
        _add(first, now, app, LATTICE, 5_000, 900)
    return dict(today=str(today), days=days, first=dict(changes.report(first, today), kept=True))
