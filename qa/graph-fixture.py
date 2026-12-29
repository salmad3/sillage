"""Compare a rolling live graph with history saved through the very same poll."""

import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(sys.argv[1]) / "scope"))
from engine import Engine, graph_point
from platforms import replay


def windows(engine, span, phase, lag):
    db = engine.db
    step = max(3, span // 120)
    start = 1800000000 // step * step + phase
    now = start + span
    for table in ("readings", "interface_gaps", "detail_ticks"):
        db.execute(f"DELETE FROM {table}")
    # Only the edges can change. Include more than a full queue of readings in
    # a week-long chart's first bucket, and vary the coverage at the cutoff.
    times = sorted(set(range(start, min(now, start + 750), 3)) | {now - 3, now})
    for i, t in enumerate(times):
        db.execute("INSERT INTO readings VALUES(?,?,?,?,?,?,?)",
                   (t, 2.75 if i % 2 else 3.25, i * 20, 30 * 1024**2 if i == 0 else 0,
                    i % 13, 0, i % 7))
        if i % 5 == 1:
            db.execute("INSERT INTO interface_gaps VALUES(?)", (t,))
        if i % 7 != 2:
            db.execute("INSERT INTO detail_ticks VALUES(?)", (t,))
    # A gap alone survives in this first bucket. Durations with inexact
    # binary representations must not leave a spurious fraction of coverage.
    if phase == 21:
        db.execute("UPDATE readings SET elapsed=3.001 WHERE t=?", (start,))
        db.execute("UPDATE readings SET elapsed=2.997 WHERE t=?", (start + 3,))
        db.execute("DELETE FROM interface_gaps WHERE t=?", (start + 3,))
        db.execute("INSERT INTO interface_gaps VALUES(?)", (start + 6,))
    series = engine.trend(span, now)
    points = []
    for i in range(1, lag + 1):
        t = now + 3 * i
        p = graph_point(dict(ts=t, elapsed=3, system=dict(cpu=7), flows=[],
                             sources=dict(physicalRates=i % 3 != 2, networkRates=True),
                             interfaces=[dict(kind="physical", drx=15, dtx=0)]))
        points.append(p)
        db.execute("INSERT INTO readings VALUES(?,?,?,?,?,?,?)", (t, 3, p["rx"], p["tx"], 7, 0, 0))
        db.execute("INSERT INTO detail_ticks VALUES(?)", (t,))
        if not p["coverage"]:
            db.execute("INSERT INTO interface_gaps VALUES(?)", (t,))
    expected = engine.trend(span, points[-1]["t"])
    keys = ("t", "polls", "coverage", "rx", "tx", "down", "up", "cpu", "peers")
    return dict(span=span, step=step, series=series, points=points, keys=keys,
                expected=[[row[k] for k in keys] for row in expected])


with tempfile.TemporaryDirectory() as home:
    engine = Engine(home, host=replay)
    try:
        print(json.dumps([windows(engine, *case) for case in (
            (3600, 0, 1), (3600, 0, 9), (3600, 21, 2), (3600, 27, 2), (3600, 3, 43),
            (900, 0, 1), (900, 5, 2), (300, 0, 101), (86400, 11, 43), (604800, 17, 101),
        )], allow_nan=False))
    finally:
        engine.stop()
