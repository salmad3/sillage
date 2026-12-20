"""Read-only prioritization of retained alerts, plus explicit review and undo.

Priority describes which observations to check first. It is not a verdict on
an app. Neither a destination's reputation nor user intent is known here.
"""

from itertools import groupby

WINDOW = 600
PREVIEW = 5
PAGE = 40
# Each of the seven current rules has a per-app cooldown of at least 600s.
# Leave room for older databases while bounding work on duplicate input.
MAX_NOTES = 32
PRIORITY = {"urgent": 0, "review": 1, "info": 2}
PRIORITY_LABELS = {
    "urgent": "check now",
    "review": "investigate",
    "info": "for context",
}


def _level(kinds):
    # A first connection can naturally precede an initial sync. 'upload'
    # includes local sockets and may describe the same transfer as 'burst'.
    if "burst" in kinds and kinds.intersection(("spread", "listen")):
        return "urgent"
    if kinds.intersection(("upload", "burst", "spread", "listen", "transport")) or {
        "cpu",
        "ram",
    } <= kinds:
        return "review"
    return "info"


def _windows(notes):
    """Partition one app's timeline without chaining separate incidents.

    A fixed grid or greedy cutoff can split a burst and new listener just
    because an earlier CPU note arrived first. Prefer a partition retaining
    those pairs, then CPU/RAM pairs, then the fewest groups. Ties favor the
    longest first group. Each note belongs to exactly one group.
    """
    n = len(notes)
    if n <= MAX_NOTES and notes[-1]["t"] - notes[0]["t"] <= WINDOW:
        yield notes
        return

    best = [(0, 0, 0, n)] * (n + 1)
    for i in reversed(range(n)):
        kinds = set()
        score = None
        for j in range(i, min(n, i + MAX_NOTES)):
            if notes[j]["t"] - notes[i]["t"] > WINDOW:
                break
            kinds.add(notes[j]["kind"])
            urgent, resources, neg_groups, _ = best[j + 1]
            candidate = (
                urgent + (_level(kinds) == "urgent"),
                resources + ("cpu" in kinds and "ram" in kinds),
                neg_groups - 1,
                j + 1,
            )
            if score is None or candidate > score:
                score = candidate
        best[i] = score
    i = 0
    while i < n:
        end = best[i][3]
        yield notes[i:end]
        i = end


def _matches(term, app, level, notes):
    return (
        term in app.casefold()
        or term in level
        or term in PRIORITY_LABELS[level]
        or any(
            term in note[field].casefold()
            for note in notes
            for field in ("title", "body", "kind", "level")
        )
    )


def _groups(engine, start, end, app, term):
    sql = "SELECT * FROM notes WHERE reviewed=0 AND t BETWEEN ? AND ?"
    args = [start, end]
    if app:
        sql += " AND app=?"
        args.append(app)
    rows = engine.db.execute(sql + " ORDER BY app,t,id", args)
    for name, adjacent in groupby(rows, lambda note: note["app"]):
        for notes in _windows(list(adjacent)):
            kinds = set(note["kind"] for note in notes)
            level = _level(kinds)
            if term and not _matches(term, name, level, notes):
                continue
            first = notes[0]
            yield dict(
                key=f"{first['t']}-{first['id']}",
                app=name,
                first=first["t"],
                last=notes[-1]["t"],
                level=level,
                kinds=list(dict.fromkeys(note["kind"] for note in notes)),
                notes=notes,
            )


def _coverage(engine, now):
    # Cache only the sum of completed hours strictly inside the retention
    # interval, never note or app data. A normal refresh reads at most two
    # partial hours, even with seven days of three-second samples.
    def duration(start, stop):
        return engine.val(
            "SELECT COALESCE(SUM(MIN(elapsed,15)),0) FROM readings WHERE t>=? AND t<?",
            (start, stop),
        )

    lo, hi = now - engine.retention + 1, now + 1
    a, b = (lo + 3599) // 3600 * 3600, now // 3600 * 3600
    if a < b:
        if engine.coverage_cache[:2] != (a, b):
            engine.coverage_cache = (a, b, duration(a, b))
        total = duration(lo, a) + engine.coverage_cache[2] + duration(b, hi)
    else:
        total = duration(lo, hi)

    # detail_ticks is present only on a successful process and socket poll.
    # Missing detail (including expired detail) is never reported as healthy.
    sample = engine.db.execute(
        """
        SELECT COUNT(*), COALESCE(SUM(MIN(r.elapsed,15)),0),
               COALESCE(SUM(CASE WHEN d.t IS NOT NULL THEN MIN(r.elapsed,15) END),0),
               COALESCE(SUM(CASE WHEN i.t IS NULL THEN MIN(r.elapsed,15) END),0)
        FROM readings r LEFT JOIN detail_ticks d ON d.t=r.t
        LEFT JOIN interface_gaps i ON i.t=r.t
        WHERE r.t>? AND r.t<=?
        """,
        (now - 900, now),
    ).fetchone()
    # Only live, recent baseline samples could contribute to the next poll.
    # Match the burst rule's age, minimum observations and excluded tail.
    learning = ready = 0
    if (
        engine.live
        and engine.network_ready
        and not engine.error
        and engine.previous is not None
        and 0 <= now - engine.previous <= 15
    ):
        for samples in engine.baselines.values():
            if samples and now - samples[-1][0] <= 300:
                learning += 1
                older = [t for t, _ in samples if 15 < now - t <= 300]
                if len(older) >= 45 and now - older[0] >= 180:
                    ready += 1
    return dict(
        coverage=round(min(engine.retention, total), 2),
        coverage15m=round(min(900, sample[1]), 2),
        detailCoverage15m=round(min(900, sample[2]), 2),
        physicalCoverage15m=round(min(900, sample[3]), 2),
        samples15m=sample[0],
        baselineApps=learning,
        baselineReady=ready,
        live=engine.live,
        enabled=sum(rule["enabled"] for rule in engine.thresholds.values()),
        ruleCount=len(engine.thresholds),
    )


def queue(engine, now, query=None):
    preview = query is None
    q = query or {}
    span = min(engine.retention, max(1, int(q.get("span", engine.retention))))
    offset = max(0, int(q.get("offset", 0)))
    level = q.get("level") or "all"
    if level != "all" and level not in PRIORITY:
        raise ValueError("Unknown review priority.")
    app = str(q.get("app") or "")[:256]
    term = str(q.get("search") or "").strip()[:150].casefold()

    counts = dict.fromkeys(PRIORITY, 0)
    priority = {}
    note_count = 0
    selected = []
    for group in _groups(engine, now - span, now, app, term):
        rank = group["level"]
        counts[rank] += 1
        note_count += len(group["notes"])
        if rank == "urgent" or rank == "review" and group["app"] not in priority:
            priority[group["app"]] = rank
        if level == "all" or level == rank:
            selected.append(group)
    selected.sort(
        key=lambda g: (PRIORITY[g["level"]], -g["last"], -g["notes"][-1]["id"])
    )
    groups = selected[offset : offset + (PREVIEW if preview else PAGE)]
    for group in groups:
        group["notes"] = [dict(row) for row in group["notes"]]
    return dict(
        counts=counts,
        total=sum(counts.values()),
        noteCount=note_count,
        priorityByApp=priority,
        filteredTotal=len(selected),
        groups=groups,
        offset=offset,
        hasMore=offset + len(groups) < len(selected),
        span=span,
        **_coverage(engine, now),
    )


def acknowledge(engine, now, q):
    ids, value = q.get("ids"), q.get("value")
    if (
        not isinstance(ids, list)
        or not 1 <= len(ids) <= 10000
        or any(type(i) is not int or i < 1 or i >= 2**63 for i in ids)
        or type(value) is not bool
    ):
        raise ValueError("Provide alert IDs and a true or false review state.")
    # An ack for an older view cannot sweep in notes created after it opened.
    # Validate the whole request first and commit all changes in one transaction.
    with engine.db:
        result = engine.db.executemany(
            """UPDATE notes SET reviewed=?
               WHERE id=? AND reviewed!=? AND t BETWEEN ? AND ?""",
            (
                (int(value), i, int(value), now - engine.retention, now)
                for i in dict.fromkeys(ids)
            ),
        )
    return {"updated": result.rowcount}
