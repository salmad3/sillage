"""Link checks to rows in one unmodified casefile.describe snapshot.

Indices are local to that snapshot, never persistent identities. A null index
links to the section when the evidence cannot single out one row.
"""

from ipaddress import ip_address


def _only(indices):
    items = list(indices)
    return items[0] if len(items) == 1 else None


def _leader(rows, metric):
    peak = max((r[metric] or 0 for r in rows), default=0)
    if peak <= 0:
        return None
    return _only(i for i, r in enumerate(rows) if r[metric] == peak)


def _process(report, metric, usable):
    rows = report["processes"]
    index = _leader(rows, metric) if usable and not report["truncated"] else None
    if index is not None:
        row = rows[index]
        # A reused PID/name pair can combine multiple task lifetimes. The
        # process list remains useful, but no single owner can be highlighted.
        if row.get("ambiguous") or (row["pid"] or 0) <= 0:
            index = None
    return dict(kind="process", section="processes", index=index, metric=metric)


def _recipient(report, usable):
    peers, during = report["peers"], report["during"]
    result = dict(kind="recipient", section="peers", index=None, newCount=None, newTx=None)
    # All-socket alerts can include wildcard transfers with no known peer.
    if usable and sum(p["tx"] for p in peers) == during["tx"]:
        result["index"] = _leader(peers, "tx")
        if during["new"] is not None:
            new = [p for p in peers if p["new"]]
            result.update(newCount=len(new), newTx=sum(p["tx"] for p in new))
    return result


def _candidate(listener, t):
    if not (listener["confirmed"] and listener["first"] == listener["last"] == t and listener["lport"]):
        return False
    local = listener["local"]
    if not local:
        return False
    if local == "*":
        return True
    try:
        address = ip_address(local.split("%")[0].strip("[]"))
    except ValueError:
        return False
    return not (getattr(address, "ipv4_mapped", None) or address).is_loopback


def describe(report):
    """Project findings without querying today's app state or re-running rules."""
    note, during = report["note"], report["during"]
    kind = note["kind"]
    if kind == "transport":
        # The browser can reject a handshake without recording any transfer.
        # Do not substitute nearby successful sockets or a coincident initiator.
        rows = (report["transport"] or {}).get("rows", [])
        trigger = _only(
            i for i, r in enumerate(rows)
            if r["app"] == note["app"] and r["note"] == note["id"] and r["noteTime"] == note["t"]
        )
        return [dict(kind="transport", section="transport", index=trigger)]

    complete = during["endValid"] and during["coverage"] >= 54
    comparable = complete and report["before"]["coverage"] >= 54
    window = dict(kind="window", section="windows", index=None, comparable=comparable)
    usable = complete and not report["truncated"]
    if kind in ("cpu", "ram"):
        # Session peaks are independent of socket coverage. Their actual time
        # within the session is unknown, even when the process is still running.
        findings = [_process(report, "cpu" if kind == "cpu" else "rss", True), window]
    elif kind == "listen":
        index = None
        if during["endValid"] and not report["truncated"]:
            index = _only(i for i, row in enumerate(report["listeners"]) if _candidate(row, note["t"]))
        findings = [dict(kind="listener", section="listeners", index=index), window]
    else:
        metric = "tx" if kind in ("burst", "upload") or during["tx"] else "rx"
        findings = [window, _recipient(report, usable), _process(report, metric, usable)]
        browser = report["browser"]
        if browser:
            indices = []
            if usable and browser["enabled"] and not browser["truncated"]:
                matches = browser["matches"]
                rows = [i for i, m in enumerate(matches) if m["atEvent"]]
                sources = {(matches[i]["kind"], matches[i]["source"]) for i in rows}
                if len(sources) == 1 and matches[rows[0]]["source"]:
                    indices = rows
            findings.append(dict(kind="requests", section="requests",
                                 index=indices[0] if indices else None, indices=indices))

    # Keep other nearby alerts accessible as context. Proximity alone
    # cannot select a substitute for an observation used by the assessment.
    if report["related"]:
        rows = {r["id"]: i for i, r in enumerate(report["related"])}
        indices = [rows[n] for n in report["assessment"]["relatedIds"] if n in rows]
        for index in indices or [None]:
            findings.append(dict(kind="related", section="related", index=index))
    return findings
