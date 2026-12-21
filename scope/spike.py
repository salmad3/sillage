"""Read-only evidence for one point in a retained Site traffic graph.

Ownership belongs to the original graph range. Only the independent Precision
query uses the narrower interval. Call under the running engine's lock.
"""

from math import ceil
from statistics import median

import tabtraffic

TAB_LIMIT = 12
HOST_LIMIT = 8


def _leader(point, metric):
    """Return a unique leader only when the hidden bytes cannot change it."""
    ranked = sorted(point["peers"], key=lambda row: row[metric], reverse=True)
    if not ranked:
        return None
    # Other hosts are distinct from the displayed rows. Unresolved bytes
    # could belong to any host, including the runner-up.
    runner_up = ranked[1][metric] if len(ranked) > 1 else 0
    possible = max(runner_up, point["other"][metric]) + point["unresolved"][metric] + point["excluded"][metric]
    return ranked[0] if ranked[0][metric] > possible else None


def _interval(report, index):
    """Return inclusive completion seconds and eligibility for comparisons."""
    points, step = report["timeline"]["points"], report["timeline"]["step"]
    p = points[index]
    t, elapsed = p["t"], p["elapsed"]
    floor = report.get("cutoff", report["start"])
    if step == 3:
        # A reported poll covers (t - elapsed, t]. Fractional jitter must
        # never include completions already counted at the previous poll.
        first = t - ceil(elapsed) + 1
        if index:
            first = max(first, points[index - 1]["t"] + 1)
        complete = p["complete"] and first >= floor
        return max(first, floor), t, complete

    # The timeline checks both edges before discarding individual poll
    # times. Its measured duration can differ from the bin width.
    start, end = max(floor, t), min(report["end"], t + step - 1)
    contiguous = not index or points[index - 1]["t"] == t - step
    complete = contiguous and end - start + 1 == step and p["complete"]
    return start, end, complete


def _analysis(report, index, complete, focus):
    """Find strict local peaks with two prior and two subsequent samples.

    All five samples must be comparable and precede the pin. Only observed
    rates are compared. The selected point never contributes to its baseline.
    """
    points = report["timeline"]["points"]
    pin = points[index]
    keys = ("rx", "tx", "newConnections")
    leaders = {key: _leader(pin, key) for key in keys}
    metric = focus or ("tx" if pin["tx"] > pin["rx"] else "rx")
    leader = leaders[metric]
    findings = []
    for key in keys:
        if pin[key]:
            row = leaders[key]
            findings.append(dict(kind="leader", section="peers", metric=key,
                                 index=pin["peers"].index(row) if row else None))
    if not findings:
        findings.append(dict(kind="quiet", section="peers", index=None))
    previous_uploads = set()
    repeated = False
    peaks = []
    shared = any(pin["excluded"].values())
    if complete and leader and not shared:
        rates = [_value(p, metric) if _interval(report, i)[2] and not any(p["excluded"].values()) else None
                 for i, p in enumerate(points[:index])]
        for i in range(2, index - 2):
            group = rates[i - 2:i + 3]
            if None in group or group[2] <= max(group[:2] + group[3:]):
                continue
            p = points[i]
            earlier = _leader(p, metric)
            sent = _leader(p, "tx")
            if not earlier or earlier["key"] != leader["key"]:
                # A different download leader excludes this peak from the
                # median, but can still contradict a change of upload leader.
                if sent and leaders["tx"] and sent["key"] == leaders["tx"]["key"]:
                    repeated = True
                continue
            previous_uploads.add(sent and sent["key"])
            peaks.append(dict(t=p["t"], observedFrom=p["observedFrom"],
                              elapsed=p["elapsed"], rx=p["rx"], tx=p["tx"],
                              newConnections=p["newConnections"], uploadLeader=sent and sent["name"]))
    download, upload = leaders["rx"], leaders["tx"]
    changed = bool(upload and not repeated and len(peaks) >= 3 and len(previous_uploads) == 1
                   and None not in previous_uploads and upload["key"] not in previous_uploads)
    findings.append(dict(kind="comparison", section="comparison", index=None, changed=changed))
    baseline = median(p["tx"] / p["elapsed"] for p in peaks) if len(peaks) >= 3 else None
    return findings, dict(metric=metric, leader=leader and leader["name"], peaks=peaks, shared=shared,
                          complete=complete, medianTxRate=baseline,
                          downloadLeader=download and download["name"], uploadLeader=upload and upload["name"])


def _value(point, metric):
    return point[metric] if metric == "newConnections" else point[metric] / point["elapsed"]


def _measured(engine, report, start, end):
    """Show response sizes and sample-local labels without exporting tokens."""
    site = report["selected"]
    missing = dict(state="unsupported", tabs=[], limited=False, rx=None, matches=None, total=None)
    if report["group"] != "source" or site["kind"] != "site" or not tabtraffic._dns(site["name"]):
        return missing
    return tabtraffic.sample_responses(engine, start, end, report["browser"], site["name"],
                                       tab_limit=TAB_LIMIT, host_limit=HOST_LIMIT)


def describe(engine, report, t, focus=None):
    """Resolve one exact pin. Never substitute the latest or last active point."""
    timeline = report.get("timeline")
    if (focus not in (None, "rx", "tx", "newConnections")
            or type(t) is not int or not timeline or not report.get("selected")
            or report["group"] not in ("source", "destination")):
        raise ValueError("Select a Site traffic sample.")
    for i, point in enumerate(timeline["points"]):
        if point["t"] == t:
            start, end, complete = _interval(report, i)
            findings, comparison = _analysis(report, i, complete, focus)
            measured = _measured(engine, report, start, end)
            if measured["state"] != "unsupported":
                findings.append(dict(kind="measured", section="measured", index=None))
            return dict(point=point, start=start, end=end, comparison=comparison,
                        findings=findings, measured=measured)
    raise ValueError("That sample is no longer on the graph. Select a new sample.")
