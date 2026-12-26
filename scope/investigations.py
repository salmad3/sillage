"""Local read models shared by the two desktop hosts.

A revision identifies one display projection. It grants no access outside
the running desktop. No queries, collector controls or storage handles cross
this boundary. Call with the engine lock held.
"""

from collections import deque
from copy import deepcopy
from uuid import uuid4

import alert_findings
import casefile
import spike
import transfer_baseline
import transfer_owner
import transfer_service

SCHEMA = "sillage.investigation/v1"


def alert(engine, now, query):
    if (set(query) - {"action", "id", "note", "time", "app"}
            or ("time" in query and type(query["time"]) is not int)
            or ("app" in query and type(query["app"]) is not str)):
        raise ValueError("Choose an alert from Review.")
    report = casefile.describe(engine, now, query)
    note = report["note"]
    report.update(
        schema=SCHEMA, kind="alert", revision=uuid4().hex,
        anchor=dict(note=note["id"], app=note["app"], t=note["t"]),
        findings=alert_findings.describe(report),
    )
    # Only the original, reconciled ranking can choose a destination.
    # Ties, clipped evidence and unrelated resource alerts have no trace.
    recipient = next((f["index"] for f in report["findings"] if f["kind"] == "recipient"), None)
    if recipient is not None and report["peers"][recipient]["scope"] == "Internet":
        peer = report["peers"][recipient]
        report["transfer"] = dict(
            peer=recipient,
            owner=transfer_owner.describe(engine, report, peer),
            service=transfer_service.describe(engine, report, peer),
            baseline=transfer_baseline.describe(engine, report, peer),
        )
        report["findings"].append(dict(kind="transfer", section="transfer", index=None))
    return report


class Graphs:
    """Keep the displayed chart and at most one in-flight replacement.

    Never rerun ownership on a smaller interval. A second initiator outside
    the pin could make the same socket ambiguous over the displayed period.
    """

    def __init__(self):
        self._views = deque(maxlen=2)

    def clear(self):
        self._views.clear()

    def remember(self, report, displayed=None):
        if report.get("timeline") and report["timeline"]["points"] and report["selected"]:
            report["revision"] = uuid4().hex
            view = {key: report[key] for key in ("revision", "asOf", "group", "browser", "start", "end")}
            view["selected"] = {key: report["selected"][key] for key in ("key", "kind", "name", "last")}
            view["timeline"] = deepcopy(report["timeline"])
            # A delayed live reply can be discarded while the user is
            # interacting with the chart. Retain the last *displayed* one.
            if self._views and self._views[0]["revision"] == displayed:
                self._views.rotate()
            self._views.append(view)
        return report

    def prune(self, cutoff):
        for view in list(self._views):
            if view["selected"]["last"] < cutoff:
                self._views.remove(view)
            elif view.get("cutoff", view["start"]) < cutoff:
                # On a rolling retention boundary discard the entire clipped
                # bin. Never reuse old totals as if they were a partial bin.
                timeline = view["timeline"]
                timeline["points"] = [p for p in timeline["points"] if p["observedFrom"] >= cutoff]
                view["cutoff"] = cutoff

    def detail(self, engine, now, query):
        if (set(query) - {"action", "id", "revision", "t", "focus"} or type(query.get("t")) is not int
                or type(query.get("revision")) is not str):
            raise ValueError("Choose a sample from the displayed graph.")
        self.prune(now - engine.retention)
        view = next((v for v in self._views if v["revision"] == query["revision"]), None)
        if view and view["asOf"] > now:
            self.clear()
            view = None
        if not view or not engine.browser.enabled:
            raise ValueError("This graph has expired. Refresh Site traffic and choose a sample.")
        result = spike.describe(engine, view, query["t"], query.get("focus"))
        point = result["point"] = deepcopy(result["point"])
        result["measured"]["settling"] = now - result["end"] <= 8
        result.update(
            schema=SCHEMA, kind="spike", revision=view["revision"], t=point["t"],
            asOf=view["asOf"], measuredAsOf=now,
            anchor=dict(browser=view["browser"], group=view["group"], key=view["selected"]["key"],
                        t=point["t"], start=view["start"], end=view["end"], step=view["timeline"]["step"]),
        )
        return result
