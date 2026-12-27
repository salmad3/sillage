"""Bounded, read-only observations for a single alert revision.

Build these alongside investigations.alert, under the same engine lock.
Only the check the model selects is disclosed to it. No model input reaches
SQLite. Both the activity text and model facts use a closed vocabulary and
numeric measurements. Identifiers stay in the original, linked workbench.
"""

from decimal import Decimal, ROUND_HALF_UP
from typing import TypedDict

from evidence import EXTRA_DELTAS


class Check(TypedDict):
    label: str
    finding: int
    text: str
    facts: str


_EVENTS = {
    "burst": "unusual public upload above the app’s recent baseline",
    "upload": "sustained outgoing traffic",
    "spread": "high public address count",
    "first": "first public connection in retained app history",
    "cpu": "sustained CPU use",
    "ram": "high resident memory",
    "listen": "new listening port beyond loopback",
    "transport": "browser connection warning",
}
_PRIORITIES = {"urgent": "urgent", "review": "review", "info": "informational"}


def context(report: dict) -> str:
    """Disclose the trigger and data quality, without pre-answering the checks."""
    event = _EVENTS.get(report["note"]["kind"], "recorded event")
    priority = _PRIORITIES.get(report["assessment"]["level"], "unknown")
    summary = f"Sillage flagged {event}. Review priority is {priority}."
    if report["note"]["kind"] == "transport":
        return summary + " Only a linked browser report can establish the trigger."
    if report["note"]["kind"] in ("cpu", "ram"):
        return summary + " The alert concerns the whole app. Process peak timing is unknown."
    if report["note"]["kind"] == "listen":
        return summary + " An open socket alone provides no evidence of an incoming connection."
    window = report["during"]
    scope = "all sockets" if report["scope"] == "All" else "public IPs only"
    completeness = _share(window["coverage"], 60)
    end = "" if window["endValid"] else " The final sample is missing."
    limit = " Some lists are truncated." if report["truncated"] else ""
    return (f"{summary} Traffic scope is {scope}. Sampling completeness is {completeness}."
            f" Transfer duration is unknown.{end}{limit}")


def _size(value: int) -> str:
    # Match byte() in the linked tables, including toFixed's half-up ties.
    amount = Decimal(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if amount < 1024 or unit == "TiB":
            decimals = 0 if unit == "B" or amount >= 100 else 1 if amount >= 10 else 2
            rounded = amount.quantize(Decimal(1).scaleb(-decimals), rounding=ROUND_HALF_UP)
            return f"{rounded:f} {unit}"
        amount /= 1024


def _share(value: float, total: float) -> str:
    if not value:
        return "0%"
    if value == total:
        return "100%"
    part = round(100 * value / total, 1)
    # Reserve 100% for an exact match even if the residual is tiny.
    if part == 100:
        return "over 99.9%"
    return f"{part:g}%" if part else "under 0.1%"


def saved_checks(proof):
    """Use only the frozen, redacted snapshot. All checks link to its own pane."""
    checks = {}

    def add(key, label, facts):
        checks[key] = Check(label=label, finding=-1, text=facts, facts=facts)

    event = _EVENTS.get(proof.rule, "recorded event")
    context = f"Sillage flagged {event}. Only the saved snapshot is available."
    summary, sections = proof.summary, proof.sections
    window, = sections["windows"]
    scope = "all sockets" if summary["scope"] == "all" else "public IPs"
    if summary["limited"] or not window["good"]:
        reason = "The scan hit its limit." if summary["limited"] else "No usable traffic samples."
        minute = f"{reason} Traffic totals are unavailable. Missing data cannot establish inactivity."
    else:
        minute = (f"The app sent {_size(window['tx'])} and received {_size(window['rx'])} across {scope}."
                  f" Sampling covered {window['coverage']:g} of 60 seconds with {window['active']:d} active addresses.")
        if window["coverage"] < 54 or window["good"] < window["samples"]:
            minute += " Gaps may hide other traffic."
    if proof.mode == "totals":
        minute += " Totals only. No saved process, listener or destination details."
    add("saved_minute", "Check saved coverage", minute)
    if proof.mode == "totals":
        return context, checks

    processes = sections.get("processes", [])
    trace = summary.get("trace")
    if trace:
        share = _share(trace["tx"], window["tx"])
        uploads = "all measured uploads" if summary["scope"] == "all" else "measured public uploads"
        facts = (f"One public IP received {_size(trace['tx'])} ({share} of {uploads})."
                 f" The app sent {_size(window['tx'] - trace['tx'])} elsewhere.")
        if processes:
            facts += " Listed senders to that IP sent " + ", ".join(_size(p["tx"]) for p in processes) + "."
        facts += (f" Other or unknown senders to that IP sent {_size(trace['otherTx'])}."
                  if trace["otherTx"] else " All bytes to that IP match listed senders.")
        add("saved_trace", "Check saved senders", facts)
        if trace["coverage"] > 0:
            later = (f"Later samples covered {trace['coverage']:g} of {trace['elapsed']:d} seconds."
                     f" The app sent {_size(trace['later'])} more to that IP,"
                     f" including {_size(trace['otherLater'])} from other or unknown senders.")
            if processes:
                later += " Listed senders in the same order sent " + ", ".join(_size(p["later"]) for p in processes) + "."
        else:
            later = "No later samples were saved. The transfer may have continued."
        add("saved_follow", "Check later uploads", later)
    elif proof.rule in ("cpu", "ram") and processes:
        if proof.rule == "cpu":
            value = f"{max(p['cpu'] for p in processes):.1f}% CPU"
        else:
            value = _size(max(p["rss"] for p in processes)) + " resident memory"
        add("saved_resource", "Check resource use",
            f"The highest saved process reading at the flag was {value}."
            " One sample cannot establish how long it lasted or explain the whole app’s usage.")
    elif proof.rule == "listen" and sections.get("listeners"):
        rows = sections["listeners"]
        tcp = sum(p["protocol"] == "TCP" for p in rows)
        add("saved_listener", "Check saved listeners",
            f"The snapshot includes {tcp} TCP and {len(rows) - tcp} UDP listeners."
            " These records cannot establish remote reachability or an incoming connection.")
    elif sections.get("peers"):
        add("saved_peers", "Check saved addresses",
            f"The snapshot lists {len(sections['peers'])} public addresses."
            " The snapshot does not establish one leading recipient. A listed address may have been idle.")
    return context, checks


def _intervals(report, finding):
    before, current, after = (report[k] for k in ("before", "during", "after"))
    if not current["endValid"] or current["coverage"] < 54:
        return "Socket detail is insufficient for the flagged minute. Gaps cannot establish inactivity."
    text = f"The app sent {_size(current['tx'])} and received {_size(current['rx'])} in the flagged minute."
    if report["scope"] == "All":
        text += f" Public IPs received {_size(current['publicTx'])}."
    else:
        noun = "address" if current["active"] == 1 else "addresses"
        text += f" It exchanged data with {current['active']:d} public {noun}."
    later = after["end"] <= report["asOf"] and after["coverage"] >= 54
    if finding["comparable"] and later:
        return text + f" It sent {_size(before['tx'])} the minute before and {_size(after['tx'])} the minute after."
    text += f" It sent {_size(before['tx'])} the minute before." if finding["comparable"] else " Prior coverage is incomplete."
    return text + (f" It sent {_size(after['tx'])} the minute after." if later else " The next minute lacks enough data.")


def _recipients(report, finding):
    i = finding["index"]
    if i is None:
        text = "The available samples do not identify a single largest recipient."
    else:
        peer = report["peers"][i]
        share = _share(peer["tx"], report["during"]["tx"])
        text = f"One address received {_size(peer['tx'])} ({share} of outbound bytes)."
        if peer["new"] is not None:
            text += " It was newly seen." if peer["new"] else " It was seen before."
    count = finding["newCount"]
    if count is None:
        return text + " The upload volume to new addresses is unknown."
    if not count:
        return text + " No visible address was new in retained app history."
    noun = "address" if count == 1 else "addresses"
    return (text + f" {count:d} newly seen {noun} received {_size(finding['newTx'])} in total."
            " New refers to retained app history.")


def _follow_up(report, finding):
    peer = report["peers"][finding["index"]]
    if peer["followTx"] or peer["followRx"]:
        text = (f"In later samples the app sent {_size(peer['followTx'])} to the same address"
                f" and received {_size(peer['followRx'])} from it.")
    else:
        text = "No transfers with the largest recipient appear in the available later samples."
    if report["follow"]["shortened"]:
        text += " The follow-up was shortened."
    return text + " Samples cannot establish continuity or transfer duration."


def _transfer(report):
    """Use only fixed text and numbers. Keep every identity in the desktop."""
    transfer = report["transfer"]
    owner, baseline = transfer["owner"], transfer["baseline"]
    span = baseline["span"]
    # A short follow-up with no comparison already has its own check.
    if not (baseline["status"] == "compared" or (span and span["seconds"] > 120)):
        return None
    total = (span or baseline)["currentTx"]
    text = f"One IP received {_size(total)} in samples."
    if report["follow"]["shortened"]:
        text += " Limited follow-up."
    if owner["byName"]:
        top = owner["byName"][0]
        text += f" One process name covers {_share(top['duringTx'] + top['followTx'], total)}."
    else:
        text += " Sender totals unresolved."
    text += " Service unconfirmed."
    for data in (baseline, span):
        if not data:
            continue
        length = data.get("seconds", 60)
        if data["status"] == "compared":
            text += (f" {data['atOrAbove']:d} of {data['active']:d} prior active periods"
                     f" reached the {length:d} s total.")
        elif data["status"] == "incomplete":
            text += f" Incomplete coverage over {length:d} s."
        else:
            text += f" Too few {length:d} s comparisons."
    return text


def _process(report, finding):
    metric, i = finding["metric"], finding["index"]
    if i is None:
        return "The recorded process data cannot establish a unique leader."
    value = report["processes"][i][metric]
    if metric in ("cpu", "rss"):
        peak = f"{value:.1f}% CPU" if metric == "cpu" else f"{_size(value)} resident memory"
        return (f"The largest recorded process peak was {peak}. Its timing is unknown, possibly outside "
                "the flagged minute. It cannot confirm or contradict the whole-app alert.")
    direction = "sent" if metric == "tx" else "received"
    share = _share(value, report["during"][metric])
    return (f"One process {direction} {_size(value)} ({share} of bytes {direction} by this app)."
            " Process totals alone cannot identify a peer.")


def _socket_link(engine, report, process, recipient):
    """Check actual bytes at the intersection, never the product of two shares.

    Count the same valid polls as evidence._transfers. Limit work before
    joining, then reconcile the total and both margins. Deltas are positive,
    so a clipped scan missing even one relevant byte fails reconciliation.
    """
    owner = report["processes"][process["index"]]
    peer = report["peers"][recipient["index"]]
    window = report["during"]
    if window["tx"] >= 2**63:  # SQLite cannot sum this without integer overflow.
        return "Recorded byte totals exceed the socket check’s limit. The sender and recipient remain unlinked."
    start = max(window["start"], report["asOf"] - engine.retention - 1)
    total, sent, received, joint = engine.db.execute(
        """SELECT SUM(tx), SUM(tx*sender), SUM(tx*recipient), SUM(tx*sender*recipient)
           FROM (
             SELECT d.tx, (c.pid=? AND c.name=?) AS sender, (c.remote=?) AS recipient
             FROM (SELECT t,session,tx FROM socket_delta WHERE t>? AND t<=? LIMIT ?) d
             CROSS JOIN connections c ON c.id=d.session
             CROSS JOIN readings r ON r.t=d.t
             CROSS JOIN detail_ticks k ON k.t=d.t
             WHERE d.tx>0 AND c.app=? AND (? OR c.scope='Internet')
           )""",
        (owner["pid"], owner["name"], peer["remote"], start, window["end"], EXTRA_DELTAS,
         report["note"]["app"], report["scope"] == "All"),
    ).fetchone()
    if (total, sent, received) != (window["tx"], owner["tx"], peer["tx"]) or joint is None:
        return "The socket check could not reproduce the totals. The sender and recipient remain unlinked."
    if not joint:
        return "No sampled upload from the leading sender went to the largest recipient. The rankings refer to different traffic."
    return (f"Socket counters link the leading sender to the largest recipient for {_size(joint)}"
            f" ({_share(joint, total)} of the app’s sampled upload). The content is unknown.")


def _requests(report, finding):
    browser = report["browser"]
    if not browser["enabled"]:
        return "Site Inspector is off. Browser evidence is unavailable."
    if browser["truncated"]:
        return "The browser evidence is incomplete. It cannot establish a single initiator."
    i = finding["index"]
    if i is None:
        return "The browser matches do not establish one request source at the flag."
    kind = browser["matches"][i]["kind"]
    source = {"site": "one site", "extension": "one extension"}.get(kind, "one initiator")
    return (f"The browser reported {source} for matching requests in the same sample."
            " Timing and endpoint matches cannot identify the sender or tab.")


def _listener(finding):
    if finding["index"] is None:
        return "No single listening socket can be confirmed at the flag. Remote reachability is unknown."
    return ("One non-loopback listener matches the alert sample."
            " This cannot establish remote reachability or an incoming connection.")


def _transport(report, finding):
    i = finding["index"]
    if i is None:
        return "The original browser observation is unavailable. Other connections cannot establish what failed."
    row = report["transport"]["rows"][i]
    return {
        "interception": "The browser blocked a certificate associated with interception. This does not prove interception.",
        "revoked": "The browser rejected a certificate reported as revoked.",
        "pin": "The browser reported a mismatch with an expected certificate key.",
        "cluster": "The browser reported certificate errors across several hostnames. Subdomains count separately.",
        "repeat": "The browser reported repeated secure connection failures on the same host.",
        "fallback": "The browser saw an HTTP response after a secure connection failure on the same host. The requests may be unrelated.",
        "redirect": "An HTTPS response requested a redirect to HTTP. The report cannot show whether the browser followed it.",
    }.get(row["pattern"], "A browser report is linked to this alert. Its cause is unknown.")


def _pattern(report):
    detail = report["transport"]
    rows = detail["rows"]
    if report["assessment"]["title"] == "Certificate test endpoints":
        return "All linked errors concern known certificate test hosts. This cannot show whether the test was intentional."
    count = len({row["host"] for row in rows})
    noun = "hostname" if count == 1 else "hostnames"
    events = "observation" if len(rows) == 1 else "observations"
    return (f"The linked records show {len(rows)} {events} covering {count} {noun}."
            + (" Some evidence is missing." if detail["truncated"] else "")
            + " A shared cause is unconfirmed.")


def _related(report, finding):
    i = finding["index"]
    if i is None:
        return "Other alerts for the same app occurred within ten minutes. Timing alone cannot establish a shared cause."
    row = report["related"][i]
    event = _EVENTS.get(row["kind"], "separate event")
    delta = row["t"] - report["note"]["t"]
    when = "at the same time"
    if delta:
        unit = "second" if abs(delta) == 1 else "seconds"
        when = f"{abs(delta):d} {unit} " + ("earlier" if delta < 0 else "later")
    return f"The same app was flagged for {event} {when}. Timing alone cannot establish a shared cause."


def tools(engine, report: dict) -> dict[str, Check]:
    """Project only observations with a corresponding finding in this report."""
    checks = {}

    def add(key, label, index, facts):
        checks[key] = Check(label=label, finding=index, text=facts, facts=facts)

    recipient = next(
        (f for f in report["findings"] if f["kind"] == "recipient" and f["index"] is not None), None
    )
    for i, finding in enumerate(report["findings"]):
        kind = finding["kind"]
        if kind == "window" and report["note"]["kind"] not in ("cpu", "ram", "listen"):
            add("intervals", "Compare minutes", i, _intervals(report, finding))
        elif kind == "recipient":
            add("recipients", "Check recipients", i, _recipients(report, finding))
            if recipient and report["follow"]["good"]:
                add("follow_up", "Check later transfers", i, _follow_up(report, finding))
        elif kind == "process":
            add("process", "Check process", i, _process(report, finding))
            if finding["metric"] in ("cpu", "rss") and finding["index"] is not None:
                # A session maximum is not the reading that triggered the
                # aggregate app rule. Only the UI needs the numeric value.
                checks["process"]["facts"] = (
                    "The app crossed its resource threshold. A process has the largest session peak. "
                    "The peak may have been inside or outside the flagged minute. Timing is unknown."
                )
            if recipient and finding["metric"] == "tx" and finding["index"] is not None:
                add("socket_link", "Match sender to recipient", i, _socket_link(engine, report, finding, recipient))
        elif kind == "transfer":
            facts = _transfer(report)
            if facts:
                add("transfer", "Compare uploads to this address", i, facts)
        elif kind == "requests":
            add("requests", "Trace request source", i, _requests(report, finding))
        elif kind == "listener":
            add("listener", "Check listener", i, _listener(finding))
        elif kind == "transport":
            add("transport", "Check browser warning", i, _transport(report, finding))
            if finding["index"] is not None:
                add("connection_pattern", "Compare browser reports", i, _pattern(report))
        elif kind == "related":
            key = "other_alert" if "related" in checks else "related"
            label = "Check nearby alert" if key == "related" else "Check second alert"
            add(key, label, i, _related(report, finding))
    # Keep the eight-check budget even when two independent alerts and
    # browser matches are present. The trace already includes later bytes.
    if len(checks) > 8 and "transfer" in checks:
        checks.pop("follow_up", None)
    return checks
