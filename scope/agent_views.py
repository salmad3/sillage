"""Read-only, field-limited views. No tool receives an engine response verbatim."""

from collections import Counter
import hmac
import math
import re
import secrets

from agent_tools import PAGE, SECTIONS

RULES = ("burst", "upload", "spread", "first", "cpu", "ram", "listen", "transport")
SCOPES = ("Internet", "Private", "Loopback", "Multicast", "Link-local", "Any")
MAX_DELTAS = 12000


def _choice(value, choices):
    return value if value in choices else "unknown"


def _metrics(row, *fields):
    # Never copy even a nested value from a free-form application or browser field.
    return {k: row[k] for k in fields if k in row and
            (row[k] is None or type(row[k]) in (bool, int) or
             (type(row[k]) is float and math.isfinite(row[k])))}


class Labels:
    def __init__(self):
        self.key = secrets.token_bytes(32)

    def alias(self, kind, value):
        if value is None or value == "":
            return None
        data = (kind + "\0" + str(value)).encode("utf-8", "replace")
        return kind + "-" + hmac.digest(self.key, data, "sha256").hex()[:16]

    def app(self, value, names):
        item = {"app": self.alias("app", value)}
        if (names and isinstance(value, str) and not any(c in value for c in "/\\:")
                and not re.search(r"\bPID\s*\d+\b", value, re.I)):
            item["appLabel"] = "".join(c for c in value[:80] if c.isprintable())
        return item


def live(engine, now, grant, args):
    sample = engine.current
    if not sample or not 0 <= now - int(sample["ts"]) <= 12:
        return {"state": "waiting for a fresh sample"}
    src, labels = sample.get("sources", {}), grant.labels
    valid = bool(src.get("networkRates"))
    physical = bool(src.get("physicalRates"))
    focus = args.get("app")
    apps, peers = [], []
    for a in engine.apps.values():
        if not (a["connections"] or a["listeners"] or a["down"] or a["up"]):
            continue
        item = labels.app(a["app"], grant.names)
        if focus and item["app"] != focus:
            continue
        known = valid and a.get("measured", True)
        item.update(connections=a["connections"], listeners=a["listeners"], partial=bool(a.get("partial")),
                    down=a["down"] if known else None, up=a["up"] if known else None)
        apps.append(item)
    for f in sample["flows"]:
        if not f.get("peer") or f.get("closed"):
            continue
        app = labels.alias("app", f["app"])
        if focus and app != focus:
            continue
        known = valid and f.get("measured", True)
        peers.append(dict(app=app, destination=labels.alias("peer", f["remote"]),
                          protocol=_choice(f["proto"], ("TCP", "UDP")), scope=_choice(f["scope"], SCOPES),
                          down=f["down"] if known else None, up=f["up"] if known else None))
    def rank(row):
        return -1 if row["down"] is None else row["down"] + row["up"]
    return dict(state="sampled", ageSeconds=now - int(sample["ts"]), units="bytes per second",
                physical=dict(down=sample["down"], up=sample["up"]) if physical and not focus else None,
                socketRatesAvailable=valid, partial=bool(src.get("partial")),
                apps=sorted(apps, key=rank, reverse=True)[:20], appCount=len(apps),
                connections=sorted(peers, key=rank, reverse=True)[:20], connectionCount=len(peers),
                limits="Null rates are unknown. Physical and socket counters overlap. A peer can serve multiple sites.")


def _window(engine, now, grant, start, end):
    # A sample belongs to (start, end]. Never read an entire minute bucket
    # straddling an approved boundary. No flush, temporary tables or writes.
    ticks = engine.rows(
        """SELECT r.t,r.elapsed,r.rx,r.tx,d.t IS NOT NULL AS detail,g.t IS NULL AS physical
           FROM readings r LEFT JOIN detail_ticks d ON d.t=r.t
           LEFT JOIN interface_gaps g ON g.t=r.t WHERE r.t>? AND r.t<=? ORDER BY r.t""",
        (start, end))
    down, up, sockets, links = Counter(), Counter(), 0, 0
    rx = tx = 0
    buckets = {}
    step = max(1, math.ceil((end - start) / 12))
    previous = start
    for row in ticks:
        elapsed = max(0, min(15, row["elapsed"], row["t"] - previous))
        previous = row["t"]
        if row["detail"]:
            sockets += elapsed
        if row["physical"] and elapsed:
            links += elapsed
            rx += row["rx"]
            tx += row["tx"]
            index = (row["t"] - start - 1) // step
            b = buckets.setdefault(index, dict(endsAgo=now - min(end, start + (index + 1) * step),
                                                rx=0, tx=0, sampledSeconds=0))
            b["rx"] += row["rx"]
            b["tx"] += row["tx"]
            b["sampledSeconds"] += elapsed
    deltas = engine.rows(
        """SELECT c.app,d.rx,d.tx FROM socket_delta d JOIN connections c ON c.id=d.session
           JOIN detail_ticks v ON v.t=d.t WHERE d.t>? AND d.t<=? LIMIT ?""",
        (start, end, MAX_DELTAS + 1))
    limited = len(deltas) > MAX_DELTAS
    if not limited:
        for d in deltas:
            down[d["app"]] += d["rx"]
            up[d["app"]] += d["tx"]
    order = (down + up).most_common()
    return dict(seconds=end-start, endsAgo=now-end, socketSeconds=round(sockets, 2),
                physicalSeconds=round(links, 2), rx=rx if links else None, tx=tx if links else None,
                physicalTrend=list(buckets.values()), bucketSeconds=step, appTotalsOmitted=limited,
                apps=[dict(grant.labels.app(a, grant.names), rx=down[a], tx=up[a]) for a, _ in order[:20]],
                appCount=None if limited else len(order))


def history(engine, now, grant, args, compare=False):
    offset = args.get("offsetMinutes", 0)
    minutes = args.get("minutes", grant.minutes - offset)
    if minutes < 1 or offset + minutes > grant.minutes:
        return {"error": "Choose an interval entirely inside the approved lookback."}
    end = now - offset * 60
    start = end - minutes * 60
    result = dict(units="bytes and seconds", limits=(
        "Poll-end attribution. Top app totals count observed socket bytes. Trend uses physical counters. "
        "Missing intervals are unknown. Do not add these two sources."))
    if compare:
        mid = (start + end) // 2
        old = _window(engine, now, grant, start, mid)
        new = _window(engine, now, grant, mid, end)
        comparable = min(old["physicalSeconds"], new["physicalSeconds"]) >= 0.9 * (end-mid)
        result.update(previous=old, recent=new, comparable=comparable)
        if comparable:
            result["change"] = {k: new[k] - old[k] for k in ("rx", "tx")}
    else:
        result["window"] = _window(engine, now, grant, start, end)
    return result


def alerts(engine, now, grant):
    rows = engine.rows(
        "SELECT t,app,kind,reviewed FROM notes WHERE t>? AND t<=? ORDER BY t DESC,id DESC LIMIT 31",
        (now - grant.minutes * 60, now))
    return dict(minutes=grant.minutes, more=len(rows) > 30, alerts=[
        dict(grant.labels.app(r["app"], grant.names), rule=_choice(r["kind"], RULES),
             ageSeconds=now-r["t"], reviewed=bool(r["reviewed"])) for r in rows[:30]],
        limits="An alert is a rule match. For linked evidence, ask the user to share one case in Review.")


def _page(sections, args):
    section = args["section"]
    if section not in sections:
        return {"error": "Use a section from the shared case."}
    rows = sections[section]
    start = args.get("offset", 0)
    end = start + PAGE
    return dict(section=section, offset=start, total=len(rows), rows=rows[start:end],
                nextOffset=end if end < len(rows) else None)


def snapshot(proof, tool, args):
    """Only the approved projection, with no fallback to the ordinary case."""
    # Both properties materialize fresh values without the revocation metadata.
    if tool == "sillage_case":
        return dict(proof.summary, kind="snapshot", rule=proof.rule, mode=proof.mode,
                    sections={k: len(v) for k, v in proof.sections.items()})
    if tool == "sillage_evidence":
        return _page(proof.sections, args)
    return {"error": "Only the approved snapshot is available."}


class SharedCase:
    """A fixed projection of one workbench reply, never a handle for a fresh lookup."""

    def __init__(self, report, retention):
        self.labels = Labels()
        self.sections = {}
        self.app = None
        self.at = report["asOf"]
        self.kind = report["kind"]
        self.alert_revision = report.get("revision") if self.kind == "alert" else None
        if self.kind == "spike":
            self._spike(report)
        else:
            self._alert(report)
        self.oldest = max(self.oldest, self.at - retention)
        self.findings = []
        for f in report["findings"][:16]:
            if f["section"] not in SECTIONS:
                continue
            item = dict(section=f["section"], kind=_choice(f["kind"], (
                "window", "process", "recipient", "listener", "requests", "transport",
                "related", "leader", "quiet", "comparison", "measured")))
            item.update(_metrics(f, "index", "comparable", "changed", "newCount", "newTx"))
            if f.get("metric") in ("rx", "tx", "newConnections", "cpu", "rss"):
                item["metric"] = f["metric"]
            self.findings.append(item)

    def _alert(self, r):
        note = r["note"]
        self.app = note["app"]
        self.oldest = min([r["before"]["start"]] + [n["t"] for n in r["related"]]
                          + [m["t"] for m in (r["transport"] or {}).get("rows", [])])
        requests_cut = bool((r["browser"] or {}).get("truncated"))
        transport_cut = bool((r["transport"] or {}).get("truncated"))
        self.summary = dict(
            rule=_choice(note["kind"], RULES),
            priority=_choice(r["assessment"]["level"], ("urgent", "review", "info")),
            truncated=bool(r["truncated"] or requests_cut or transport_cut),
            requestsTruncated=requests_cut, transportTruncated=transport_cut,
            scope="public" if r["scope"] == "Internet" else "all", ageAtRead=self.at-note["t"])
        s, alias = self.sections, self.labels.alias
        s["windows"] = [dict(_metrics(r[k], "rx", "tx", "samples", "coverage", "endValid",
                                      "active", "visible", "new"), period=k) for k in ("before", "during", "after")]
        s["peers"] = [dict(_metrics(p, "rx", "tx", "new", "arrived", "followRx", "followTx"),
                           destination=alias("peer", p["remote"]), scope=_choice(p["scope"], SCOPES))
                      for p in r["peers"]]
        s["processes"] = [dict(_metrics(p, "rx", "tx", "cpu", "rss", "ambiguous", "partial", "atEvent"),
                               process=alias("process", (p["pid"], p["name"]))) for p in r["processes"]]
        s["listeners"] = [_metrics(p, "confirmed") for p in r["listeners"]]
        s["related"] = [dict(rule=_choice(p["kind"], RULES), relativeSeconds=p["t"] - note["t"])
                        for p in r["related"]]
        for section, rows in (("requests", (r["browser"] or {}).get("matches", [])),
                              ("transport", (r["transport"] or {}).get("rows", []))):
            s[section] = [dict(initiator=alias("source", p.get("source")), destination=alias("host", p.get("host")),
                               category=_choice(p.get("category"), ("cert", "tls", "redirect", "http", "network")),
                               **_metrics(p, "atEvent", "appeared")) for p in rows]
        self.comparison = dict(windows=s["windows"], units="observed bytes, coverage in seconds per minute",
                               limits="A coincident sender and recipient do not establish a socket link. "
                                      "Process CPU and memory peaks may fall outside this minute.")

    def _spike(self, r):
        c, p, m = r["comparison"], r["point"], r["measured"]
        self.oldest = min([p["observedFrom"]] + [v["observedFrom"] for v in c["peaks"]])
        alias = self.labels.alias
        measured = _metrics(m, "rx", "matches", "limited", "settling", "total")
        measured.update(state=_choice(m["state"], ("observed", "empty", "unavailable", "unsupported")),
                        tabsTruncated=m["total"] is not None and m["total"] > len(m["tabs"]))
        self.summary = dict(_metrics(p, "rx", "tx", "newConnections", "elapsed", "complete"),
                            ageAtRead=self.at-r["t"], excluded=_metrics(p["excluded"], "rx", "tx", "newConnections"),
                            unresolved=_metrics(p["unresolved"], "rx", "tx", "newConnections"),
                            other=_metrics(p["other"], "rx", "tx", "newConnections"), measured=measured)
        self.sections["peers"] = [
            dict(_metrics(v, "rx", "tx", "newConnections"), peer=alias("peer", v["name"])) for v in p["peers"]]
        self.sections["measured"] = [
            dict(_metrics(v, "rx", "matches", "more"), tab=alias("tab", (v["app"], v["profile"], v["tab"])))
            for v in m["tabs"]]
        self.sections["comparison"] = [
            dict(_metrics(v, "rx", "tx", "elapsed", "newConnections"), secondsBefore=r["t"]-v["t"],
                 uploadLeader=alias("peer", v["uploadLeader"])) for v in c["peaks"][-150:]]
        self.comparison = dict(_metrics(c, "shared", "complete", "medianTxRate"),
                               track=_choice(c["metric"], ("rx", "tx", "newConnections")),
                               earlierPeakCount=len(c["peaks"]), downloadLeader=alias("peer", c["downloadLeader"]),
                               uploadLeader=alias("peer", c["uploadLeader"]),
                               limits="Compare only eligible peaks. Completed tab downloads overlap socket estimates.")

    def read(self, name, args, names):
        if name == "sillage_case":
            app = self.labels.app(self.app, names) if self.app else {}
            return dict(self.summary, **app, kind=self.kind, findings=self.findings,
                        sections={k: len(v) for k, v in self.sections.items()},
                        units="observed bytes and relative seconds", limits=self.comparison["limits"])
        if name == "sillage_compare":
            return self.comparison
        return _page(self.sections, args)
