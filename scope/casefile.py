"""Evidence and decision support for an individual, retained alert."""

import evidence
import routing
import transport


def describe(engine, now, query):
    report = evidence.investigation(engine, now, {"id": query.get("note")})
    n = report["note"]
    if ("time" in query and query["time"] != n["t"]) or (
        "app" in query and query["app"] != n["app"]
    ):
        raise ValueError("The saved event has changed. Refresh Review.")
    report["routes"] = routing.metadata()
    report["asOf"] = now
    for peer in report["peers"]:
        peer["route"] = (
            routing.lookup(peer["remote"]) if peer["scope"] == "Internet" else None
        )
    report["browser"] = engine.browser.matches(engine, n, report["peers"], now)
    # Keep the independent signal visible even if another event was marked
    # reviewed. Coincidence in time and app name cannot establish causation.
    report["related"] = engine.rows(
        """SELECT id,kind,title,t,reviewed FROM notes WHERE app=? AND id!=?
           AND t BETWEEN ? AND ? ORDER BY ABS(t-?),id LIMIT 32""",
        (
            n["app"],
            n["id"],
            max(now - engine.retention, n["t"] - 600),
            min(now, n["t"] + 600),
            n["t"],
        ),
    )
    report["transport"] = transport.evidence(engine, n, now)
    report["assessment"] = assess(report)
    return report


def assess(r):
    """Conservative, explainable review priorities. No reputation or malware scoring."""
    kind = r["note"]["kind"]
    events = [r["note"], *r["related"]]
    w = r["during"]
    prior = r["before"]
    after = r["after"]

    def result(level, title, reason, action, *contributors):
        # The selected note already has an anchor. Preserve the IDs of the
        # other observations used here so the UI never has to infer a pair.
        related = [e["id"] for e in contributors if e is not r["note"] and "id" in e]
        return dict(level=level, title=title, reason=reason, action=action, relatedIds=related)

    def nearest(*kinds):
        return next((e for e in events if e["kind"] in kinds), None)

    if kind == "transport":
        tctx = r.get("transport") or {}
        finding = tctx.get("pattern")
        examples = {
            "expired.badssl.com",
            "wrong.host.badssl.com",
            "self-signed.badssl.com",
        }
        if (
            tctx.get("rows")
            and not tctx.get("truncated")
            and all(row["host"] in examples for row in tctx["rows"])
        ):
            return result(
                "review",
                "Certificate test endpoints",
                "The recorded failures are on BadSSL’s public browser test hosts. These hosts intentionally present invalid certificates.",
                "If you started a test, the warnings are expected. Leave the warnings in place and check any other affected sites separately.",
            )
        if finding in ("revoked", "interception", "pin"):
            return result(
                "review",
                "Keep the browser warning in place",
                "The browser rejected a certificate or trust check. A blocked connection alone cannot establish interception.",
                "Avoid entering private information. Check the site name and contact its operator or your network administrator if unexpected.",
            )
        if finding in ("redirect", "fallback"):
            return result(
                "review",
                "Check the protocol change",
                "The browser reported an HTTPS redirect toward HTTP."
                if finding == "redirect"
                else "The browser saw HTTP on the same host after an HTTPS error. These may be different requests.",
                "Verify the final address before sending private information. A redirect alone cannot establish that HTTP was used.",
            )
        return result(
            "review",
            "Review the connection errors",
            "Several hostnames had certificate errors close together."
            if finding == "cluster"
            else "The browser reported a secure connection problem.",
            "Check the system date and network sign-in status. Keep certificate warnings in place and compare the affected hosts.",
        )
    # Prefer the listener when both kinds qualify. Each partner can be a
    # neighbor, so check their distance from each other as well.
    pair = next(
        (
            (burst, partner)
            for signal in ("listen", "spread")
            for burst in events
            if burst["kind"] == "burst"
            for partner in events
            if partner["kind"] == signal and abs(burst["t"] - partner["t"]) <= 600
        ),
        None,
    )
    if pair:
        other = (
            "a newly observed listening port"
            if pair[1]["kind"] == "listen"
            else "a high public IP count"
        )
        return result(
            "urgent",
            "Check the upload now",
            "Sillage flagged an unusual public upload and "
            + other
            + " for this app within ten minutes.",
            "Confirm a sync, call or file transfer. If unexplained, check the sending process and the largest recipients.",
            *pair,
        )
    warning = nearest("transport")
    if warning:
        return result(
            "review",
            "Check the nearby connection warning",
            "The browser also reported a connection problem within ten minutes. The events may have different causes.",
            "Open the connection alert to compare times and hostnames.",
            warning,
        )
    if kind in ("ram", "cpu"):
        network = nearest("burst", "listen", "upload")
        if network:
            return result(
                "review",
                "Review nearby network activity",
                "A separate network alert occurred close to the resource alert. A shared app name alone cannot link their causes.",
                "Inspect the nearby event and compare the process IDs.",
                network,
            )
        if kind == "ram":
            return result(
                "info",
                "Performance concern",
                "Resident memory stayed high. Shared pages may be counted across several processes.",
                "Open Processes to compare peak memory use. If other apps slow down, check for memory pressure.",
            )
        return result(
            "info",
            "Performance concern",
            "CPU use stayed elevated. A busy process can increase heat and battery use.",
            "Check the busiest process if the load continues after your task finishes.",
        )
    if kind == "listen":
        return result(
            "review",
            "Confirm the listening port",
            "A process opened a port beyond loopback. This alone cannot establish that anyone connected.",
            "Check whether you enabled sharing or started a server. Inspect the process if you don’t recognize it.",
        )
    burst = nearest("burst")
    if burst:
        return result(
            "review",
            "Check the public upload",
            "An upload exceeded this app’s recent baseline. The original event records the measured rate.",
            "Confirm that you expected the transfer and check which addresses received the most data.",
            burst,
        )
    if not w["endValid"] or w["coverage"] < 54 or r["truncated"]:
        return result(
            "review",
            "Limited evidence",
            "The saved socket detail is incomplete for this minute.",
            "Use the original rule reading. Check a later sample before drawing conclusions about volume or cause.",
        )
    if kind == "upload":
        if w["tx"] and not w["publicTx"]:
            return result(
                "review",
                "Check the local transfer",
                "The upload rule includes local sockets. No sampled bytes went to a public IP in this minute.",
                "Look for file copies, local sharing or VPN traffic. Check the recipient and process if unexpected.",
            )
        return result(
            "review",
            "Confirm the transfer",
            "Outgoing traffic stayed above the configured rate. This rule includes local sockets.",
            "Inspect recipients and compare their send volumes with any sync or call you started.",
        )
    network = nearest("upload", "listen")
    if network:
        return result(
            "review",
            "Check the other network alert",
            "An upload or listening port was also flagged for this app name within ten minutes.",
            "Compare the recorded events and confirm that you expected both activities.",
            network,
        )
    if kind == "first":
        return result(
            "info",
            "Recognize this app?",
            "This was its first public connection in saved history. Earlier activity may predate monitoring.",
            "Check the process and signing identity if you don’t recognize the app.",
        )
    if (
        kind == "spread"
        and w["active"]
        and w["rx"] > w["tx"]
        and min(prior["coverage"], after["coverage"]) >= 54
        and after["end"] <= r["asOf"]
        and w["active"] > after["active"]
        and after["tx"] <= w["tx"]
        and w["tx"] <= 1024**2
    ):
        return result(
            "info",
            "Lower concern if expected",
            "Downloads outweighed uploads. At most 1 MiB went out and fewer addresses moved data in the next minute.",
            "If the app was idle, check new destinations. Small transfers can still carry private data.",
        )
    return result(
        "review",
        "Check the destinations",
        "An address count alone cannot establish what was sent. One site can use many servers.",
        "Check the newly observed networks and the largest uploads. Look closer if this happened while idle.",
    )
