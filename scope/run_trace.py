"""Describe a run as OpenTelemetry spans, linked to the trace that started it.

Agents and build tools pass their position in a trace through TRACEPARENT. This
module reads it and writes a standard OTLP JSON file. It never sends anything.
"""

import hashlib
import re

from addresses import classify
import routing

_PARENT = re.compile(r"([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}(-.*)?")
_INTERNAL, _CLIENT = 1, 3
_ERROR = 2


def parent(environment):
    """Return the W3C trace context, or None if it is absent or invalid."""
    match = _PARENT.fullmatch(environment.get("TRACEPARENT", "").strip())
    if (not match or match[1] == "ff" or (match[1] == "00" and match[4])
            or not int(match[2], 16) or not int(match[3], 16)):
        return None
    return dict(trace=match[2], parent=match[3])


def _token(size, *parts):
    return hashlib.blake2b(":".join(map(str, parts)).encode(), digest_size=size).hexdigest()


def _attributes(values):
    def typed(value):
        if isinstance(value, bool):
            return dict(boolValue=value)
        if isinstance(value, int):
            return dict(intValue=str(value))
        if isinstance(value, (list, tuple)):
            return dict(arrayValue=dict(values=[typed(item) for item in value]))
        return dict(stringValue=str(value))
    return [dict(key=key, value=typed(value)) for key, value in values.items() if value is not None]


def _time(seconds):
    return str(round(seconds * 1e6) * 1000)


def _connection(run, trace, root, index, row):
    operator = routing.lookup(row["remote"]) or {}
    # An open connection has no end. Use the last time it was measured.
    end = run["updated"] if row["closed"] is None else row["closed"]
    return dict(
        traceId=trace, spanId=_token(8, run["id"], index), parentSpanId=root, kind=_CLIENT,
        name=f"{row['proto']} {row['remote']}:{row['rport']}" if ":" not in row["remote"]
        else f"{row['proto']} [{row['remote']}]:{row['rport']}",
        startTimeUnixNano=_time(row["opened"]), endTimeUnixNano=_time(max(end, row["opened"])),
        attributes=_attributes({
            "network.transport": row["proto"].lower(),
            "network.type": "ipv6" if ":" in row["remote"] else "ipv4",
            "network.peer.address": row["remote"], "network.peer.port": row["rport"],
            "network.local.address": row["local"], "network.local.port": row["lport"],
            "process.executable.name": row["process"], "process.pid": row["pid"],
            "sillage.process.parents": row["parents"],
            "sillage.network.scope": classify(row["remote"]).lower(),
            "sillage.network.operator": operator.get("name"), "sillage.network.asn": operator.get("asn"),
            "sillage.bytes.received": row["rx"] if row["measured"] else None,
            "sillage.bytes.sent": row["tx"] if row["measured"] else None,
            "sillage.connection.open": row["closed"] is None,
        }),
    )


def export(summary, connections, version):
    """Return an OTLP ExportTraceServiceRequest in its JSON encoding."""
    link = summary["trace"] or dict(trace=_token(16, summary["id"]), parent=None)
    root = _token(8, summary["id"], "run")
    coverage = summary["coverage"]
    span = dict(
        traceId=link["trace"], spanId=root, name=summary["name"], kind=_INTERNAL,
        startTimeUnixNano=_time(summary["started"]),
        endTimeUnixNano=_time(summary["ended"] or summary["updated"]),
        attributes=_attributes({
            "process.executable.name": summary["name"], "process.exit.code": summary["exit"],
            "sillage.run.id": summary["id"], "sillage.run.status": summary["status"],
            "sillage.coverage.protocols": coverage["protocols"], "sillage.coverage.lost": coverage["lost"],
            "sillage.coverage.truncated": coverage["truncated"],
            "sillage.coverage.unidentified": coverage["unknown"],
            "sillage.coverage.unaddressed": coverage["unaddressed"],
            "sillage.coverage.surviving": coverage["surviving"],
        }),
    )
    if link["parent"]:
        span["parentSpanId"] = link["parent"]
    if summary["exit"]:
        span["status"] = dict(code=_ERROR)
    spans = [span, *(_connection(summary, link["trace"], root, index, row)
                     for index, row in enumerate(connections))]
    return dict(resourceSpans=[dict(
        resource=dict(attributes=_attributes({"service.name": "sillage"})),
        scopeSpans=[dict(scope=dict(name="sillage", version=version), spans=spans)],
    )])
