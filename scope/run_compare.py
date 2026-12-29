"""Group a run's connections by destination and compare it with earlier runs.

A large service answers from many addresses, so two identical runs rarely reach
the same ones. The network that announces an address and the port are far more
stable. They identify a destination here. An address alone never makes one new.
"""

from functools import lru_cache
from statistics import median

import routing
from addresses import address_scope
import runs

DYNAMIC = 49152  # Ports from here up are usually assigned at random.
MAX_SPANS = 240


def _place(address, proto, port):
    """Return a stable key, a display name and the address scope."""
    scope = address_scope(address)
    service = port if port < DYNAMIC else 0
    if scope == "Loopback":
        return (scope, "", proto, 0), "This computer", scope, None
    if scope != "Internet":
        return (scope, address, proto, service), address, scope, None
    operator = routing.lookup(address)
    if operator is None:
        return (scope, address, proto, service), address, scope, None
    return (scope, operator["asn"], proto, service), operator["name"], scope, operator["asn"]


def destinations(connections):
    """Return one group per network, protocol and port."""
    groups = {}
    place = lru_cache(maxsize=runs.MAX_CONNECTIONS)(_place)
    for row in connections:
        key, name, scope, asn = place(row["remote"], row["proto"], row["rport"])
        groups.setdefault(key, (name, scope, asn, []))[3].append(row)
    return {key: _group(key, *value) for key, value in groups.items()}


def _group(key, name, scope, asn, rows):
    return dict(
        name=name, scope=scope, asn=asn, proto=key[2], port=key[3],
        addresses=sorted({row["remote"] for row in rows}),
        processes=sorted({" › ".join((*row["parents"], row["process"])) for row in rows}),
        programs=sorted({row["process"] for row in rows}),
        connections=len(rows), rx=sum(row["rx"] for row in rows), tx=sum(row["tx"] for row in rows),
        unanswered=sum(row["measured"] and not row["rx"] and not row["tx"] for row in rows),
        unmeasured=sum(not row["measured"] for row in rows), rows=rows,
    )


def _against(group, earlier, key):
    """Describe one destination against the same destination in earlier runs."""
    seen = [groups[key] for groups in earlier if key in groups]
    known = {name for past in seen for name in past["programs"]}
    return dict(
        seen=len(seen), new=bool(earlier) and not seen,
        usualRx=median(past["rx"] for past in seen) if seen else None,
        usualTx=median(past["tx"] for past in seen) if seen else None,
        newPrograms=[name for name in group["programs"] if seen and name not in known],
    )


def _spans(rows, start):
    """Return when each connection was open, in seconds from the start."""
    return [[round(max(0, row["opened"] - start), 3),
             None if row["closed"] is None else round(max(0, row["closed"] - start), 3),
             row["rx"], row["tx"]] for row in sorted(rows, key=lambda row: row["opened"])[:MAX_SPANS]]


def report(summary, connections, earlier):
    """Compare a run with a list of (summary, destinations), newest first."""
    current = destinations(connections)
    past = [groups for _, groups in earlier]
    rows = [dict({name: value for name, value in group.items() if name != "rows"},
                 **_against(group, past, key), spans=_spans(group["rows"], summary["started"]))
            for key, group in current.items()]
    rows.sort(key=lambda row: (not row["new"], not row["newPrograms"], -(row["rx"] + row["tx"]), row["name"]))
    # Only a destination most earlier runs reached is worth noting as absent.
    counts = {key: sum(key in groups for groups in past) for groups in past for key in groups}
    absent = [dict({name: value for name, value in next(g[key] for g in past if key in g).items()
                    if name in ("name", "scope", "asn", "proto", "port")}, seen=seen)
              for key, seen in counts.items() if key not in current and seen * 2 > len(past)]
    return dict(
        run=dict(summary, complete=runs.complete(summary)), rows=rows,
        absent=sorted(absent, key=lambda row: (-row["seen"], row["name"])),
        earlier=[dict(id=run["id"], started=run["started"], complete=runs.complete(run)) for run, _ in earlier],
        new=sum(row["new"] for row in rows), routes=routing.metadata()["date"],
    )


def _saved(connections):
    """Keep just the destination fields needed by later comparisons."""
    kept = ("name", "scope", "asn", "proto", "port", "programs", "rx", "tx")
    return {key: {name: group[name] for name in kept}
            for key, group in destinations(connections).items()}


def load(store, run, against=None):
    """Read a run and report it against one chosen run or its earlier runs."""
    current = store.stamp(run)
    summary, connections = store.load(run)
    chosen = [against] if against else [past["id"] for past in store.earlier(summary)]
    earlier, compared = [], {}
    for identity in chosen:
        try:
            stamp, groups = store.compared(identity)
            if groups is None:
                past, rows = store.load(identity)
                groups = _saved(rows)
            else:
                past = store.summary(identity)
            earlier.append((past, groups))
            compared[identity] = (stamp, groups)
        except (ValueError, FileNotFoundError):
            if against:
                raise
    result = report(summary, connections, earlier)
    store.remember(run, current, compared)
    return result
