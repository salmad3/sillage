"""Sillage active-site summary for the isolated, read-only native host.

The bridge supplies the browser, one validated hostname and a read transaction.
Only that browser's matching initiators and direct navigations qualify.
A matching request does not prove which tab made it. No socket, DNS, browser
history or filesystem APIs are used here.
"""

from functools import lru_cache
import ipaddress
import json
import re

_SECONDS = 300
_ROWS = 64
_MAX_INT = (1 << 53) - 1
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_LOCAL = (
    ".local", ".internal", ".localhost", ".lan", ".home",
    ".home.arpa", ".localdomain", ".intranet", ".corp",
)
# This file loads alone under python -IBS. Restrict exported codes to the same
# vocabulary as the native bridge even if a damaged DB contains arbitrary text.
_SIGNALS = frozenset({
    "HTTP_RESPONSE", "HTTP_REDIRECT",
    "ERR_CERT_COMMON_NAME_INVALID", "ERR_CERT_DATE_INVALID",
    "ERR_CERT_AUTHORITY_INVALID", "ERR_CERT_CONTAINS_ERRORS",
    "ERR_CERT_NO_REVOCATION_MECHANISM", "ERR_CERT_UNABLE_TO_CHECK_REVOCATION",
    "ERR_CERT_REVOKED", "ERR_CERT_INVALID", "ERR_CERT_WEAK_SIGNATURE_ALGORITHM",
    "ERR_CERT_WEAK_KEY", "ERR_CERT_NAME_CONSTRAINT_VIOLATION",
    "ERR_CERT_VALIDITY_TOO_LONG", "ERR_CERT_KNOWN_INTERCEPTION_BLOCKED",
    "ERR_SSL_PROTOCOL_ERROR", "ERR_SSL_VERSION_OR_CIPHER_MISMATCH",
    "ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN",
})
_PATTERNS = frozenset({
    "", "interception", "revoked", "pin", "cluster", "fallback", "repeat", "redirect",
})


def _dns(host):
    return (
        type(host) is str and 3 <= len(host) <= 253 and "." in host
        and not host.endswith(_LOCAL)
        and not re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]*)", host.rsplit(".", 1)[-1])
        and all(_LABEL.fullmatch(s) for s in host.split("."))
    )


def _ip(raw):
    if type(raw) is not str or len(raw) > 45 or "%" in raw:
        return ""
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return ""
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.version == 6 and ((int(ip) >> 125) != 1 or ip.sixtofour or ip.teredo):
        return ""
    return str(ip) if ip.is_global and not ip.is_multicast else ""


def _port(number):
    return type(number) is int and 1 <= number <= 65535


def _status(db, result):
    tables = {r[0] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('readings','settings')"
    )}
    if "readings" in tables:
        sample = db.execute(
            "SELECT max(t) FROM readings WHERE t BETWEEN ? AND ?",
            (result["end"] - 604800, result["end"]),
        ).fetchone()[0]
        if type(sample) is int and sample > 0:
            result["sampled"] = sample
    if "settings" not in tables:
        return
    saved = db.execute("SELECT value FROM settings WHERE key='transport'").fetchone()
    if saved is None:
        result.update(checks=True, limitedChecks=False)
        return
    if type(saved[0]) is not str or len(saved[0]) > 2048:
        return
    try:
        cfg = json.loads(saved[0])
    except (ValueError, RecursionError):
        return
    if type(cfg) is not dict:
        return
    limits = {"hosts": (2, 20), "repeat": (2, 20), "window": (30, 1800)}
    for key, value in cfg.items():
        if key in limits:
            low, high = limits[key]
            if type(value) is not int or not low <= value <= high:
                return
        elif key not in ("enabled", "alerts", "cert", "tls", "http", "redirect") or type(value) is not bool:
            return
    result["checks"] = cfg.get("enabled", True)
    result["limitedChecks"] = not all(
        cfg.get(k, True) for k in ("enabled", "cert", "tls", "redirect")
    )


def _empty(host):
    return dict(
        host=host, first=0, last=0, rx=0, tx=0, connections=0, sharedConnections=0,
        matches=0, navigations=0, flags=0, signals=0, truncated=False,
    )


def _touch(row, t):
    row["first"] = min(row["first"] or t, t)
    row["last"] = max(row["last"], t)


def _row(groups, host, t, port):
    row = groups.get(host)
    if row is None:
        row = groups[host] = dict(
            _empty(host), ips=set(), ports=set(), events=[], assigned=set(), shared=[]
        )
    _touch(row, t)
    if len(row["ports"]) < 5:
        row["ports"].add(port)
    elif port not in row["ports"]:
        row["truncated"] = True
    return row


# Other origins on the same endpoint can disqualify a socket. Redact their
# hostnames and initiators inside SQLite. Never broaden the scope to sibling
# domains, suffixes, whole profiles, or a site appearing only as a third party.
_SITE = """((kind='site' AND source=:active)
         OR (kind='navigation' AND source='' AND host=:active))"""
_ENDPOINTS = f"""
WITH endpoints AS (
  SELECT DISTINCT ip,port FROM browser_events
  WHERE app=:app AND tick BETWEEN :start AND :end AND t BETWEEN :start AND tick AND {_SITE}
)
"""
_REPORTS = _ENDPOINTS + f"""
SELECT tick,ip,port,t,CASE WHEN t BETWEEN :start AND tick AND {_SITE} THEN host END,
       kind='navigation'
FROM browser_events
WHERE app=:app AND tick BETWEEN :start AND :end AND (ip,port) IN (SELECT ip,port FROM endpoints)
ORDER BY tick DESC LIMIT 100001
"""
_CLIPS = _ENDPOINTS + """
SELECT tick,ip,port FROM browser_clips
WHERE app=:app AND tick BETWEEN :start AND :end
  AND (mixed_host OR reason IN ('unknown','conflict'))
  AND (ip,port) IN (SELECT ip,port FROM endpoints)
LIMIT 100001
"""
_DELTAS = _ENDPOINTS + """
SELECT d.t,d.session,c.remote,c.rport,d.rx,d.tx
FROM socket_delta d JOIN detail_ticks v ON v.t=d.t JOIN connections c ON c.id=d.session
WHERE d.t BETWEEN :start AND :end AND c.app=:app AND c.scope='Internet'
  AND (d.rx>0 OR d.tx>0) AND d.rx>=0 AND d.tx>=0
  AND c.rport IN (SELECT port FROM endpoints)
  AND (instr(c.remote,':')>0 OR (c.remote,c.rport) IN (SELECT ip,port FROM endpoints))
LIMIT 100001
"""
_CHECKS = f"""
SELECT t,host,port,signal,pattern FROM transport_events
WHERE app=:app AND tick BETWEEN :start AND :end AND t BETWEEN :start AND tick AND {_SITE}
ORDER BY (pattern!='') DESC,t DESC,host,signal LIMIT 20001
"""


def _bounded(db, statement, args, cap):
    for index, row in enumerate(db.execute(statement, args)):
        if index == cap:
            # Omitting a conflicting observation could misattribute traffic.
            raise ValueError("Activity exceeds the popup observation limit.")
        yield row


def _sockets(db, args, result, groups):
    # Each bucket is a single tick, IP and port. The request count never
    # multiplies byte deltas. A session seen with another site OR destination
    # in any matching poll in this interval is ineligible throughout.
    canonical = lru_cache(maxsize=4096)(_ip)
    buckets, owners = {}, {}
    for tick, ip, port, t, dest, nav in _bounded(db, _REPORTS, args, 100000):
        if type(tick) is not int or not _port(port) or not canonical(ip) or canonical(ip) != ip:
            continue
        events, samples = buckets.setdefault((tick, ip, port), ([], []))
        if type(t) is not int or not (_dns(dest) or (dest and canonical(dest) == dest)):
            dest = None
        events.append((dest, t, nav))
    if not buckets:
        return
    eligible = {}
    for key, (events, _) in buckets.items():
        dest = events[0][0]
        if dest and all(other == dest for other, _, _ in events):
            eligible[key] = dest
    # A new helper can be paired with a database from before this table
    # existed. A partial poll can only veto eligibility, never add a match.
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='browser_clips'").fetchone():
        for tick, ip, port in _bounded(db, _CLIPS, args, 100000):
            eligible.pop((tick, ip, port), None)
    for t, sid, ip, port, rx, tx in _bounded(db, _DELTAS, args, 100000):
        key = t, canonical(ip), port
        if key not in buckets:
            continue
        if (type(t) is not int or type(sid) is not str or not sid
                or type(rx) is not int or type(tx) is not int):
            raise ValueError("Invalid sample.")
        dest = eligible.get(key)
        buckets[key][1].append((sid, rx, tx))
        if owners.setdefault(sid, dest) != dest:
            owners[sid] = None

    identified, unclear = set(), set()
    for (tick, ip, port), (events, samples) in buckets.items():
        if not samples:
            continue
        names = set()
        for dest, t, nav in events:
            if not dest:
                continue
            names.add(dest)
            row = _row(groups, dest, t, port)
            if len(row["ips"]) < 5:
                row["ips"].add(ip)
            elif ip not in row["ips"]:
                row["truncated"] = True
            row["matches"] += 1
            row["navigations"] += int(bool(nav))
        if not names:
            continue
        sid, rx, tx = samples[0]
        owner = owners[sid]
        if len(samples) == 1 and owner:
            row = groups[owner]
            row["assigned"].add(sid)
            identified.add(sid)
            row["rx"] += rx
            row["tx"] += tx
            result["series"][(tick - args["start"]) // 10] += rx + tx
        else:
            unclear.update(s for s, _, _ in samples)
            for name in names:
                # Save references, never a cross-product of hosts × sessions.
                groups[name]["shared"].append(samples)
    result["connections"] = len(identified)
    result["sharedConnections"] = len(unclear - identified)


def _signals(db, args, groups):
    for t, dest, port, signal, pattern in _bounded(db, _CHECKS, args, 20000):
        if (type(t) is not int or not _dns(dest) or not _port(port)
                or signal not in _SIGNALS or pattern not in _PATTERNS):
            continue
        row = _row(groups, dest, t, port)
        row["signals"] += 1
        row["flags"] += int(bool(pattern))
        if len(row["events"]) < 4:
            row["events"].append(dict(t=t, signal=signal, pattern=pattern, port=port))
        else:
            row["truncated"] = True


def read_site(db, host, now, app):
    """Summarize one exact public DNS name in the calling browser for 300 seconds."""
    if (type(app) is not str or not app or not _dns(host)
            or type(now) is not int or not _SECONDS <= now <= _MAX_INT):
        raise ValueError("Invalid browser, active site or time.")
    result = dict(
        _empty(host), enabled=False, checks=False, limitedChecks=True, sampled=0,
        start=now - _SECONDS + 1, end=now, series=[0] * 30, total=0, rows=[],
    )
    pref = db.execute("SELECT val FROM prefs WHERE key='brave'").fetchone()
    if pref is None or pref[0] != 1:
        return result
    result["enabled"] = True
    _status(db, result)
    args = dict(app=app, active=host, start=result["start"], end=now)
    groups = {}
    _sockets(db, args, result, groups)
    _signals(db, args, groups)
    for row in groups.values():
        _touch(result, row["first"])
        _touch(result, row["last"])
        for field in ("rx", "tx", "matches", "navigations", "signals", "flags"):
            result[field] += row[field]
    if result["rx"] + result["tx"] > _MAX_INT:
        raise ValueError("Traffic total exceeds display precision.")
    result["total"] = len(groups)
    result["truncated"] = len(groups) > _ROWS
    ranked = sorted(groups.values(), key=lambda r: (
        not r["flags"], not r["signals"], -r["rx"]-r["tx"], -r["last"], r["host"]
    ))
    for row in ranked[:_ROWS]:
        sessions = row.pop("assigned")
        row["connections"] = len(sessions)
        shared = {sid for samples in row.pop("shared") for sid, _, _ in samples}
        row["sharedConnections"] = len(shared - sessions)
        row["ips"] = sorted(row["ips"])
        row["ports"] = sorted(row["ports"])
        result["rows"].append(row)
    if len(json.dumps(result, allow_nan=False)) > 120 * 1024:
        raise ValueError("Activity exceeds the popup response limit.")
    return result
