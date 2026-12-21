"""Project Wireshark and Zeek output into the bounded Packet Lab schema.

The platform host owns paths and process isolation. This module accepts
only bytes or already opened binary streams and never opens an analyzer log.
"""

from io import BytesIO
import ipaddress
import json
import math
import re

MAX_INPUT = 50 * 1024 ** 2
MAX_PACKETS = 250_000
MAX_FLOWS = 1_000
MAX_EVENTS = 250
MAX_LOGS = 96 * 1024 ** 2
MAX_RECORD = 1024 ** 2
TIMEOUT = 40
UNKNOWN = ("Unknown", 0)
MAGIC = {bytes.fromhex(m) for m in ("0a0d0d0a", "d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d")}
LOGS = ("conn", "dns", "ssl", "http")


def capinfos_args(source="input"):
    return ["-T", "-r", "-c", "-d", "-u", "-E", "-t", "-N", source]


def tshark_args(source="input"):
    fields = ("frame.process.name", "frame.process.pid", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
              "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport")
    args = ["-n", "-r", source, "-Y", "frame.process.name", "-T", "fields"]
    args.extend(item for field in fields for item in ("-e", field))
    return args


def editcap_args(source="input", destination="converted.pcap"):
    return ["-F", "pcap", source, destination]


def zeek_args(source):
    # Host captures commonly include checksum offload artifacts.
    return ["-C", "-r", source, "LogAscii::use_json=T"]


def _text(value, length):
    if not isinstance(value, str):
        return ""
    return "".join(c for c in value[:length] if c.isprintable())


def _number(value):
    try:
        return max(0, min(int(value), 2 ** 53 - 1))
    except (TypeError, ValueError, OverflowError):
        return 0


def _seconds(value):
    try:
        n = float(value)
        return round(n, 6) if math.isfinite(n) and n > 0 else 0.0
    except (TypeError, ValueError, OverflowError):
        return 0.0


def _ip(value):
    # A zone identifier can contain arbitrary text, including a DNS TXT
    # answer. Zeek's numeric address fields do not need interface suffixes.
    if not isinstance(value, str) or len(value) > 45 or "%" in value:
        return ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ""


def _host(value):
    """Accept only a hostname or address, never a URL, userinfo or path."""
    if not isinstance(value, str) or len(value) > 261:
        return ""
    if value.startswith("["):
        match = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::[0-9]{1,5})?", value)
        return _ip(match.group(1)) if match else ""
    if value.count(":") > 1:
        return _ip(value)
    value = re.sub(r":\d{1,5}$", "", value)
    return value if re.fullmatch(r"[a-zA-Z0-9_.-]{1,254}", value) else ""


def _key(proto, a, port_a, b, port_b):
    # Both directions of one exact transport tuple share an owner.
    return (proto, *sorted(((a, int(port_a)), (b, int(port_b)))))


def stats(raw, filename):
    """Read the one tab-separated row selected by capinfos_args."""
    if not raw or len(raw) > MAX_RECORD or len(raw.splitlines()) != 1:
        raise ValueError("Invalid capture statistics.")
    parts = raw.decode("utf-8", "replace").rstrip("\r\n").split("\t")
    if len(parts) != 6 or parts[1] not in {"pcapng", "pcap", "nsecpcap"}:
        raise ValueError("Unsupported trace format. Select a pcap or pcapng file.")
    if "per-packet" in parts[2].lower():
        raise ValueError("Mixed link types are unsupported. Export one interface in Wireshark.")
    if not all(re.fullmatch("[0-9]{1,20}", field) for field in parts[3:5]):
        raise ValueError("Invalid capture statistics.")
    packets = int(parts[3])
    if not 1 <= packets <= MAX_PACKETS:
        raise ValueError("Select a capture with 1 to 250,000 packets.")
    result = dict(filename=_text(filename, 255), packets=packets, bytes=_number(parts[4]),
                  duration=_seconds(parts[5]), flows=[], dns=[], tls=[], http=[], warnings=[])
    # Wireshark labels nanosecond-resolution classic PCAP separately.
    return result, "pcap" if parts[1] == "nsecpcap" else parts[1]


def _stream(raw):
    return BytesIO(raw) if isinstance(raw, (bytes, bytearray, memoryview)) else raw


def owners(raw, check=lambda: None):
    """Read process metadata using only exact, unambiguous transport tuples."""
    stream = _stream(raw)
    owners = {}
    for index in range(MAX_PACKETS + 1):
        check()
        row = stream.readline(MAX_RECORD + 1)
        if not row:
            break
        if index == MAX_PACKETS or len(row) > MAX_RECORD:
            raise ValueError("Oversized process metadata. Try a smaller trace.")
        fields = row.decode("utf-8", "replace").rstrip("\r\n").split("\t")
        if len(fields) != 10:
            continue
        name, pid, a4, b4, a6, b6, ta, tb, ua, ub = fields
        if bool(a4 or b4) == bool(a6 or b6) or bool(ta or tb) == bool(ua or ub):
            continue
        a, b = _ip(a4 or a6), _ip(b4 or b6)
        ports = ta or ua, tb or ub
        if not (a and b and all(re.fullmatch("[0-9]{1,5}", p) and int(p) <= 65535 for p in ports)):
            continue
        key = _key("TCP" if ta else "UDP", a, ports[0], b, ports[1])
        # Multiple process blocks, tuple reuse by different PIDs and multicast
        # ambiguity must not be turned into an assertion about either app.
        candidate = UNKNOWN
        if (re.fullmatch("[0-9]{1,10}", pid) and 0 < int(pid) < 2 ** 32
                and name and name.isprintable() and not re.search(r'[,/\\@<>:]', name)):
            candidate = (name[:96], int(pid))
        owners[key] = candidate if owners.get(key, candidate) == candidate else UNKNOWN
    return owners


def _records(logs, log, limit, warnings, check):
    if log not in logs:
        return
    stream = _stream(logs[log])
    for index in range(limit + 1):
        check()
        row = stream.readline(MAX_RECORD + 1)
        if not row:
            break
        if index == limit:
            warnings.append(f"Showing the first {limit:,} records from {log}.log.")
            break
        if len(row) > MAX_RECORD:
            if "An oversized log entry was skipped." not in warnings:
                warnings.append("An oversized log entry was skipped.")
            while row and not row.endswith(b"\n"):
                check()
                row = stream.readline(MAX_RECORD + 1)
            continue
        try:
            rec = json.loads(row)
        except (ValueError, RecursionError):
            raise ValueError("Unexpected trace log format.") from None
        if not isinstance(rec, dict):
            raise ValueError("Unexpected trace log format.")
        yield rec


def project(logs, owners, result, check=lambda: None):
    """Add the four approved log projections to a summary, in place."""
    warnings = result["warnings"]
    seen = {}
    gaps, gap_bytes, midstream = 0, 0, 0
    for rec in _records(logs, "conn", MAX_FLOWS, warnings, check):
        proto = _text(rec.get("proto"), 16).upper()
        a, b = _ip(rec.get("id.orig_h")), _ip(rec.get("id.resp_h"))
        port_a, port_b = _number(rec.get("id.orig_p")), _number(rec.get("id.resp_p"))
        app, pid = owners.get(_key(proto, a, port_a, b, port_b), UNKNOWN)
        uid = _text(rec.get("uid"), 64)
        flow = dict(uid=uid, app=app, pid=pid, proto=proto, local=a, lport=port_a,
                    remote=b, rport=port_b, service=_text(rec.get("service"), 64),
                    state=_text(rec.get("conn_state"), 16), duration=_seconds(rec.get("duration")),
                    tx=_number(rec.get("orig_ip_bytes")), rx=_number(rec.get("resp_ip_bytes")), host="")
        result["flows"].append(flow)
        # Only a unique, complete log key can establish an event's owner.
        if uid and uid == rec.get("uid"):
            seen[uid] = flow if uid not in seen else None
        missing = _number(rec.get("missed_bytes"))
        if missing:
            gaps += 1
            gap_bytes += missing
        if proto == "TCP" and flow["state"] == "OTH":
            midstream += 1
    if gaps:
        noun = "connection" if gaps == 1 else "connections"
        unit = "byte" if gap_bytes == 1 else "bytes"
        warnings.append(f"Zeek reported {gap_bytes:,} missing {unit} across {gaps:,} {noun}. "
                        "Protocol details may be incomplete.")
    if midstream:
        noun = "connection" if midstream == 1 else "connections"
        warnings.append(f"Zeek saw only midstream traffic for {midstream:,} TCP {noun}. "
                        "Check the endpoints before relying on direction.")
    for log in LOGS[1:]:
        for rec in _records(logs, log, MAX_EVENTS, warnings, check):
            uid = rec.get("uid")
            flow = seen.get(uid) if isinstance(uid, str) else None
            app = flow["app"] if flow else UNKNOWN[0]
            if log == "dns":
                host = _host(rec.get("query"))
                # TXT and other free-form records can also look like IPs.
                # Project answers only for address questions.
                answers = []
                raw = rec.get("answers")
                if rec.get("qtype") in (1, 28) and isinstance(raw, list):
                    answers = [addr for addr in map(_ip, raw[:32]) if addr]
                result["dns"].append(dict(app=app, query=host, answers=answers,
                                          status=_text(rec.get("rcode_name"), 32)))
            elif log == "ssl":
                host = _host(rec.get("server_name"))
                result["tls"].append(dict(app=app, host=host, version=_text(rec.get("version"), 32)))
            else:
                host = _host(rec.get("host"))
                method = rec.get("method", "")
                method = method if isinstance(method, str) and re.fullmatch(r"[A-Z-]{1,24}", method) else ""
                result["http"].append(dict(app=app, host=host, method=method,
                                           status=_number(rec.get("status_code"))))
            if flow and not flow["host"]:
                flow["host"] = host
    if not result["flows"]:
        warnings.append("Zeek found no supported IP connections in this capture.")
    elif all(not v["pid"] for v in result["flows"]):
        warnings.append("No unambiguous process metadata was available. App names are unknown.")
    elif any(not v["pid"] for v in result["flows"]):
        warnings.append("Some connections have missing or conflicting process metadata.")
