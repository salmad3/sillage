"""Offline capture import. Only bounded, projected metadata crosses the UI bridge."""

import atexit
import ipaddress
import json
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from pathlib import Path

WIRESHARK = Path("/Applications/Wireshark.app/Contents/MacOS")
ZEEK = Path.home() / ".local/opt/zeek-9.0.2/bin/zeek"
SANDBOX = Path("/usr/bin/sandbox-exec")
MAX_INPUT = 50 * 1024 ** 2
MAX_PACKETS = 250_000
MAX_FLOWS = 1_000
MAX_EVENTS = 250
MAX_LOGS = 96 * 1024 ** 2
MAX_RECORD = 1024 ** 2
TIMEOUT = 40
UNKNOWN = ("Unknown", 0)
MAGIC = {bytes.fromhex(m) for m in ("0a0d0d0a", "d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d")}
_busy = threading.Lock()
_closing = threading.Event()

# Restrict each offline parser, including its plugins, independently of the UI.
PROFILE = """(version 1)
(allow default)
(deny network*)
(deny file-write*)
(allow file-write* (subpath (param "TRACEDIR")) (literal "/dev/null"))
"""
# A small exec wrapper avoids preexec_fn in the multi-threaded dashboard process.
LIMITS = """import os, resource, sys
for kind, limit in [(resource.RLIMIT_FSIZE, 56*1024**2), (resource.RLIMIT_CPU, 25),
                    (resource.RLIMIT_CORE, 0)]:
    resource.setrlimit(kind, (limit, limit))
os.execv(sys.argv[1], sys.argv[1:])
"""


def _shutdown():
    # The UI closes its pipe on exit. Give the daemon worker time to stop the
    # current parser and remove the private copy before Python exits.
    _closing.set()
    if _busy.acquire(timeout=1):
        _busy.release()


def _check(deadline):
    if _closing.is_set():
        raise ValueError("Trace import canceled.")
    if time.monotonic() >= deadline:
        raise ValueError("Trace analysis timed out. Try a shorter capture.")


def _copy_capture(path, destination, deadline):
    """Read through one non-following descriptor and never give the parsers a user path."""
    _check(deadline)
    if not path.is_absolute() or path.suffix.lower() not in {".pcap", ".pcapng"}:
        raise ValueError("Select a local .pcap or .pcapng file.")
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Select a regular capture file. Links and devices are unsupported.")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_INPUT:
            raise ValueError("Select a regular capture file of at most 50 MiB.")
        magic = source.read(4)
        if magic not in MAGIC:
            raise ValueError("The selected file is not an uncompressed pcap or pcapng trace.")
        with destination.open("xb") as target:
            target.write(magic)
            remaining = info.st_size - len(magic)
            while remaining > 0:
                _check(deadline)
                data = source.read(min(remaining, 1024 ** 2))
                if not data:
                    raise ValueError("The capture changed during import. Select a completed file.")
                target.write(data)
                remaining -= len(data)
        final = os.fstat(source.fileno())
        if (final.st_size, final.st_mtime_ns) != (info.st_size, info.st_mtime_ns):
            raise ValueError("The capture changed during import. Select a completed file.")


def _check_logs(root):
    # A parser may finish between polls. Check its final output as well.
    total = 0
    for log in root.glob("*.log"):
        if not stat.S_ISREG((info := log.lstat()).st_mode):
            raise ValueError("Unexpected trace log format.")
        total += info.st_size
        if total > MAX_LOGS:
            raise ValueError("Trace analysis exceeded the log limit. Try a shorter capture.")


def _run(root, deadline, binary, args, output=None):
    _check(deadline)
    if not os.access(binary, os.X_OK):
        raise ValueError(f"{binary.name} is unavailable. Check the Wireshark and Zeek installations.")
    if not os.access(SANDBOX, os.X_OK):
        raise ValueError("macOS parser isolation is unavailable. Trace import is disabled.")
    env = dict(HOME=str(root), TMPDIR=str(root), PATH="/usr/bin:/bin",
               LANG="C", LC_ALL="C", ZEEK_DNS_FAKE="1", WIRESHARK_CONFIG_DIR=str(root))
    cmd = [sys.executable, "-I", "-S", "-c", LIMITS, str(SANDBOX),
           "-D", "TRACEDIR=" + str(root), "-p", PROFILE, str(binary), *args]
    with open(root / output if output else os.devnull, "wb") as stdout:
        with subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.DEVNULL,
                              stdout=stdout, stderr=subprocess.DEVNULL) as child:
            try:
                while child.poll() is None:
                    _check(deadline)
                    if binary == ZEEK:
                        _check_logs(root)
                    try:
                        child.wait(timeout=0.1)
                    except subprocess.TimeoutExpired:
                        pass
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
            _check(deadline)
            if binary == ZEEK:
                _check_logs(root)
            if child.returncode:
                raise ValueError(f"{binary.name} could not process this capture. Try a smaller, "
                                 "complete trace from a single interface.")


def _text(value, length):
    return "".join(c for c in str(value or "") if not unicodedata.category(c).startswith("C"))[:length]


def _number(value):
    try:
        return max(0, min(int(value), 2 ** 53 - 1))
    except (TypeError, ValueError, OverflowError):
        return 0


def _seconds(value):
    try:
        n = float(value)
        return round(n, 6) if math.isfinite(n) and n > 0 else 0.0
    except (TypeError, ValueError):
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
    value = str(value or "")
    if len(value) > 261:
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


def _owners(path, deadline):
    owners = {}
    with path.open("rb") as stream:
        while raw := stream.readline(MAX_RECORD + 1):
            _check(deadline)
            if len(raw) > MAX_RECORD:
                raise ValueError("Oversized process metadata. Try a smaller trace.")
            fields = raw.decode("utf-8", "replace").rstrip("\r\n").split("\t")
            if len(fields) != 10:
                continue
            name, pid, a4, b4, a6, b6, ta, tb, ua, ub = fields
            if bool(a4) == bool(a6) or bool(ta) == bool(ua):
                continue
            a, b = _ip(a4 or a6), _ip(b4 or b6)
            if not (a and b and len(ta or ua) <= 5 and len(tb or ub) <= 5
                    and (ta or ua).isdecimal() and (tb or ub).isdecimal()):
                continue
            key = _key("TCP" if ta else "UDP", a, ta or ua, b, tb or ub)
            # Multiple process blocks, tuple reuse by different PIDs and multicast
            # ambiguity must not be turned into an assertion about either app.
            candidate = UNKNOWN
            if len(pid) <= 10 and pid.isdecimal() and 0 < int(pid) < 2 ** 32 and name and not re.search(r'[,/\\@<>:]', name):
                candidate = (_text(name, 96) or UNKNOWN[0], int(pid))
            owners[key] = candidate if owners.get(key, candidate) == candidate else UNKNOWN
    return owners


def _records(root, log, limit, warnings, deadline):
    path = root / (log + ".log")
    if not path.exists():
        return
    with path.open("rb") as stream:
        for index in range(limit + 1):
            _check(deadline)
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
                    _check(deadline)
                    row = stream.readline(MAX_RECORD + 1)
                continue
            rec = json.loads(row)
            if not isinstance(rec, dict):
                raise ValueError("Unexpected trace log format.")
            yield rec


def _project(root, owners, result, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + TIMEOUT
    warnings = result["warnings"]
    seen = {}
    gaps, gap_bytes, midstream = 0, 0, 0
    for rec in _records(root, "conn", MAX_FLOWS, warnings, deadline):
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
        seen[uid] = flow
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
    for log in ("dns", "ssl", "http"):
        for rec in _records(root, log, MAX_EVENTS, warnings, deadline):
            flow = seen.get(rec.get("uid"))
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
                method = method if re.fullmatch(r"[A-Z-]{1,24}", method) else ""
                result["http"].append(dict(app=app, host=host, method=method,
                                           status=_number(rec.get("status_code"))))
            if flow and not flow["host"]:
                flow["host"] = host
    if not seen:
        warnings.append("Zeek found no supported IP connections in this capture.")
    elif all(not v["pid"] for v in seen.values()):
        warnings.append("No unambiguous process metadata was available. App names are unknown.")
    elif any(not v["pid"] for v in seen.values()):
        warnings.append("Some connections have missing or conflicting process metadata.")


def _analyze(path):
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("Select a valid capture file.")
    capture = Path(path)
    deadline = time.monotonic() + TIMEOUT
    try:
        with tempfile.TemporaryDirectory(prefix="macscope-") as temp:
            atexit.register(_shutdown)
            root = Path(temp).resolve()
            _copy_capture(capture, root / "input", deadline)
            _run(root, deadline, WIRESHARK / "capinfos",
                 ["-T", "-r", "-c", "-d", "-u", "-E", "-t", "-N", "input"], "stats")
            parts = (root / "stats").read_text().strip().split("\t")
            if len(parts) != 6 or parts[1] not in {"pcapng", "pcap"}:
                raise ValueError("Unsupported trace format. Select a pcap or pcapng file.")
            if "per-packet" in parts[2].lower():
                raise ValueError("Mixed link types are unsupported. Export one interface in Wireshark.")
            packets = _number(parts[3])
            if packets == 0 or packets > MAX_PACKETS:
                raise ValueError("Select a capture with 1 to 250,000 packets.")
            result = dict(filename=_text(capture.name, 255), packets=packets, bytes=_number(parts[4]),
                          duration=_seconds(parts[5]), flows=[], dns=[], tls=[], http=[], warnings=[])
            owners = {}
            source = "input"
            if parts[1] == "pcapng":
                fields = "frame.process.name frame.process.pid ip.src ip.dst ipv6.src ipv6.dst "
                fields += "tcp.srcport tcp.dstport udp.srcport udp.dstport"
                args = ["-n", "-r", "input", "-Y", "frame.process.name", "-T", "fields"]
                args.extend(item for name in fields.split() for item in ("-e", name))
                _run(root, deadline, WIRESHARK / "tshark", args, "owners")
                owners = _owners(root / "owners", deadline)
                _run(root, deadline, WIRESHARK / "editcap", ["-F", "pcap", "input", "converted.pcap"])
                source = "converted.pcap"
            # Host captures commonly include checksum offload artifacts.
            _run(root, deadline, ZEEK, ["-C", "-r", source, "LogAscii::use_json=T"])
            _project(root, owners, result, deadline)
            return result
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Unable to read this capture locally. Check permissions and file integrity.") from exc


def analyze(path: str) -> dict:
    """Return a metadata summary. The originator is 'local' even for inbound flows."""
    if not _busy.acquire(blocking=False):
        raise ValueError("A trace is already being imported. Wait for it to finish.")
    try:
        return _analyze(path)
    finally:
        atexit.unregister(_shutdown)
        _busy.release()
