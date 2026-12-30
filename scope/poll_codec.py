"""Private restart records contain only the counters and identities history uses."""

import json
import re
import zlib

MAX_RAW = 32 * 1024 * 1024
MAX_PACKED = 16 * 1024 * 1024
_FLAGS = ("network", "processes", "interfaces", "networkRates", "physicalRates", "gap")
_OWNER = ("pid", "name", "app", "started")
_TASK = _OWNER + ("ppid", "cpu", "rss")
_FLOW = _OWNER + ("proto", "local", "lport", "remote", "rport", "interface", "state", "drx", "dtx")
_INVALID_TEXT = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")
_TEXT = ("app", "name", "id", "lifetime", "interface", "state", "local", "remote")


def _valid(key, value):
    if value is None:
        return key in ("rtt", "usedRam", "system")
    if key in _TEXT:
        return type(value) is str and len(value) <= 512 and not _INVALID_TEXT.search(value)
    if key in _FLAGS or key in ("closed", "system"):
        return type(value) is bool
    if key == "proto":
        return value in ("TCP", "UDP")
    if key in ("ts", "elapsed", "socketElapsed", "cpu", "rtt"):
        return type(value) in (float, int) and 0 <= value < 2**53
    if type(value) is not int:
        return False
    if key == "family":
        return value in (4, 6)
    if key in ("lport", "rport"):
        return 0 <= value <= 65535
    if key == "pid":  # Darwin can report an unattributed socket with a negative PID.
        return -(2**31) <= value < 2**32
    return 0 <= value < 2**63


def _fields(row, required, optional=()):
    result = {k: row[k] for k in required}
    result.update((k, row[k]) for k in optional if k in row)
    if not all(_valid(k, v) for k, v in result.items()):
        raise ValueError("Invalid poll field.")
    return result


def _project(sample):
    try:
        result = _fields(sample, ("ts", "elapsed"), ("socketElapsed",))
        result["processes"] = [_fields(p, _TASK, ("lifetime", "system")) for p in sample["processes"]]
        result["flows"] = [_fields(f, _FLOW, ("family", "id", "lifetime", "closed", "rtt"))
                           for f in sample["flows"]]
        result["sources"] = _fields(sample.get("sources", {}), (), _FLAGS)
        if "network" not in result["sources"] and any(
                "socket sample unavailable" in w.lower() for w in sample.get("warnings", [])):
            result["sources"]["network"] = False
        result["system"] = _fields(sample["system"], ("cpu", "usedRam"))
        # Only the physical total is stored. Adapter aliases can contain personal text.
        links = [_fields(i, ("drx", "dtx")) for i in sample.get("interfaces", []) if i["kind"] == "physical"]
        result["interfaces"] = []
        if links:
            total = {k: sum(i[k] for i in links) for k in ("drx", "dtx")}
            result["interfaces"].append(dict(_fields(total, ("drx", "dtx")), kind="physical"))
        return result
    except (AttributeError, TypeError, KeyError) as exc:
        raise ValueError("Invalid poll structure.") from exc


def pack(sample):
    raw = json.dumps(_project(sample), separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(raw) > MAX_RAW:
        raise ValueError("Poll too large.")
    data = zlib.compress(raw, 1)
    if len(data) > MAX_PACKED:
        raise ValueError("Compressed poll too large.")
    return data


def unpack(blob):
    if type(blob) is not bytes or len(blob) > MAX_PACKED:
        raise ValueError("Invalid compressed poll.")
    stream = zlib.decompressobj()
    try:
        raw = stream.decompress(blob, MAX_RAW + 1)
        if len(raw) > MAX_RAW or not stream.eof or stream.unused_data:
            raise ValueError("Invalid compressed poll.")
        sample = json.loads(raw)
    except (zlib.error, RecursionError) as exc:
        raise ValueError("Damaged poll.") from exc
    if _project(sample) != sample:
        raise ValueError("Unexpected fields in poll.")
    # Aggregate also builds live display totals, which are never replayed.
    for flow in sample["flows"]:
        flow.update(rx=0, tx=0)
    for link in sample["interfaces"]:
        link["name"] = "physical"
    return sample
