"""Offline dashboard input for the example renderer and Site traffic tests."""
from contextlib import redirect_stdout
from datetime import datetime, timezone
from io import StringIO
import ipaddress
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(sys.argv[1]).resolve()
NOW = int(datetime(2026, 12, 10, 14, 30, tzinfo=timezone.utc).timestamp())
sys.path.insert(0, str(ROOT / "qa"))


def offline(event, args):
    if event.startswith(("socket.", "subprocess.", "os.exec", "os.system", "os.posix_spawn")):
        raise RuntimeError("Dashboard fixtures must run offline")


sys.addaudithook(offline)
import fixture
import routing
import change_examples
import check_examples
import provider_examples
import map_examples
import run_examples
from platforms import replay
import traffic_examples


def packet_count(path):
    # The shared QA fixture also tests Packet Lab. Count only enhanced packet
    # blocks from its fixed, little-endian demo. No parser subprocesses needed.
    source = ROOT / "scope/Network-demo.pcapng"
    assert Path(path) == source and not source.is_symlink()
    data = source.read_bytes()
    pos = count = 0
    while pos < len(data):
        kind, size = struct.unpack_from("<II", data, pos)
        assert size >= 12 and size % 4 == 0 and pos + size <= len(data)
        count += int(kind == 6)
        pos += size
    return {"packets": count}


def read_synthetic():
    # The caller supplies a disposable HOME before importing any engine module.
    # Only the fixture's input samples reach the real SQLite engine and rules.
    with tempfile.TemporaryDirectory() as directory:
        fixture.QA = Path(directory)
        with patch.object(fixture.time, "time", return_value=NOW), \
             patch.object(replay, "analyze", packet_count), \
             patch.object(routing, "lookup", return_value=None), \
             redirect_stdout(StringIO()):
            fixture.create(host=replay)
        data = json.loads((fixture.QA / "fixture.json").read_text())
    return {key: data[key] for key in (
        "snapshot", "rules", "triage", "cases", "reviewEvidence", "publicEvidence", "investigate"
    )}


# Display aliases only. Keep the original synthetic socket scopes and alert
# thresholds. Classifying TEST-NET as real Internet activity would be wrong.
NAMES = {
    "Safari": "Loam Browser", "Spotify": "Fieldnote FM", "Mail": "Atlas Inbox",
    "Slack": "Trellis Chat", "Dropbox": "Rook Sync", "Visual Studio Code": "Cedar Edit",
    "Code": "Cedar Edit", "Terminal": "Pitch Shell", "Photos": "Prism Roll",
    "Finder": "Folio Shelf", "mDNSResponder": "Birch DNS", "Tailscale": "Arch Tunnel",
    "Xcode": "Cairn Build", "Messages": "Blink Relay", "Music": "Tide Sound",
}
V4 = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
V6 = re.compile(r"(?<![\da-f:])(?:[\da-f]{0,4}:){2,}[\da-f]{0,4}(?![\da-f:])", re.I)


def public_example(data):
    # Keep the real local snapshot date but discard the source link.
    for detail in data["cases"].values():
        assert detail["routes"].pop("url") == routing.URL
    raw = json.dumps(data, allow_nan=False, separators=(",", ":"))
    labels = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(NAMES, key=len, reverse=True))) + r")\b")
    clean = labels.sub(lambda m: NAMES[m[0]], raw)
    assert not labels.search(clean)
    # One-to-one mapping covers the short sessions generated inside fixture.py
    # as well as addresses embedded in notes and search keys.
    addresses = sorted(set(V4.findall(clean)) | set(V6.findall(clean)))
    aliases = {}
    for i, raw_address in enumerate(addresses, start=10):
        ip = ipaddress.ip_address(raw_address)
        if ip.version == 6:
            prefix = "2001:db8::"
        else:
            prefix = "192.0.2." if ip.is_global else "198.51.100."
        aliases[raw_address] = prefix + str(i)
    assert len(aliases) <= 245
    clean = V4.sub(lambda m: aliases[m[0]], clean)
    clean = V6.sub(lambda m: aliases[m[0]], clean)
    assert (set(V4.findall(clean)) | set(V6.findall(clean))) <= set(aliases.values())
    assert all(peer == "*" or peer not in clean for _, peer, *_ in fixture.SOCKETS)
    assert not re.search(r"(/Users/|/home/|/Applications/|/Library/|/private/|file://|https?://|@)", clean)
    return json.loads(clean)


def check(f):
    snapshot, queue = f["snapshot"], f["triage"]
    sample = snapshot["sample"]
    assert NOW == snapshot["now"] == sample["ts"] == snapshot["series"][-1]["t"]
    assert {a["app"] for a in snapshot["apps"]} == set(NAMES.values())
    assert sample["peers"] == sum(x["peer"] for x in sample["flows"]) == 21
    assert sample["listeners"] == sum(x["listen"] for x in sample["flows"]) == 3
    for metric, delta in (("down", "drx"), ("up", "dtx")):
        total = sum(i[delta] for i in sample["interfaces"] if i["kind"] == "physical")
        assert total == sum(x[delta] for x in sample["flows"] if x["interface"] == "en0")
        assert round(total / sample["elapsed"]) == sample[metric] == snapshot["series"][-1][metric]
        for app in snapshot["apps"]:
            assert app[metric] == sum(x[metric] for x in sample["flows"] if x["app"] == app["app"])
    assert snapshot["new"] == queue["noteCount"] == sum(len(g["notes"]) for g in queue["groups"])
    assert queue["total"] == len(queue["groups"])
    investigation = f["investigate"]
    totals = investigation["totals"]
    assert totals["apps"] == len(investigation["apps"]) == 14
    assert totals["destinations"] == len(investigation["destinations"]) == 60
    assert totals["alerts"] == len(investigation["signals"]) == 8
    assert totals["connections"] == sum(p["connections"] for p in investigation["destinations"])
    for direction in ("rx", "tx"):
        assert totals[direction] == sum(p[direction] for p in investigation["series"])
        assert totals[direction] == sum(p[direction] for p in snapshot["series"])
    top = queue["groups"][0]
    assert top["app"] == "Rook Sync" and {"burst", "spread"} <= {n["kind"] for n in top["notes"]}
    for note in top["notes"]:
        case = f["cases"][str(note["id"])]
        during = case["during"]
        assert during["coverage"] == 60 and during["samples"] == during["good"] == 20
        assert during["active"] == len({p["remote"] for p in case["peers"] if p["rx"] or p["tx"]})
        for direction in ("rx", "tx"):
            assert during[direction] == sum(p[direction] for p in case["peers"])
        assert not case["truncated"]
        assert (during["active"], during["new"]) == (40, 39)
        # Check per-address totals before rounding for display.
        new = [peer for peer in case["peers"] if peer["new"]]
        known = [peer for peer in case["peers"] if peer["new"] is False]
        assert len(new) == 39 and len(known) == 1
        assert sum(peer["tx"] for peer in new) == 175032
        assert known[0]["tx"] == 53855055
        assert during["tx"] == 54030087


if __name__ == "__main__":
    result = public_example(read_synthetic())
    check(result)
    result["traffic"] = traffic_examples.reports(NOW)
    result["runs"] = run_examples.reports(NOW)
    result["changes"] = change_examples.reports(NOW)
    result["map"] = map_examples.reports(NOW)
    result["check"] = check_examples.reports(NOW)
    result["provider"] = provider_examples.reports(NOW)
    print(json.dumps(result, allow_nan=False, separators=(",", ":")))
