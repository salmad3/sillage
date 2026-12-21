"""Compare the loaded protocol registries with the pinned Mac installation."""

import hashlib
from pathlib import Path
import re
import sys
import tempfile
import time


# TShark 5.0.1 protocol filter names (including duplicate registrations)
# and Zeek 9.0.2 enabled protocol, packet and file analyzers, by category.
# Run this file on a Mac with the reference tools to verify a version bump.
REFERENCE = {
    "tshark": (3250, "db189f641167f026ee72a232209064884739b1e83ae87a9e36ae739e79167003"),
    "zeek": (123, "99b5adb5455093ed39906ed3ba95030c50d3db8f3a99ff261a814254d22f1e2a"),
}
ARGS = {"tshark": ["-G", "protocols"], "zeek": ["-NN"]}


def names(tool, data):
    text = data.decode("utf-8", "replace").replace("\r\n", "\n")
    if tool == "tshark":
        return sorted(line.split("\t")[2] for line in text.splitlines())
    rows = re.findall(r"^    \[((?:File |Packet )?Analyzer)\] (\S+) .*enabled\)$", text, re.M)
    return sorted(f"{kind} {name}" for kind, name in rows)


def check(tool, data):
    registry = names(tool, data)
    digest = hashlib.sha256("\n".join(registry).encode()).hexdigest()
    print(f"{tool} registered {len(registry)} entries ({digest})", flush=True)
    if (len(registry), digest) != REFERENCE[tool]:
        raise AssertionError(f"{tool} protocol registry differs from the Mac reference")


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
    import trace

    for tool, binary in [("tshark", trace.WIRESHARK / "tshark"), ("zeek", trace.ZEEK)]:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            trace._run(root, time.monotonic() + 40, binary, ARGS[tool], "registry")
            check(tool, (root / "registry").read_bytes())
