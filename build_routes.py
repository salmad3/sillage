"""Build the bundled public IPtoASN index entirely offline.

Run python3 -IB build_routes.py path/to/ip2asn-combined.tsv.gz
Source: https://iptoasn.com/data/ip2asn-combined.tsv.gz (Frank Denis)
Public domain: https://opendatacommons.org/licenses/pddl/1-0/
The source gzip timestamp is preserved for display in the app.
"""

import argparse
import gzip
import os
import re
import socket
import sys
import tempfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "scope"))
import routing as r


def _label(description):
    # Keep descriptive labels intact and remove redundant registry mnemonics.
    text = "".join(c if c.isprintable() else " " for c in description)
    text = " ".join(text.split())
    prefix, sep, suffix = text.partition(" - ")
    if sep and re.fullmatch(r"[A-Z0-9_.-]+", prefix):
        text = suffix
    encoded = text.encode("utf-8")
    if not 0 < len(encoded) <= r.MAX_NAME:
        raise ValueError("Invalid operator description")
    return encoded


def _ranges(stream):
    """Check input order and coalesce only contiguous ranges of one AS."""
    previous = None
    for line in stream:
        if len(line) > 4096:
            raise ValueError("Overlong IPtoASN row")
        fields = line.decode("utf-8").rstrip("\r\n").split("\t")
        if len(fields) != 5:
            raise ValueError("Invalid IPtoASN row")
        lo, hi, number, _, description = fields
        family = socket.AF_INET6 if ":" in lo else socket.AF_INET
        a = socket.inet_pton(family, lo)
        b = socket.inet_pton(family, hi)
        asn = int(number)
        if a > b or not 0 <= asn <= 0xFFFFFFFF:
            raise ValueError("Invalid range or ASN")
        if previous is not None:
            start, end, last, label = previous
            if (len(a), a) <= (len(end), end):
                raise ValueError("Overlapping or unordered ranges")
            if (
                len(end) == len(a)
                and asn == last
                and description == label
                and int.from_bytes(a, "big") == int.from_bytes(end, "big") + 1
            ):
                previous = start, b, last, label
                continue
            if last:
                yield previous
        previous = a, b, asn, description
    if previous and previous[2]:
        yield previous


def build(source, destination):
    routes, pool, pointers = bytearray(), bytearray(), {}
    counts = {4: 0, 16: 0}
    with gzip.open(source, "rb") as stream:
        for lo, hi, asn, description in _ranges(stream):
            key = (asn, description)
            if key not in pointers:
                pointers[key] = len(pool)
                name = _label(description)
                pool.extend(r.OWNER.pack(asn, len(name)))
                pool.extend(name)
            record = r.V4 if len(lo) == 4 else r.V6
            routes.extend(record.pack(lo, hi, pointers[key]))
            counts[len(lo)] += 1
            if len(routes) + len(pool) + r.HEADER.size + r.CHECK.size > r.MAX_SIZE:
                raise ValueError("Routing index exceeds size limit")
        stamp = stream.mtime or 0
    if not all(counts.values()):
        raise ValueError("Expected a combined IPv4 and IPv6 dataset")
    header = r.HEADER.pack(r.MAGIC, stamp, counts[4], counts[16])
    # Never partially replace the last usable index if the input fails.
    with tempfile.TemporaryDirectory(dir=destination.parent) as stage:
        staged = Path(stage) / "routes.bin"
        with staged.open("wb") as tmp:
            crc = 0
            for part in (header, routes, pool):
                crc = zlib.crc32(part, crc)
                tmp.write(part)
            tmp.write(r.CHECK.pack(crc))
        staged.chmod(0o644)
        os.replace(staged, destination)
    return counts[4], counts[16], len(pool)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--out", type=Path, default=r.PATH)
    args = parser.parse_args()
    v4, v6, labels = build(args.source, args.out)
    print(f"{v4} IPv4 ranges, {v6} IPv6 ranges, {labels} bytes of operator labels")
