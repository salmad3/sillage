"""Offline origin AS lookup for an observed public IP.

The bundled IPtoASN snapshot describes routing at one point in time. An
operator can serve many unrelated sites. Its name alone cannot identify
a website, a user action, a destination's reputation or a browser extension.
"""

import datetime
import ipaddress
import os
import struct
import zlib
from functools import lru_cache
from pathlib import Path

SOURCE = "IPtoASN"
URL = "https://iptoasn.com/"
LICENSE = "https://opendatacommons.org/licenses/pddl/1-0/"
PATH = Path(__file__).with_name("routes.bin")

# Fixed-width, sorted, non-overlapping records per family. Each stores an
# inclusive range and a byte offset into the deduplicated AS description pool.
MAGIC = b"MSROUTE1"
HEADER = struct.Struct(">8sIII")  # format, gzip UTC timestamp, v4/v6 counts
V4 = struct.Struct(">4s4sI")
V6 = struct.Struct(">16s16sI")
OWNER = struct.Struct(">IH")  # ASN and number of UTF-8 bytes that follow
CHECK = struct.Struct(">I")  # trailing CRC32 over header and payload
MAX_SIZE = 64 * 1024 * 1024
MAX_NAME = 1024


@lru_cache(maxsize=1)
def _index():
    """Only the public snapshot is cached. A failed load disables enrichment."""
    try:
        with PATH.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            if not HEADER.size + CHECK.size < size <= MAX_SIZE:
                return None
            # A bounded, private copy survives updates to the bundle on disk.
            data = stream.read(size)
        if len(data) != size:
            return None
        checksum = CHECK.unpack_from(data, size - CHECK.size)[0]
        if checksum != zlib.crc32(memoryview(data)[:-CHECK.size]):
            return None
        magic, stamp, count4, count6 = HEADER.unpack_from(data)
        base6 = HEADER.size + V4.size * count4
        names = base6 + V6.size * count6
        if magic != MAGIC or names + OWNER.size >= size - CHECK.size:
            return None
        date = datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc)
        return (
            data,
            date.date().isoformat() if stamp else None,
            {4: (HEADER.size, count4, V4), 6: (base6, count6, V6)},
            names,
        )
    except (OSError, ValueError, OverflowError, struct.error):
        return None


def metadata():
    """Report the snapshot date from the source archive, in UTC."""
    index = _index()
    return dict(available=bool(index), date=index and index[1], source=SOURCE, url=URL)


def lookup(ip):
    """Return an ASN and operator name, or None if attribution is unavailable."""
    if not isinstance(ip, str) or len(ip) > 64 or "%" in ip:
        return None
    try:
        address = ipaddress.ip_address(ip)
        address = getattr(address, "ipv4_mapped", None) or address
        if not address.is_global or address.is_multicast:
            return None
        index = _index()
        if not index:
            return None
        data, _, families, names = index
        start, right, record = families[address.version]
        left, target = 0, address.packed
        while left < right:
            mid = (left + right) // 2
            low, high, pointer = record.unpack_from(data, start + record.size * mid)
            if target < low:
                right = mid
            elif target > high:
                left = mid + 1
            else:
                asn, length = OWNER.unpack_from(data, names + pointer)
                pos = names + pointer + OWNER.size
                if not asn or not 0 < length <= MAX_NAME:
                    return None
                if pos + length > len(data) - CHECK.size:
                    return None
                name = data[pos : pos + length].decode("utf-8")
                if not name.isprintable() or not name.strip():
                    return None
                return dict(asn=asn, name=name)
    except (ValueError, struct.error, OverflowError):
        return None
    return None
