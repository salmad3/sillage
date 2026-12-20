"""Build temporary indices from synthetic data and exercise offline lookup."""

import gzip
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_routes
import routing

ROWS = """1.0.0.1	1.0.0.10	64512	AA	DEMO - Example Network
1.0.0.11	1.0.0.20	64512	AA	DEMO - Example Network
1.0.0.22	1.0.0.22	64512	AA	DEMO - Example Network
1.0.0.23	1.0.0.24	0	None	Not routed
1.0.0.25	1.0.1.255	64512	AA	DEMO - Example Network
1.0.2.0	1.0.2.255	4212345678	AA	Another - Example
10.0.0.0	10.255.255.255	64513	AA	Private
2400::	2400::ff	64512	AA	DEMO - Example Network
2400::101	2400:ffff:ffff:ffff:ffff:ffff:ffff:ffff	64514	AA	SAMP - Über AG
"""


class RoutingTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="scope-routes-")
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "routes.bin"
        self.source = self.path.with_suffix(".gz")
        override = patch.object(routing, "PATH", self.path)
        override.start()
        self.addCleanup(override.stop)
        routing._index.cache_clear()
        self.addCleanup(routing._index.cache_clear)

    def build(self, text=ROWS, stamp=1704067200):
        self.source.write_bytes(gzip.compress(text.encode(), mtime=stamp))
        return build_routes.build(self.source, self.path)

    def test_ranges_and_pool(self):
        v4, v6, _ = self.build()
        self.assertEqual((v4, v6), (5, 2))
        self.assertEqual(self.path.read_bytes().count(b"Example Network"), 1)
        self.assertTrue(routing.metadata()["available"])
        self.assertEqual(routing.metadata()["date"], "2024-01-01")
        for ip in (
            "1.0.0.1",
            "1.0.0.10",
            "1.0.0.11",
            "1.0.0.20",
            "1.0.0.22",
            "1.0.0.25",
            "1.0.1.255",
            "::ffff:1.0.0.25",
            "2400::",
            "2400::FF",
        ):
            self.assertEqual(
                routing.lookup(ip), {"asn": 64512, "name": "Example Network"}, ip
            )
        self.assertEqual(
            routing.lookup("1.0.2.0"), {"asn": 4212345678, "name": "Another - Example"}
        )
        self.assertEqual(routing.lookup("2400::101")["name"], "Über AG")
        self.assertEqual(
            routing.lookup("2400:ffff:ffff:ffff:ffff:ffff:ffff:ffff")["asn"], 64514
        )

    def test_no_match_or_invalid_input(self):
        self.build(stamp=0)
        self.assertIsNone(routing.metadata()["date"])
        for ip in (
            "1.0.0.0",
            "1.0.0.21",
            "1.0.0.23",
            "1.0.0.24",
            "1.0.3.0",
            "10.1.2.3",
            "2400::100",
            "2401::",
            "2400::%en0",
            "::1",
            "fe80::1",
            "not-a-host",
            "1.0.0.1:443",
            16777217,
            None,
            [],
            "",
            " " * 1000,
        ):
            self.assertIsNone(routing.lookup(ip), ip)

    def test_missing_truncated_or_corrupt(self):
        self.assertIsNone(routing.lookup("1.0.0.1"))
        self.assertFalse(routing.metadata()["available"])
        self.build()
        blob = self.path.read_bytes()
        for bad in (b"", blob[:-1], b"X" + blob[1:], blob[:-5] + b"WRONG"):
            routing._index.cache_clear()
            self.path.write_bytes(bad)
            self.assertIsNone(routing.lookup("1.0.0.1"))
            self.assertFalse(routing.metadata()["available"])

    def test_invalid_pointer_and_invalid_utf8(self):
        self.build()
        original = self.path.read_bytes()[:-routing.CHECK.size]
        for index in (
            routing.HEADER.size + routing.V4.size - 4,
            original.index(b"Example Network"),
        ):
            payload = bytearray(original)
            payload[index] = 255
            payload.extend(routing.CHECK.pack(zlib.crc32(payload)))
            self.path.write_bytes(payload)
            routing._index.cache_clear()
            self.assertIsNone(routing.lookup("1.0.0.1"))

    def test_rejected_source_preserves_index(self):
        self.build()
        original = self.path.read_bytes()
        for bad in (
            "truncated row\n",
            ROWS + ROWS,
            ROWS.replace("1.0.0.11", "1.0.0.10"),
            ROWS.replace("1.0.0.22", "1.0.0.1", 1),
            ROWS.replace("64512", "4294967296"),
            ROWS.split("2400::")[0],
        ):
            with self.assertRaises(ValueError):
                self.build(bad)
            self.assertEqual(self.path.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
