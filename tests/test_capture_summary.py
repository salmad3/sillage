"""Exercise the shared capture policy without starting any external tools."""

from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import capture_summary as summary


class SummaryTests(unittest.TestCase):
    def test_capinfos_limits_and_windows_line_endings(self):
        row = b"input\tpcapng\tether\t250000\t7925120\t1.345000\r\n"
        result, kind = summary.stats(row, "demo.pcapng")
        self.assertEqual(kind, "pcapng")
        self.assertEqual((result["packets"], result["bytes"], result["duration"]), (250000, 7925120, 1.345))
        for bad in (row + row, row.replace(b"250000", b"250001"), row.replace(b"250000", b"0"),
                    row.replace(b"ether", b"per-packet"), row.replace(b"pcapng", b"unknown"),
                    row.replace(b"7925120", b"123.4")):
            with self.subTest(row=bad), self.assertRaises(ValueError):
                summary.stats(bad, "demo.pcapng")

    def test_stream_metadata_joins_only_by_exact_tuple_and_unique_uid(self):
        rows = b"Browser\t42\t192.0.2.1\t192.0.2.2\t\t\t40000\t443\t\t\r\n"
        owners = summary.owners(BytesIO(rows))
        connection = {"proto":"tcp", "id.orig_h":"192.0.2.1", "id.resp_h":"192.0.2.2",
                      "id.orig_p":40000, "id.resp_p":443}
        ids = ("one", "reused", "reused", "", "x" * 65)
        streams = {
            "conn": BytesIO(b"\r\n".join(json.dumps(dict(connection, uid=i)).encode() for i in ids)),
            "ssl": BytesIO(b"\r\n".join(json.dumps(dict(uid=i, server_name="site.example")).encode()
                                         for i in ids)),
            "other": BytesIO(b"ignored"),
        }
        result, _ = summary.stats(b"input\tpcap\tether\t5\t300\t1", "example.pcap")
        summary.project(streams, owners, result)
        self.assertEqual([r["app"] for r in result["tls"]], ["Browser"] + ["Unknown"] * 4)
        self.assertEqual([r["host"] for r in result["flows"]], ["site.example"] + [""] * 4)
        self.assertEqual(streams["other"].tell(), 0)
        self.assertFalse(any(s.closed for s in streams.values()))

    def test_projection_limits_and_safe_errors(self):
        result, _ = summary.stats(b"input\tpcap\tether\t1\t100\t1", "example.pcap")
        rows = b"{}\r\n" * (summary.MAX_FLOWS + 1)
        summary.project({"http": rows, "conn": rows}, {}, result)
        self.assertEqual(len(result["flows"]), summary.MAX_FLOWS)
        self.assertEqual(len(result["http"]), summary.MAX_EVENTS)
        self.assertIn("Showing the first 1,000 records from conn.log.", result["warnings"])
        self.assertIn("Showing the first 250 records from http.log.", result["warnings"])
        for data in (b"[1]", b"private text", b"\xff"):
            with self.assertRaisesRegex(ValueError, "^Unexpected trace log format.$"):
                summary.project({"conn": data}, {}, result)
        with patch.object(summary, "MAX_PACKETS", 1), self.assertRaisesRegex(ValueError, "Oversized"):
            summary.owners(rows)

    def test_conflicting_reversed_and_ipv6_tuples(self):
        raw = (
            "A\t100\t\t\t2001:db8::1\t2001:db8::2\t40000\t443\t\t\n"
            "B\t101\t\t\t2001:db8::2\t2001:db8::1\t443\t40000\t\t\n"
            "C\t102\t\t\t2001:db8::1\t2001:db8::2\t\t\t40000\t443\n"
        )
        owners = summary.owners(raw.encode())
        pair = ("2001:db8::1", 40000, "2001:db8::2", 443)
        self.assertEqual(owners[summary._key("TCP", *pair)], summary.UNKNOWN)
        self.assertEqual(owners[summary._key("UDP", *pair)], ("C", 102))

    def test_secrets_are_not_projected(self):
        rows = {
            "http": dict(host="user:secret@example.org", uri="/secret", password="secret"),
            "dns": dict(query="abc.example", qtype=1, answers=["secret", "192.0.2.4"]),
            "ssl": dict(server_name="https://example.org/secret"),
        }
        logs = {name: json.dumps(row).encode() for name, row in rows.items()}
        result = dict(flows=[], warnings=[], dns=[], http=[], tls=[])
        summary.project(logs, {}, result)
        self.assertNotIn("secret", json.dumps(result))
        self.assertEqual(result["dns"][0]["answers"], ["192.0.2.4"])

    def test_dns_and_host_fields_never_echo_arbitrary_suffixes(self):
        rows = [
            dict(query="abc.example", qtype=16, answers=["192.0.2.4", "2001:db8::1%hidden"]),
            dict(query="abc.example", qtype=28, answers=["2001:db8::12", "::1%hidden"]),
            dict(query="abc.example", answers=["192.0.2.6"]),
        ]
        logs = {"dns": "\n".join(map(json.dumps, rows)).encode()}
        result = dict(flows=[], warnings=[], dns=[], http=[], tls=[])
        summary.project(logs, {}, result)
        self.assertEqual([r["answers"] for r in result["dns"]], [[], ["2001:db8::12"], []])
        self.assertEqual(summary._host("[2001:db8::1]:443"), "2001:db8::1")
        for value in ["[::1]@example.com", "[::1%hidden]", "fe80::1%hidden", "[::1]/path"]:
            self.assertEqual(summary._host(value), "")

    def test_large_log_record_skips_only_that_row(self):
        data = (b"X" * 300) + b'\n{"qtype":1}\n'
        warnings = []
        with patch.object(summary, "MAX_RECORD", 32):
            entries = list(summary._records({"dns": data}, "dns", 2, warnings, lambda: None))
        self.assertEqual(entries, [{"qtype": 1}])
        self.assertEqual(warnings, ["An oversized log entry was skipped."])

    def test_capture_quality_warnings_use_observed_tcp_and_zeek_gaps_only(self):
        records = [
            {"uid": "A", "proto": "tcp", "conn_state": "OTH", "missed_bytes": 512},
            {"uid": "B", "proto": "tcp", "conn_state": "SF", "missed_bytes": 1024},
            {"uid": "C", "proto": "udp", "conn_state": "OTH", "missed_bytes": 0},
        ]
        logs = {"conn": "\n".join(map(json.dumps, records)).encode()}
        result = dict(flows=[], warnings=[], dns=[], http=[], tls=[])
        summary.project(logs, {}, result)
        self.assertEqual(len(result["flows"]), 3)
        self.assertIn("1,536 missing bytes across 2 connections", result["warnings"][0])
        self.assertIn("1 TCP connection", result["warnings"][1])


if __name__ == "__main__":
    unittest.main()
