"""Use only the generated Sillage examples and test-owned scratch files."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

WORK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WORK / "scope"))
import trace
from platforms.windows import packet

SAMPLE = WORK / "scope" / "Network-demo.pcapng"
TLS = WORK / "test-tls" / "hello.pcap"


class ImportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=WORK)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        redirect = patch.object(tempfile, "tempdir", str(self.root))
        redirect.start()
        self.addCleanup(redirect.stop)

    def assert_windows_summary(self, path, expected):
        # Zeek assigns fresh UIDs and emits records in log order.
        def flows(result):
            return [{k: v for k, v in f.items() if k != "uid"} for f in result["flows"]]

        actual = packet.analyze(path.read_bytes())
        for key in ("packets", "bytes", "duration", "dns", "tls", "http"):
            self.assertEqual(actual[key], expected[key], key)
        self.assertCountEqual(flows(actual), flows(expected))

    def test_offline_demo(self):
        original = SAMPLE.read_bytes()
        data = trace.analyze(str(SAMPLE))
        self.assert_windows_summary(SAMPLE, data)
        self.assertEqual((data["packets"], data["bytes"], data["duration"]), (12, 899, .165))
        self.assertEqual(data["filename"], SAMPLE.name)
        self.assertFalse(data["warnings"])
        self.assertEqual(len(data["flows"]), 2)
        by_service = {f["service"]: f for f in data["flows"]}
        self.assertEqual(by_service["http"]["app"], "DemoBrowser")
        self.assertEqual(by_service["http"]["pid"], 4242)
        self.assertEqual(by_service["dns"]["app"], "DemoResolver")
        self.assertEqual(by_service["dns"]["pid"], 4243)
        self.assertEqual(data["http"], [dict(app="DemoBrowser", host="hello.example", method="GET", status=200)])
        self.assertEqual(data["dns"], [dict(app="DemoResolver", query="hello.example",
                                            answers=["203.0.113.80"], status="NOERROR")])
        self.assertNotIn("/check", json.dumps(data, allow_nan=False))
        self.assertEqual(SAMPLE.read_bytes(), original)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_tls_without_process_blocks(self):
        data = trace.analyze(str(TLS))
        self.assert_windows_summary(TLS, data)
        self.assertEqual(data["tls"][0]["host"], "hello.example")
        self.assertEqual(data["tls"][0]["app"], "Unknown")
        self.assertEqual(data["flows"][0]["rport"], 443)
        self.assertEqual(data["flows"][0]["pid"], 0)
        self.assertTrue(data["warnings"])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_reject_invalid_inputs(self):
        link = self.root / "link.pcap"
        link.symlink_to(TLS)
        fifo = self.root / "pipe.pcap"
        os.mkfifo(fifo)
        bad = self.root / "bad.pcap"
        bad.write_bytes(b"not a capture")
        large = self.root / "too-big.pcap"
        with large.open("wb") as stream:
            stream.truncate(trace.MAX_INPUT + 1)
        for path in [link, fifo, bad, large, self.root, "/dev/null", "relative.pcap", "nul\0.pcap"]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                trace.analyze(str(path))
        self.assertEqual(len(list(self.root.iterdir())), 4)

    def test_conflicting_reversed_and_ipv6_tuples(self):
        source = self.root / "owners"
        source.write_text(
            "A\t100\t\t\t2001:db8::1\t2001:db8::2\t40000\t443\t\t\n"
            "B\t101\t\t\t2001:db8::2\t2001:db8::1\t443\t40000\t\t\n"
            "C\t102\t\t\t2001:db8::1\t2001:db8::2\t\t\t40000\t443\n"
        )
        owners = trace._owners(source, time.monotonic() + 1)
        pair = ("2001:db8::1", 40000, "2001:db8::2", 443)
        self.assertEqual(owners[trace._key("TCP", *pair)], trace.UNKNOWN)
        self.assertEqual(owners[trace._key("UDP", *pair)], ("C", 102))

    def test_secrets_are_not_projected(self):
        for name, row in {
            "http": dict(host="user:secret@example.org", uri="/secret", password="secret"),
            "dns": dict(query="abc.example", qtype=1, answers=["secret", "192.0.2.4"]),
            "ssl": dict(server_name="https://example.org/secret"),
        }.items():
            (self.root / (name + ".log")).write_text(json.dumps(row))
        result = dict(flows=[], warnings=[], dns=[], http=[], tls=[])
        trace._project(self.root, {}, result)
        self.assertNotIn("secret", json.dumps(result))
        self.assertEqual(result["dns"][0]["answers"], ["192.0.2.4"])

    def test_dns_and_host_fields_never_echo_arbitrary_suffixes(self):
        rows = [
            dict(query="abc.example", qtype=16, answers=["192.0.2.4", "2001:db8::1%hidden"]),
            dict(query="abc.example", qtype=28, answers=["2001:db8::12", "::1%hidden"]),
            dict(query="abc.example", answers=["192.0.2.6"]),
        ]
        (self.root / "dns.log").write_text("\n".join(map(json.dumps, rows)))
        result = dict(flows=[], warnings=[], dns=[], http=[], tls=[])
        trace._project(self.root, {}, result)
        self.assertEqual([r["answers"] for r in result["dns"]], [[], ["2001:db8::12"], []])
        self.assertEqual(trace._host("[2001:db8::1]:443"), "2001:db8::1")
        for value in ["[::1]@example.com", "[::1%hidden]", "fe80::1%hidden", "[::1]/path"]:
            self.assertEqual(trace._host(value), "")

    def test_large_log_record_skips_only_that_row(self):
        data = (b"X" * 300) + b'\n{"qtype":1}\n'
        (self.root / "dns.log").write_bytes(data)
        warnings = []
        with patch.object(trace, "MAX_RECORD", 32):
            entries = list(trace._records(self.root, "dns", 2, warnings, time.monotonic() + 5))
        self.assertEqual(entries, [{"qtype": 1}])
        self.assertEqual(warnings, ["An oversized log entry was skipped."])
        with self.assertRaisesRegex(ValueError, "timed out"):
            list(trace._records(self.root, "dns", 2, [], time.monotonic() - 1))

    def test_finished_parser_cannot_bypass_total_log_limit(self):
        # Fast exit skips all checks inside the child polling loop.
        (self.root / "dns.log").write_bytes(b"1" * 11)
        (self.root / "ssl.log").write_bytes(b"2" * 11)
        with patch.object(trace, "MAX_LOGS", 20), patch.object(trace.subprocess, "Popen") as spawn:
            child = spawn.return_value.__enter__.return_value
            child.poll.return_value = child.returncode = 0
            with self.assertRaisesRegex(ValueError, "log limit"):
                trace._run(self.root, time.monotonic() + 5, trace.ZEEK, [])

    def test_shutdown_cancels_import_before_more_io(self):
        with patch.object(trace._closing, "is_set", return_value=True):
            with self.assertRaisesRegex(ValueError, "canceled"):
                trace.analyze(str(SAMPLE))
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertFalse(trace._busy.locked())

    def test_capture_quality_warnings_use_observed_tcp_and_zeek_gaps_only(self):
        records = [
            {"uid": "A", "proto": "tcp", "conn_state": "OTH", "missed_bytes": 512},
            {"uid": "B", "proto": "tcp", "conn_state": "SF", "missed_bytes": 1024},
            {"uid": "C", "proto": "udp", "conn_state": "OTH", "missed_bytes": 0},
        ]
        (self.root / "conn.log").write_text("\n".join(map(json.dumps, records)))
        result = dict(flows=[], warnings=[], dns=[], http=[], tls=[])
        trace._project(self.root, {}, result)
        self.assertEqual(len(result["flows"]), 3)
        self.assertIn("1,536 missing bytes across 2 connections", result["warnings"][0])
        self.assertIn("1 TCP connection", result["warnings"][1])

    def test_busy_and_timeout(self):
        with trace._busy, self.assertRaisesRegex(ValueError, "already"):
            trace.analyze(str(SAMPLE))
        with patch.object(trace, "TIMEOUT", -1), self.assertRaisesRegex(ValueError, "timed out"):
            trace.analyze(str(SAMPLE))
        self.assertEqual(list(self.root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
