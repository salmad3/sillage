"""Use only the generated Sillage examples and test-owned scratch files."""
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

WORK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WORK / "scope"))
import capture_summary as summary
import trace
from platforms.windows import packet

sys.path.insert(0, str(WORK / "qa"))
from deep_captures import captures, check_summary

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

    def test_nanosecond_classic_capture(self):
        # Preserve the fixture's packet bytes and timestamps at nanosecond resolution.
        content = bytearray(TLS.read_bytes())
        self.assertEqual(content[:4], bytes.fromhex("d4c3b2a1"))
        content[:4] = bytes.fromhex("4d3cb2a1")
        offset = 24
        while offset < len(content):
            micros, length = struct.unpack_from("<II", content, offset + 4)
            struct.pack_into("<I", content, offset + 4, micros * 1000)
            offset += 16 + length
        path = self.root / "nano.pcap"
        path.write_bytes(content)
        data = trace.analyze(str(path))
        self.assert_windows_summary(path, data)
        self.assertEqual((data["packets"], data["duration"]), (6, .075))
        self.assertEqual(data["tls"][0]["host"], "hello.example")

    def test_reject_invalid_inputs(self):
        link = self.root / "link.pcap"
        link.symlink_to(TLS)
        fifo = self.root / "pipe.pcap"
        os.mkfifo(fifo)
        bad = self.root / "bad.pcap"
        bad.write_bytes(b"not a capture")
        large = self.root / "too-big.pcap"
        with large.open("wb") as stream:
            stream.truncate(summary.MAX_INPUT + 1)
        for path in [link, fifo, bad, large, self.root, "/dev/null", "relative.pcap", "nul\0.pcap"]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                trace.analyze(str(path))
        self.assertEqual(len(list(self.root.iterdir())), 4)

    def test_analyzer_output_must_be_a_private_regular_file(self):
        source = self.root / "private"
        source.write_bytes(b"{}")
        log = self.root / "conn.log"
        for create in (lambda: log.symlink_to(source), lambda: os.mkfifo(log), lambda: os.link(source, log)):
            create()
            with self.assertRaisesRegex(ValueError, "output format"):
                trace._project(self.root, {}, {}, time.monotonic() + 1)
            log.unlink()
        log.symlink_to(source)
        with self.assertRaises(FileExistsError), patch.object(trace.subprocess, "Popen") as spawn:
            trace._run(self.root, time.monotonic() + 5, trace.ZEEK, [], "conn.log")
        spawn.assert_not_called()
        self.assertEqual(source.read_bytes(), b"{}")

    def test_expired_deadline_stops_log_projection(self):
        (self.root / "conn.log").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "timed out"):
            trace._project(self.root, {}, {"warnings": []}, time.monotonic() - 1)

    def test_finished_parser_cannot_bypass_total_log_limit(self):
        # Fast exit skips all checks inside the child polling loop.
        (self.root / "dns.log").write_bytes(b"1" * 11)
        (self.root / "ssl.log").write_bytes(b"2" * 11)
        with patch.object(summary, "MAX_LOGS", 20), patch.object(trace.subprocess, "Popen") as spawn:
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

    def test_busy_and_timeout(self):
        with trace._busy, self.assertRaisesRegex(ValueError, "already"):
            trace.analyze(str(SAMPLE))
        with patch.object(summary, "TIMEOUT", -1), self.assertRaisesRegex(ValueError, "timed out"):
            trace.analyze(str(SAMPLE))
        self.assertEqual(list(self.root.iterdir()), [])


class MacReferenceTests(unittest.TestCase):
    def test_services_and_reassembly(self):
        with tempfile.TemporaryDirectory() as root:
            for name, data in captures().items():
                with self.subTest(name=name):
                    path = Path(root) / name
                    path.write_bytes(data)
                    check_summary(name, trace.analyze(str(path)))


if __name__ == "__main__":
    unittest.main()
