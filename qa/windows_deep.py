"""Exercise the extracted workbench after installing its local Wireshark tools."""

import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(sys.executable).resolve().parents[1]
QA = Path(__file__).resolve().parent
SAMPLE = ROOT / "scope" / "Network-demo.pcapng"
HELLO = QA.parent / "test-tls" / "hello.pcap"
sys.path[:0] = [str(ROOT / "scope"), str(QA)]
from platforms.windows import analyzers, host, sandbox
from deep_captures import captures, check_summary
import packet_catalog


class DeepPacketLabTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(Path(host.__file__).resolve(), ROOT / "scope/platforms/windows/host.py")
        tools = host.tools()
        for tool in ("packetLab", "wireshark", "zeek"):
            self.assertTrue(tools[tool], tool)
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="deep lab ")))
        self.stage = self.folder / "scratch"
        self.stage.mkdir()
        self.enterContext(patch.object(tempfile, "tempdir", str(self.stage)))
        self.addCleanup(self.assert_clean)
        # A failing external tool must never silently switch to the basic reader.
        self.enterContext(patch.object(sandbox, "run", side_effect=AssertionError("Unexpected fallback")))

    def assert_clean(self):
        self.assertEqual(list(self.stage.iterdir()), [])

    def analyze(self, path):
        original = path.read_bytes()
        with patch.object(sandbox, "execute", wraps=sandbox.execute) as execute, \
                patch.object(sandbox, "_check_token", wraps=sandbox._check_token) as token:
            result = host.analyze(str(path))
        self.assertEqual(result["engine"], "zeek")
        programs = ["capinfos", "tshark", "editcap", "zeek"] if path == SAMPLE else ["capinfos", "zeek"]
        self.assertEqual([call.args[2][0].stem for call in execute.call_args_list], programs)
        self.assertEqual(token.call_count, len(programs))
        self.assertEqual(result["filename"], path.name)
        self.assertNotIn(self.folder.name, json.dumps(result, allow_nan=False))
        self.assertEqual(path.read_bytes(), original)
        self.assert_clean()
        return result

    def test_loaded_protocol_registries(self):
        with sandbox._identity() as sid, sandbox.workspace(sid) as root:
            (root / "empty").mkdir()
            for program, tool in (("Wireshark", "tshark"), ("Zeek", "zeek")):
                with self.subTest(program=program):
                    analyzers._copy_program(analyzers.TOOLS / program, root / program, lambda: None)
                    cwd = root
                    if tool == "zeek":
                        cwd = root / "logs"
                        sandbox.output_directory(cwd, sid)
                    args = [root / program / (tool + ".exe"), *packet_catalog.ARGS[tool]]
                    data = sandbox.execute(cwd, sid, args, analyzers._environment(root), None,
                                           time.monotonic() + 40, limit=1024**2)
                    packet_catalog.check(tool, data)

    def test_pcapng_process_ownership_and_protocols(self):
        result = self.analyze(SAMPLE)
        self.assertEqual((result["packets"], result["bytes"], result["duration"]), (12, 899, .165))
        self.assertCountEqual([(f["service"], f["app"], f["pid"], f["tx"], f["rx"])
                               for f in result["flows"]], [
            ("dns", "DemoResolver", 4243, 59, 75),
            ("http", "DemoBrowser", 4242, 263, 286),
        ])
        self.assertEqual(result["dns"], [dict(app="DemoResolver", query="hello.example",
                                              answers=["203.0.113.80"], status="NOERROR")])
        self.assertEqual(result["http"], [dict(app="DemoBrowser", host="hello.example", method="GET", status=200)])
        self.assertFalse(result["warnings"])
        self.assertNotIn("/check", json.dumps(result))

    def test_tls_hello_without_owner_or_negotiated_version(self):
        selected = self.folder / "Client héllo.PCAP"
        selected.write_bytes(HELLO.read_bytes())
        result = self.analyze(selected)
        self.assertEqual((result["packets"], result["bytes"], result["duration"]), (6, 574, .075))
        flow, = result["flows"]
        self.assertEqual((flow["service"], flow["pid"], flow["tx"], flow["rx"]), ("ssl", 0, 340, 120))
        self.assertEqual(result["tls"], [dict(app="Unknown", host="hello.example", version="")])

    def test_services_fragmented_dns_and_http_beyond_16_kib(self):
        for name, data in captures().items():
            with self.subTest(name=name):
                path = self.folder / name
                path.write_bytes(data)
                check_summary(name, self.analyze(path))

    def test_truncated_capture_is_rejected_without_leaking_the_path(self):
        path = self.folder / "private.pcapng"
        path.write_bytes(SAMPLE.read_bytes()[:8])
        with patch.object(sandbox, "execute", wraps=sandbox.execute) as execute, self.assertRaises(ValueError) as error:
            host.analyze(str(path))
        self.assertTrue(execute.called)
        self.assertNotIn(path.name, str(error.exception))
        self.assertNotIn(self.folder.name, str(error.exception))

    def test_changed_inventory_prevents_execution(self):
        # Use a test-owned inventory so the installed binaries remain untouched.
        tools = self.folder / "Packet Lab"
        for name in ("Zeek", "Wireshark"):
            (tools / name).mkdir(parents=True)
        (tools / "Wireshark/capinfos.exe").write_bytes(b"changed")
        (tools / "Wireshark/files.json").write_text(json.dumps({"capinfos.exe": "0" * 64}))
        with patch.object(analyzers, "TOOLS", tools), patch.object(sandbox, "execute", side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError, "incomplete or have changed"):
                host.analyze(str(SAMPLE))


if __name__ == "__main__":
    unittest.main(verbosity=2)
