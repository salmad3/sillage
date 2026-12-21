"""Exercise the extracted ZIP with its embedded interpreter and synthetic files."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = Path(sys.executable).resolve().parents[1]
SAMPLE = ROOT / "scope" / "Network-demo.pcapng"
HELLO = Path(__file__).resolve().parents[1] / "test-tls" / "hello.pcap"
sys.path.insert(0, str(ROOT / "scope"))
from platforms.windows import host, lab, sandbox


class PacketLabTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="capture test ")
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)

    def test_packaged_metadata_and_private_paths(self):
        result = host.analyze(str(SAMPLE))
        self.assertEqual((result["packets"], result["bytes"], result["duration"]), (12, 899, .165))
        self.assertEqual([(f["app"], f["pid"], f["tx"], f["rx"]) for f in result["flows"]],
                         [("DemoResolver", 4243, 59, 75), ("DemoBrowser", 4242, 263, 286)])
        self.assertEqual(result["dns"][0]["answers"], ["203.0.113.80"])
        self.assertEqual(result["http"][0]["status"], 200)
        self.assertNotIn("/check", json.dumps(result))
        selected = self.folder / "Client héllo.PCAP"
        data = HELLO.read_bytes()
        selected.write_bytes(data)
        result = host.analyze(str(selected))
        self.assertEqual(result["filename"], selected.name)
        self.assertEqual(result["tls"], [dict(host="hello.example", app="Unknown", version="")])
        self.assertNotIn(self.folder.name, json.dumps(result))
        self.assertEqual(selected.read_bytes(), data)
        self.assertEqual(list(self.folder.iterdir()), [selected])

    def test_refuse_nonlocal_oversize_or_corrupt_files(self):
        big = self.folder / "big.pcap"
        with big.open("wb") as output:
            output.truncate(50 * 1024**2 + 1)
        with patch.object(sandbox, "run", side_effect=AssertionError):
            for path in (big, "relative.pcap", r"\\invalid\share\sample.pcap",
                         str(big) + ":stream.pcap", self.folder / "x.txt", self.folder / "NUL.pcap"):
                with self.assertRaises(ValueError):
                    host.analyze(str(path))
            with lab._busy, self.assertRaisesRegex(ValueError, "Another capture"):
                host.analyze(str(SAMPLE))
        bad = self.folder / "broken.pcapng"
        bad.write_bytes(SAMPLE.read_bytes()[:-3])
        with self.assertRaisesRegex(ValueError, "Invalid or incomplete"):
            host.analyze(str(bad))

    def test_container_cannot_read_private_files_or_write_to_its_program(self):
        # Substitute a trusted probe only in the disposable worker directory.
        # Observe the real ACLs and child environment, never the runner's files.
        private = self.folder / "outside.txt"
        private.write_text("synthetic")
        stage = sandbox._stage
        staged = []

        @contextmanager
        def probe(sid):
            with stage(sid) as folder:
                staged.append(folder)
                (folder / "worker.py").write_text("""
import os, sys
from pathlib import Path
outside = Path(sys.stdin.buffer.read().decode())
assert 'SILLAGE_PRIVATE_TEST' not in os.environ
try:
    outside.read_bytes()
except PermissionError:
    pass
else:
    raise AssertionError
try:
    Path('unwanted').write_bytes(b'x')
except PermissionError:
    pass
else:
    raise AssertionError
print('restricted')
""")
                yield folder

        with patch.dict(os.environ, SILLAGE_PRIVATE_TEST="private"), patch.object(sandbox, "_stage", probe):
            self.assertEqual(sandbox.run(str(private).encode()).strip(), b"restricted")
        self.assertFalse(staged[0].exists())

    def test_close_stops_an_active_reader_and_removes_the_stage(self):
        stage = sandbox._stage
        started = threading.Event()
        staged = []
        errors = []

        @contextmanager
        def slow(sid):
            with stage(sid) as folder:
                staged.append(folder)
                (folder / "worker.py").write_text("import time; time.sleep(60)")
                yield folder

        check = sandbox._check_token

        def ready(process):
            check(process)
            started.set()

        def analyze():
            try:
                host.analyze(str(SAMPLE))
            except ValueError as error:
                errors.append(str(error))

        with patch.object(sandbox, "_stage", slow), patch.object(sandbox, "_check_token", ready), \
                patch.object(lab, "_closing", threading.Event()):
            worker = threading.Thread(target=analyze)
            worker.start()
            self.assertTrue(started.wait(10))
            lab.shutdown()
            worker.join(1)
            self.assertFalse(worker.is_alive())
            self.assertEqual(len(errors), 1)
            self.assertFalse(staged[0].exists())

    def test_rejected_log_stops_the_writer_before_cleanup(self):
        with sandbox._identity() as sid, sandbox._stage(sid) as folder:
            logs = folder / "logs"
            sandbox.output_directory(logs, sid)
            code = "import time; f = open('pending.log', 'wb'); time.sleep(60)"
            argv = [folder / "python.exe", "-I", "-S", "-B", "-c", code]

            def reject_log():
                if (logs / "pending.log").exists():
                    raise ValueError("Log limit")

            with self.assertRaisesRegex(ValueError, "Log limit"):
                sandbox.execute(logs, sid, argv, {}, None, time.monotonic() + 10, monitor=reject_log)
            # Windows rejects deletion while this writer holds its handle.
            (logs / "pending.log").unlink()
        self.assertFalse(folder.exists())

    def test_bounded_worker_reply_and_runtime(self):
        with patch.object(sandbox, "MAX_REPLY", 32), self.assertRaises(OSError):
            sandbox.run(SAMPLE.read_bytes())
        with patch.object(sandbox, "_TIMEOUT_MS", 0), self.assertRaises(OSError):
            sandbox.run(SAMPLE.read_bytes())


if __name__ == "__main__":
    unittest.main(verbosity=2)
