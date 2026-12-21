"""Windows native messaging with a disposable registry key and real stdio relay."""

from contextlib import contextmanager
import json
import ntpath
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
from platforms.windows import browser, browsers, storage, system
from test_windows_browser import CHROME, ORIGIN, SITE, event, history, measurement


def receive(process):
    raw = process.stdout.read(4)
    if len(raw) != 4:
        raise AssertionError("Native host did not send a complete header")
    size, = struct.unpack("<I", raw)
    if not 0 < size <= 131072:
        raise AssertionError("Native host sent an invalid frame size")
    return json.loads(process.stdout.read(size))


def request(process, value):
    data = json.dumps(value).encode("ascii")
    process.stdin.write(struct.pack("<I", len(data)) + data)
    process.stdin.flush()
    return receive(process)


@unittest.skipUnless(sys.platform == "win32", "Windows native messaging")
class NativeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="Sillage local ")
        self.addCleanup(directory.cleanup)
        self.key = r"Software\Sillage-test-" + uuid.uuid4().hex
        base = Path(directory.name) / "Sillage"
        storage.private(base)
        self.link = browser.Link(base, registrations=(self.key,))
        self.addCleanup(self.link.unregister)
        self.addCleanup(self.link.stop)

    @contextmanager
    def launch(self, origin=ORIGIN):
        with subprocess.Popen(
            [str(self.link.helper), origin, "--parent-window=0"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as process:
            timer = threading.Timer(30, process.kill)
            timer.start()
            try:
                yield process
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
                timer.cancel()
                self.assertEqual(process.stderr.read(), b"")

    def test_non_owned_registration_is_untouched(self):
        import winreg

        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.key) as handle:
            winreg.SetValueEx(handle, "", 0, winreg.REG_SZ, "foreign")
        try:
            with self.assertRaises(ValueError):
                self.link.install()
            self.link.unregister()
            self.assertEqual(browser._registration(self.key), "foreign")
            self.assertFalse(self.link.bridge.exists())
        finally:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, self.key)

    def test_real_helper_parent_gate_stream_popup_precision_and_stop(self):
        link = self.link
        history(link.base)
        link.install()
        self.assertEqual(browser._registration(self.key), str(link.path))
        self.assertFalse(link.endpoint.exists())
        self.assertEqual(json.loads(link.path.read_bytes()), link.manifest())
        self.assertNotIn("debugger", json.loads((link.folder / "manifest.json").read_bytes())["permissions"])
        link.enabled = True
        link.start()
        self.assertTrue(link.listening, link.error)
        first = link.endpoint.read_bytes()
        current = system.identity(os.getpid())
        self.assertIsNotNone(current)

        def only_test_process(image):
            return CHROME if ntpath.normcase(image) == ntpath.normcase(current[0]) else None

        # Keep cold .NET startup and scanning of a newly built executable
        # separate from the six-second parent rejection check.
        with patch.object(browsers, "browser_for_executable", side_effect=only_test_process):
            with self.launch("chrome-extension://" + "a" * 32 + "/") as process:
                self.assertEqual(process.wait(timeout=25), 0)
                self.assertEqual(process.stdout.read(), b"")
        # The correct extension ID alone cannot turn Python into a browser.
        with self.launch() as process:
            self.assertEqual(process.wait(timeout=6), 0)
            self.assertEqual(process.stdout.read(), b"")

        # Substitute only the approved absolute path. Windows must still
        # identify the relay PID and walk the live process chain itself.
        with patch.object(browsers, "browser_for_executable", side_effect=only_test_process):
            with self.launch() as ordinary, self.launch() as precision:
                self.assertIs(receive(ordinary), True)
                self.assertIs(receive(precision), True)
                self.assertEqual(request(precision, {"action": "measure"}), {"measured": 0})
                self.assertEqual(request(precision, []), {"measured": 0})
                time.sleep(max(0, link.since - time.time() + .05))
                now = int(time.time())
                self.assertIs(request(ordinary, [event(now)]), True)
                self.assertEqual(len(link.pending), 1)
                self.assertEqual(link.pending[0][-1], CHROME)
                self.assertEqual(request(precision, [measurement(now)]), {"measured": 1})
                self.assertEqual(link.drain_requests(now), [dict(measurement(now), app=CHROME)])
                with self.launch() as popup:
                    self.assertIs(receive(popup), True)
                    site = request(popup, {"action": "site", "host": SITE})["site"]
                    self.assertEqual((site["host"], site["rx"], site["tx"]), (SITE, 503, 2))
                link.stop()
                self.assertFalse(link.listening)
                self.assertFalse(link.endpoint.exists())
                self.assertFalse(link.pending)
                self.assertEqual(precision.wait(timeout=4), 0)
                self.assertEqual(ordinary.wait(timeout=4), 0)
            link.start()
            self.assertTrue(link.listening, link.error)
            self.assertNotEqual(first, link.endpoint.read_bytes())
            with self.launch() as process:
                self.assertIs(receive(process), True)
                process.stdin.write(struct.pack("<I", 65537))
                process.stdin.flush()
                self.assertEqual(process.wait(timeout=3), 0)
        link.stop()
        link.unregister()
        self.assertIsNone(browser._registration(self.key))


if __name__ == "__main__":
    unittest.main()
