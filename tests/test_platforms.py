"""A replay is explicit, private to its fixture, and cannot start native services."""

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_engine import engine, replay_engine


class HostSelectionTests(unittest.TestCase):
    def test_unsupported_host_refuses_live_history_before_creating_it(self):
        with tempfile.TemporaryDirectory() as root, patch.object(sys, "platform", "win32"):
            folder = Path(root) / "history"
            with self.assertRaisesRegex(RuntimeError, "macOS"):
                engine.Engine(folder)
            self.assertFalse(folder.exists())

    def test_replay_leaves_existing_history_and_native_services_alone(self):
        with tempfile.TemporaryDirectory() as root:
            history = Path(root) / "history.sqlite"
            history.write_bytes(b"untouched")
            e = replay_engine(root)
            try:
                self.assertIsNone(e.collector)
                self.assertEqual(e.handle({"action": "snapshot"})["tools"],
                                 {"wireshark": False, "zeek": False})
                with self.assertRaises(ValueError):
                    e.handle({"action": "braveLink", "enabled": True})
                with self.assertRaises(ValueError):
                    e.handle({"action": "demoTrace"})
                e.db.execute("INSERT OR REPLACE INTO prefs VALUES('brave',1)")
                e.db.commit()
            finally:
                e.stop()

            # Even a stored opt-in must never activate a receiver during replay.
            e = replay_engine(root)
            try:
                self.assertTrue(e.browser.enabled)
                self.assertFalse(e.browser.listening)
                self.assertEqual(e.history_path, Path(root) / "replay.sqlite")
            finally:
                e.stop()
            self.assertEqual(history.read_bytes(), b"untouched")
