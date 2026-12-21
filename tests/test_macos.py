"""Exercise the Mac host with a disposable home and no live samples."""

import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import engine
import platforms


@unittest.skipUnless(sys.platform == "darwin", "macOS host")
class MacHostTests(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        env = patch.dict(os.environ, HOME=home.name)
        env.start()
        self.addCleanup(env.stop)
        self.folder = Path(home.name) / "Library/Application Support/MacScope"
        self.host = platforms.native()

    def test_prepare_preserves_the_history_location_and_sets_a_private_mask(self):
        previous = os.umask(0o022)
        try:
            self.assertEqual(self.host.prepare(), self.folder)
        finally:
            mask = os.umask(previous)
        self.assertEqual(mask, 0o077)

    def test_session_lock_rejects_a_second_writer_and_releases(self):
        with self.host.exclusive_session(self.folder):
            with self.assertRaises(self.host.SessionInUse):
                with self.host.exclusive_session(self.folder):
                    self.fail("second sampler acquired the active lock")
        with self.host.exclusive_session(self.folder):
            pass

    def test_default_engine_restricts_existing_history_and_uses_the_mac_receiver(self):
        from platforms.macos_browser import Link

        self.folder.mkdir(parents=True)
        db = self.folder / "history.sqlite"
        db.touch()
        self.folder.chmod(0o755)
        db.chmod(0o644)
        server = engine.Engine(self.folder)
        self.addCleanup(server.stop)
        self.assertEqual(server.history_path, db)
        self.assertEqual(stat.S_IMODE(db.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.folder.stat().st_mode), 0o700)
        self.assertIsInstance(server.browser, Link)
        self.assertFalse(server.browser.listening)

    def test_resume_starts_with_fresh_collector_baselines(self):
        import collector

        with patch.object(collector, "_Mach"):
            server = engine.Engine(self.folder, host=self.host, collector_factory=self.host.collector)
            first = server.collector
            self.addCleanup(server.stop)
            server.handle({"action": "pause"})
            self.assertIsNone(server.collector)
            server.handle({"action": "resume"})
            self.assertIsInstance(server.collector, collector.Collector)
            self.assertIsNot(server.collector, first)
