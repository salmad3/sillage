"""Real Windows collector, persistence and session boundaries in a disposable folder."""

from contextlib import closing
import ctypes as c
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import engine
from platforms.windows import host, storage


@unittest.skipUnless(sys.platform == "win32", "Windows host")
class HistoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name) / "private history"

    def test_elevated_creation_grants_the_account_explicit_access(self):
        with host.exclusive_session(self.folder):
            storage.private(self.folder, create=False)
            with self.assertRaises(ValueError):
                storage._verify(self.folder, "S-1-1-0")
        # A subsequent run must validate and reuse the existing directory.
        with host.exclusive_session(self.folder):
            self.assertTrue((self.folder / "session.lock").is_file())

    def test_reject_broader_acl_without_changing_an_existing_directory(self):
        user = storage.user_sid()
        sddl = f"O:{user}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})(A;OICI;FR;;;WD)"
        with storage.attributes(sddl) as attrs:
            self.assertTrue(storage._api()[0].CreateDirectoryW(str(self.folder), c.byref(attrs)))
        original = self.folder / "original"
        original.write_bytes(b"unchanged")
        for _ in range(2):
            with self.assertRaises(ValueError), host.exclusive_session(self.folder):
                self.fail("An unexpected read grant must block monitoring")
        self.assertEqual(list(self.folder.iterdir()), [original])
        self.assertEqual(original.read_bytes(), b"unchanged")

    def test_single_writer_and_no_linked_state(self):
        with host.exclusive_session(self.folder):
            with self.assertRaises(host.SessionInUse), host.exclusive_session(self.folder):
                self.fail("Two writers entered the same session")
        with host.exclusive_session(self.folder):
            path = self.folder / "history.sqlite"
            path.write_bytes(b"untouched")
            os.link(path, self.folder / "second")
            with self.assertRaises(ValueError):
                host.open_history(self.folder)
            self.assertEqual(path.read_bytes(), b"untouched")

    def test_upgrade_clears_placeholder_rtt_only_once(self):
        with host.exclusive_session(self.folder):
            with closing(sqlite3.connect(self.folder / "history.sqlite")) as db:
                db.executescript(engine.SCHEMA)
                db.execute("INSERT INTO connections(id,rtt) VALUES('legacy',0)")
                db.commit()
            with closing(host.open_history(self.folder)[1]) as db:
                self.assertIsNone(db.execute("SELECT rtt FROM connections").fetchone()[0])
                db.execute("INSERT INTO connections(id,rtt) VALUES('measured',0)")
                db.commit()
            with closing(host.open_history(self.folder)[1]) as db:
                self.assertEqual(dict(db.execute("SELECT id,rtt FROM connections")), {"legacy": None, "measured": 0})

    def test_persist_pause_resume_expire_and_clear(self):
        with host.exclusive_session(self.folder), closing(socket.socket(
                socket.AF_INET, socket.SOCK_DGRAM)) as peer:
            peer.bind(("127.0.0.1", 0))
            peer.settimeout(3)
            endpoint = peer.getsockname()
            port = endpoint[1]
            monitor = engine.Engine(self.folder, collector_factory=host.collector)
            try:
                monitor.ingest(monitor.collector.sample())
                peer.sendto(b"x" * 761, endpoint)
                self.assertEqual(len(peer.recv(1024)), 761)
                time.sleep(engine.PERIOD)
                monitor.ingest(monitor.collector.sample())
                data = monitor.handle({"action": "snapshot"})
                self.assertTrue(data["sample"]["sources"]["udpRates"])
                matches = [f for f in data["sample"]["flows"]
                           if f["pid"] == os.getpid() and f["proto"] == "UDP"
                           and f["lport"] == f["rport"] == port]
                self.assertEqual(len(matches), 1)
                row, = matches
                self.assertEqual((row["drx"], row["dtx"]), (761, 761))
                self.assertEqual(row["scope"], "Loopback")
                self.assertTrue(row["measured"])
                monitor.handle({"action": "retention", "seconds": 3600})
                monitor.handle({"action": "pause"})
                self.assertIsNone(monitor.collector)
                monitor.handle({"action": "resume"})
                self.assertIsNotNone(monitor.collector)
            finally:
                monitor.stop()

            reopened = engine.Engine(self.folder)
            try:
                self.assertEqual(reopened.retention, 3600)
                query = dict(action="history", view="connections", search=str(port))
                rows = reopened.handle(query)["rows"]
                self.assertTrue(any(r["pid"] == os.getpid() and r["proto"] == "UDP" and
                                    r["rx"] == r["tx"] == 761 for r in rows))
                with patch.object(engine, "now", return_value=engine.now() + 3700):
                    reopened.handle({"action": "snapshot"})
                    self.assertFalse(reopened.val("SELECT count(*) FROM connections"))
                reopened.handle({"action": "clear"})
                self.assertFalse(reopened.live)
                self.assertFalse(reopened.val("SELECT count(*) FROM readings"))
            finally:
                reopened.stop()


if __name__ == "__main__":
    unittest.main()
