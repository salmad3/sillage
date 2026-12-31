"""A fresh last reading must not hide a gap in the middle of a run."""

import os
from pathlib import Path
import sqlite3
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "qa/closing"))
from sampling import observe_history, verify_history, verify_visibility


class SamplingTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE readings(t INTEGER PRIMARY KEY, elapsed REAL);
            CREATE TABLE detail_ticks(t INTEGER PRIMARY KEY);
            CREATE TABLE interface_gaps(t INTEGER PRIMARY KEY);
            CREATE TABLE connections(id TEXT PRIMARY KEY, pid INTEGER, proto TEXT,
                                     local TEXT, lport INTEGER, remote TEXT, rport INTEGER);
            CREATE TABLE socket_delta(t INTEGER, session TEXT, tx INTEGER);
        """)
        self.db.execute("INSERT INTO connections VALUES('a',?,'TCP','127.0.0.1',4321,'127.0.0.1',1234)", (os.getpid(),))
        self.seed(3)

    def seed(self, period):
        self.db.executemany("INSERT INTO readings VALUES(?,?)",
                            [(t, period) for t in range(99, 405, period)])
        self.db.execute("INSERT INTO detail_ticks SELECT t FROM readings")
        self.db.execute("INSERT INTO socket_delta SELECT t,'a',1024 FROM readings")

    def verify(self, physical=True):
        return verify_history(self.db, 100.25, 400.25, 4321, 1234, physical)

    def test_rounding_can_alternate_two_and_four_second_ticks(self):
        self.db.execute("UPDATE readings SET t=148,elapsed=3.1 WHERE t=147")
        self.db.execute("UPDATE readings SET elapsed=2.9 WHERE t=150")
        self.db.execute("UPDATE socket_delta SET t=148 WHERE t=147")
        self.db.execute("UPDATE detail_ticks SET t=148 WHERE t=147")
        self.verify()

    def test_missing_baseline_final_sample_or_interior_tick(self):
        for t in (99, 402, 225):
            with self.subTest(t=t):
                self.db.execute("DELETE FROM readings WHERE t=?", (t,))
                with self.assertRaises(AssertionError):
                    self.verify()
                self.db.execute("INSERT INTO readings VALUES(?,3)", (t,))

    def test_stalls_and_resets(self):
        for interval in (0, 4.6, 31):
            with self.subTest(interval=interval), self.assertRaises(AssertionError):
                self.db.execute("UPDATE readings SET elapsed=? WHERE t=210", (interval,))
                self.verify()

    def test_writer_catching_up_cannot_hide_the_original_blind_spot(self):
        self.db.execute("DELETE FROM readings WHERE t BETWEEN 198 AND 225")
        self.db.execute("UPDATE readings SET t=226,elapsed=0 WHERE t=228")
        with self.assertRaisesRegex(AssertionError, "wall 31s"):
            self.verify()

    def test_visibility_excludes_only_the_injected_lock(self):
        # The poll at 129 is already in progress when the lock starts.
        # SQLite timestamps round down and the observer runs twice a second.
        seen = {t: (257.5 if 129 <= t < 257 else t + 1.4) for t in range(99, 405, 3)}
        self.assertLess(verify_visibility(self.db, seen, 100.25, 400.25, 130), 2)
        for tick, caught_up in ((105, 121), (114, 257.5), (189, 277), (270, 382)):
            with self.subTest(tick=tick), self.assertRaisesRegex(AssertionError, "History lag"):
                delayed = {t: max(at, caught_up) if t >= tick else at for t, at in seen.items()}
                verify_visibility(self.db, delayed, 100.25, 400.25, 130)

    def test_visibility_records_batch_arrival_once_and_requires_every_poll(self):
        seen = {}
        observe_history(self.db, seen)
        first = seen[210]
        observe_history(self.db, seen)
        self.assertEqual(seen[210], first)
        self.assertEqual(seen[213], first)
        self.assertEqual(len(seen), 102)
        del seen[210]
        with self.assertRaisesRegex(AssertionError, "Missing history observation"):
            verify_visibility(self.db, seen, 100.25, 400.25, 130)

    def test_elapsed_must_cover_the_entire_span(self):
        self.db.execute("UPDATE readings SET elapsed=2.9")
        with self.assertRaises(AssertionError):
            self.verify()

    def test_late_readings_cannot_cancel_earlier_drift(self):
        self.db.execute("UPDATE readings SET elapsed=3.7 WHERE t BETWEEN 150 AND 207")
        self.db.execute("UPDATE readings SET elapsed=2.3 WHERE t BETWEEN 210 AND 267")
        with self.assertRaisesRegex(AssertionError, "recorded span"):
            self.verify()

    def test_persistent_four_second_cadence_fails_without_missing_rows(self):
        for table in ("readings", "detail_ticks", "socket_delta"):
            self.db.execute(f"DELETE FROM {table}")
        self.seed(4)
        with self.assertRaisesRegex(AssertionError, "drift"):
            self.verify()

    def test_missing_physical_rate_and_virtual_only_host(self):
        self.db.execute("INSERT INTO interface_gaps VALUES(150)")
        with self.assertRaises(AssertionError):
            self.verify()
        with self.assertRaises(AssertionError):
            self.verify(physical=False)
        self.db.execute("INSERT OR IGNORE INTO interface_gaps SELECT t FROM readings")
        self.verify(physical=False)
        with self.assertRaises(AssertionError):
            self.verify()

    def test_missing_socket_coverage(self):
        self.db.execute("DELETE FROM detail_ticks WHERE t=135")
        with self.assertRaisesRegex(AssertionError, "Missing socket coverage at 34.8s"):
            self.verify()

    def test_unrelated_bytes_cannot_mask_a_missing_transfer(self):
        self.db.execute("UPDATE socket_delta SET session='b' WHERE t=195")
        for change in ("pid=0", "proto='UDP'", "local='127.0.0.2'", "lport=4322",
                       "remote='127.0.0.2'", "rport=1235"):
            with self.subTest(change=change):
                self.db.execute("""INSERT OR REPLACE INTO connections
                    SELECT 'b',pid,proto,local,lport,remote,rport FROM connections WHERE id='a'""")
                self.db.execute(f"UPDATE connections SET {change} WHERE id='b'")
                with self.assertRaisesRegex(AssertionError, "Missing loopback bytes at 94.8s"):
                    self.verify()
