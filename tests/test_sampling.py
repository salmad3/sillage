"""A fresh last reading must not hide a gap in the middle of a run."""

import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "qa/closing"))
import sampling
from sampling import graph_rates, observe_history, verify_graph, verify_history, verify_visibility


class SamplingTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE readings(t INTEGER PRIMARY KEY, elapsed REAL,
                                  rx INTEGER DEFAULT 120, tx INTEGER DEFAULT 30);
            CREATE TABLE detail_ticks(t INTEGER PRIMARY KEY);
            CREATE TABLE interface_gaps(t INTEGER PRIMARY KEY);
            CREATE TABLE connections(id TEXT PRIMARY KEY, pid INTEGER, proto TEXT,
                                     local TEXT, lport INTEGER, remote TEXT, rport INTEGER);
            CREATE TABLE socket_delta(t INTEGER, session TEXT, tx INTEGER);
        """)
        self.db.execute("INSERT INTO connections VALUES('a',?,'TCP','127.0.0.1',4321,'127.0.0.1',1234)", (os.getpid(),))
        self.seed(3)

    def seed(self, period):
        self.db.executemany("INSERT INTO readings(t,elapsed) VALUES(?,?)",
                            [(t, period) for t in range(99, 405, period)])
        self.db.execute("INSERT INTO detail_ticks SELECT t FROM readings")
        self.db.execute("INSERT INTO socket_delta SELECT t,'a',1024 FROM readings")

    def verify(self, physical=True):
        return verify_history(self.db, 100.25, 400.25, 4321, 1234, physical)

    def test_verification_cost_is_bounded_by_the_sample_not_all_loopbacks(self):
        # Reproduce the production indexes and put the active connection last.
        # Counting VM steps avoids a timing dependency on the runner's disk.
        self.db.executescript("""
            ALTER TABLE connections ADD COLUMN last INTEGER DEFAULT 405;
            CREATE INDEX cremote ON connections(remote,last);
            CREATE UNIQUE INDEX delta ON socket_delta(t,session);
            WITH RECURSIVE older(n) AS (
                VALUES(1) UNION ALL SELECT n+1 FROM older WHERE n<5000
            ) INSERT INTO connections
              SELECT 'old'||n,-1,'TCP','127.0.0.1',4321,'127.0.0.1',1234,1 FROM older;
        """)
        self.db.set_progress_handler(lambda: 1, 100000)
        try:
            self.verify()
            self.db.execute("DELETE FROM socket_delta WHERE t=225")
            with self.assertRaisesRegex(AssertionError, "Missing loopback bytes"):
                self.verify()
        finally:
            self.db.set_progress_handler(None, 0)

    def test_mac_stress_duration_is_bounded_and_defaults_to_five_minutes(self):
        self.assertEqual(sampling.stress_seconds(None), 300)
        self.assertEqual(sampling.stress_seconds("1800"), 1800)
        for invalid in ("0", "299", "1801", "5.5", ""):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                sampling.stress_seconds(invalid)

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
                self.db.execute("INSERT INTO readings(t,elapsed) VALUES(?,3)", (t,))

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

    def test_populated_history_has_no_lock_allowance(self):
        seen = {t: t + 13 for t in range(99, 405, 3)}
        self.assertEqual(verify_visibility(self.db, seen, 100.25, 400.25), 12)
        for t in range(153, 222, 3):
            seen[t] = 222.14
        with self.assertRaisesRegex(AssertionError, "History lag 68.14s"):
            verify_visibility(self.db, seen, 100.25, 400.25)

    def test_observer_skips_seeded_history(self):
        self.db.executemany("INSERT INTO readings(t,elapsed) VALUES(?,3)",
                            ((t,) for t in range(-3000, 0, 3)))
        seen = {}
        observe_history(self.db, seen, after=99)
        self.assertEqual(list(seen), list(range(102, 405, 3)))

    def test_populated_fixture_is_opt_in_and_the_dashboard_stays_lf_only(self):
        for enabled in (False, True):
            with tempfile.TemporaryDirectory() as folder, patch.object(sampling, "POPULATED", enabled):
                scope = Path(folder)
                (scope / "engine.py").write_bytes(b"")
                page = scope / "index.html"
                page.write_bytes(b"<script>\r\n</script>")
                sampling.install_probe(scope)
                self.assertEqual((scope / "populated.py").exists(), enabled)
                self.assertIn(b"window.watchGraph", page.read_bytes())
                self.assertNotIn(b"\r", page.read_bytes())

    def test_graph_matches_every_rate_in_order_at_the_sample_time(self):
        rows = graph_rates(self.db, 100.25, 400.25)
        frames = [[t + .4, t, 40, 10] for t in range(99, 405, 3)]
        verify_graph(rows, frames, 100.25, 400.25)
        for replacement in ([], [frames[40], frames[40]], [[219.4, 219, 40, 11]],
                            [[219.4, 219, 10, 40]], [[219.4, 219, None, None]]):
            with self.subTest(replacement=replacement), self.assertRaises(AssertionError):
                verify_graph(rows, frames[:40] + replacement + frames[41:], 100.25, 400.25)
        frames[30], frames[31] = frames[31], frames[30]
        with self.assertRaises(AssertionError):
            verify_graph(rows, frames, 100.25, 400.25)

    def test_graph_checks_freshness_even_when_every_value_matches(self):
        rows = graph_rates(self.db, 100.25, 400.25)
        for delays in ([1.6] * 100, [.5] * 90 + [2.1] * 10, [.5] * 99 + [11]):
            frames = [[t + age, t, 40, 10] for (t, _, _), age in zip(rows, delays)]
            with self.assertRaises(AssertionError):
                verify_graph(rows, frames, 100.25, 400.25)

    def test_short_fixture_and_long_run_each_require_their_own_coverage(self):
        sampling.verify_graph_timing([.5] * 100, 3, duration=300)
        with self.assertRaisesRegex(AssertionError, "Incomplete"):
            sampling.verify_graph_timing([.5] * 100, 3, duration=1800)
        sampling.verify_graph_timing([.5] * 599, 3.1, duration=1800)

    def test_virtual_only_graph_does_not_claim_numeric_coverage(self):
        self.db.execute("INSERT INTO interface_gaps SELECT t FROM readings")
        rows = graph_rates(self.db, 100.25, 400.25)
        frames = [[t + .4, t, None, None] for t, _, _ in rows]
        self.assertIn("missing-rate markers only", verify_graph(rows, frames, 100.25, 400.25))
        frames[3][2] = 0
        with self.assertRaises(AssertionError):
            verify_graph(rows, frames, 100.25, 400.25)

    def test_graph_preserves_unknown_rates_and_rounds_half_bytes_to_even(self):
        self.db.execute("UPDATE readings SET rx=81,tx=83,elapsed=2 WHERE t=102")
        self.db.execute("INSERT INTO interface_gaps VALUES(105)")
        self.assertEqual(graph_rates(self.db, 100.25, 107.25),
                         [(102, 40, 42), (105, None, None)])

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
