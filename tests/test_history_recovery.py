"""Crash the synthetic sampler while SQLite cannot commit a single new poll."""

from contextlib import closing
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, engine, flow, replay, sample

TICKS = list(range(CLOCK + 3, CLOCK + 19, 3))


def crash_during_write(folder):
    engine.PERIOD = .01
    engine.now = lambda: TICKS[-1]
    polls = iter(TICKS)

    def collect():
        t = next(polls, None)
        if t is None:
            threading.Event().wait(30)
            raise TimeoutError()
        result = sample(t, flows=[flow(delta=t - CLOCK)])
        result["sources"] = dict(physicalRates=True, networkRates=True)
        return result

    e = engine.Engine(folder, host=replay, collector_factory=lambda: Mock(spec=["sample"], sample=collect))
    e.ingest(sample(CLOCK))
    blocker = sqlite3.connect(e.history_path)
    blocker.execute("BEGIN IMMEDIATE")
    e.db.execute("PRAGMA busy_timeout=30000")
    writing = threading.Event()

    def transaction(sql):
        if sql.startswith(("BEGIN", "INSERT")):
            writing.set()

    e.db.set_trace_callback(transaction)
    threading.Thread(target=e.loop, daemon=True).start()
    if not writing.wait(5):
        raise AssertionError("Writer never attempted a transaction")
    with e._polls:
        if not e._polls.wait_for(lambda: len(e._graph) == len(TICKS), 10):
            raise AssertionError("SQLite blocked live sampling")
    if [p["t"] for p in e.handle({"action": "liveGraph"})["points"]] != TICKS:
        raise AssertionError("Incomplete live graph before shutdown")
    os._exit(37)  # No engine.stop(), finalizers or database cleanup.


class HistoryRecoveryTests(unittest.TestCase):
    def test_abrupt_exit_recovers_the_inflight_and_waiting_polls_once(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(engine, "now", lambda: TICKS[-1] + 3):
            child = subprocess.run([sys.executable, "-IB", __file__, "--crash", folder], timeout=20)
            self.assertEqual(child.returncode, 37)
            with closing(sqlite3.connect(Path(folder) / "replay.sqlite")) as db:
                self.assertEqual(db.execute("SELECT t FROM readings").fetchall(), [(CLOCK,)])

            for restart in range(2):
                e = engine.Engine(folder, host=replay, collector_factory=object)
                try:
                    self.assertEqual(e.rows("SELECT t,elapsed,rx,tx FROM readings WHERE t>? ORDER BY t", (CLOCK,)),
                                     [dict(t=t, elapsed=3, rx=3300, tx=1650) for t in TICKS])
                    self.assertEqual(e.val("SELECT COUNT(*) FROM interface_gaps WHERE t>?", (CLOCK,)), 0)
                    self.assertEqual(e.rows("SELECT t FROM detail_ticks ORDER BY t"), [dict(t=t) for t in TICKS])
                    self.assertEqual(e.rows("SELECT t,rx,tx FROM socket_delta ORDER BY t"),
                                     [dict(t=t, rx=300, tx=t - CLOCK) for t in TICKS])
                    total = sum(t - CLOCK for t in TICKS)
                    self.assertEqual(e.val("SELECT SUM(tx) FROM connections"), total)
                    self.assertEqual(e.rows("SELECT t,app,tx FROM activity"), [dict(t=CLOCK, app="Example", tx=total)])
                    if restart:
                        fresh = sample(engine.now())
                        e.ingest(fresh)
                        self.assertEqual((fresh["up"], fresh["flows"][0]["dtx"]), (0, 0))
                finally:
                    e.stop()

    def test_recorded_before_ack_does_not_duplicate_or_lose_open_socket_bytes(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(engine, "now", lambda: CLOCK + 3):
            e = engine.Engine(folder, host=replay)
            try:
                e.ingest(sample(CLOCK))
                reading = sample(CLOCK + 3)
                e._journal.stage([(CLOCK + 3, engine.poll_codec.pack(reading), False)], (), CLOCK, 100, 65536)
                e._write_poll(0, reading, None, False)
                # Neither engine.stop() nor a later flush can repair this commit.
                self.assertEqual(e.val("SELECT SUM(tx) FROM connections"), 300)
            finally:
                e._journal.close()
                e.db.close()
            restarted = engine.Engine(folder, host=replay)
            try:
                for table in ("connections", "socket_delta", "activity"):
                    self.assertEqual(restarted.val("SELECT SUM(tx) FROM " + table), 300)
            finally:
                restarted.stop()

    def test_journal_stall_does_not_block_collection_or_live_graph(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(engine, "now", lambda: TICKS[-1]), \
                patch.object(engine, "PERIOD", .01):
            ticks = iter(TICKS)
            release = threading.Event()
            entered = threading.Event()

            def collect():
                t = next(ticks, None)
                if not t:
                    release.wait(10)
                    raise TimeoutError()
                return sample(t)

            e = engine.Engine(folder, host=replay, collector_factory=lambda: Mock(spec=["sample"], sample=collect))
            stage = e._journal.stage

            def blocked(*args):
                entered.set()
                release.wait(10)
                stage(*args)

            with patch.object(e._journal, "stage", blocked):
                worker = threading.Thread(target=e.loop, daemon=True)
                worker.start()
                try:
                    self.assertTrue(entered.wait(2))
                    with e._polls:
                        self.assertTrue(e._polls.wait_for(lambda: len(e._graph) == len(TICKS), 2))
                    self.assertEqual([r["t"] for r in e.handle({"action": "liveGraph"})["points"]], TICKS)
                    self.assertEqual(e.val("SELECT COUNT(*) FROM readings"), 0)
                finally:
                    e._stop_sampling()
                    release.set()
                    worker.join(2)
                    e.stop()
            restarted = engine.Engine(folder, host=replay)
            try:
                self.assertEqual(restarted.val("SELECT COUNT(*) FROM readings"), len(TICKS))
            finally:
                restarted.stop()

    def test_retry_after_sqlite_busy_preserves_first_waiting_delta(self):
        self.check_locked_transaction("BEGIN IMMEDIATE", "BEGIN")

    def test_slow_reader_blocks_commit_without_losing_the_batch(self):
        self.check_locked_transaction("BEGIN", "COMMIT")

    def check_locked_transaction(self, lock, boundary):
        with tempfile.TemporaryDirectory() as folder, patch.object(engine, "now", lambda: CLOCK + 3):
            e = engine.Engine(folder, host=replay)
            try:
                e.ingest(sample(CLOCK))
                e.db.execute("PRAGMA busy_timeout=10")
                with closing(sqlite3.connect(e.history_path)) as blocker:
                    blocker.execute(lock)
                    blocker.execute("SELECT COUNT(*) FROM readings").fetchone()
                    attempts = []
                    retried = threading.Event()

                    def trace(sql):
                        if sql.startswith(boundary):
                            attempts.append(sql)
                            if len(attempts) > 1:
                                retried.set()

                    e.db.set_trace_callback(trace)
                    worker = threading.Thread(target=e._write_poll, args=(0, sample(CLOCK + 3), None, False))
                    worker.start()
                    try:
                        # Hold beyond the first SQLite timeout, even when a trace
                        # callback reports a statement more than once.
                        worker.join(.2)
                        self.assertTrue(worker.is_alive(), "writer gave up before the lock cleared")
                        self.assertTrue(retried.wait(2))
                    finally:
                        blocker.rollback()
                        worker.join(3)
                self.assertFalse(worker.is_alive())
                self.assertEqual(e.val("SELECT SUM(tx) FROM socket_delta"), 300)
            finally:
                e.stop()


class JournalTests(unittest.TestCase):
    def setUp(self):
        base = tempfile.TemporaryDirectory()
        self.addCleanup(base.cleanup)
        self.base = Path(base.name)
        clock = patch.object(engine, "now", lambda: CLOCK)
        clock.start()
        self.addCleanup(clock.stop)
        self.e = engine.Engine(self.base, host=replay)
        self.addCleanup(self.e.stop)
        self.journal = self.e._journal

    def stage(self, ticks, limit=100, budget=65536):
        self.journal.stage([(t, engine.poll_codec.pack(sample(t)), False) for t in ticks],
                           (), CLOCK - 604800, limit, budget)

    def test_pause_clear_and_receipt_fence_remove_recovery_rows(self):
        for action in ("pause", "clear"):
            self.stage([CLOCK])
            self.e.handle({"action": action})
            self.assertEqual(list(self.journal.recover(0, CLOCK)), [])
            self.e.handle({"action": "resume"})
        self.stage([CLOCK])
        self.e._hold_polls()
        self.assertEqual(list(self.journal.recover(0, CLOCK)), [])
        self.e._release_polls()

    def test_restart_does_not_resurrect_expired_future_or_damaged_data(self):
        self.stage([CLOCK - 3601, CLOCK - 9, CLOCK - 6, CLOCK - 3, CLOCK, CLOCK + 1])
        self.e.handle({"action": "retention", "seconds": 3600})
        self.e.handle({"action": "retention", "seconds": 86400})
        with self.journal.db:
            self.journal.db.execute("UPDATE polls SET payload=X'00' WHERE t=?", (CLOCK - 6,))
        self.e._recover()
        self.assertEqual(self.e.rows("SELECT t,tx FROM readings ORDER BY t"),
                         [dict(t=CLOCK - 9, tx=1650), dict(t=CLOCK - 3, tx=0), dict(t=CLOCK, tx=1650)])
        self.assertIn("damaged", self.e.handle({"action": "snapshot"})["error"])
        self.assertEqual(list(self.journal.recover(0, CLOCK + 1)), [])

    def test_count_and_size_caps_mark_the_first_survivor(self):
        for limit, budget in ((2, 65536), (100, 2 * len(engine.poll_codec.pack(sample(CLOCK))) + 32)):
            self.stage([CLOCK - 6, CLOCK - 3, CLOCK], limit, budget)
            rows = list(self.journal.recover(0, CLOCK))
            self.assertEqual([(r["ts"], gap) for r, gap in rows], [(CLOCK - 3, True), (CLOCK, False)])
            self.journal.purge()

    def test_unreadable_journal_does_not_block_healthy_history(self):
        self.e.ingest(sample(CLOCK))
        self.journal.path.write_bytes(b"damaged SQLite journal")
        self.e._recover()
        self.assertIn("recovery", self.e.handle({"action": "snapshot"})["error"].lower())
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM readings"), 1)
        self.e.handle({"action": "clear"})
        self.assertFalse(self.journal.path.exists())

    def test_journal_rejects_linked_files(self):
        other = self.base / "other"
        other.write_bytes(b"untouched")
        os.link(other, self.journal.path)
        with self.assertRaises(ValueError):
            self.stage([CLOCK])
        self.assertEqual(other.read_bytes(), b"untouched")

    def test_invalid_sample_does_not_prevent_staging_its_neighbors(self):
        good = (CLOCK - 6, CLOCK)
        bad = sample(CLOCK - 3)
        bad["processes"][0]["name"] = {"not": "text"}
        self.e._journal_batch([engine.Poll(0, r, None, False)
                               for r in (sample(good[0]), bad, sample(good[1]))], set())
        self.assertEqual([r["ts"] for r, _ in self.journal.recover(0, CLOCK)], list(good))
        self.assertIn("could not be protected", self.e.handle({"action": "snapshot"})["error"])

    def test_expanding_retention_cannot_restore_an_old_waiting_poll(self):
        tick = CLOCK - 4000
        self.e.handle({"action": "retention", "seconds": 3600})
        self.e.handle({"action": "retention", "seconds": 86400})
        self.e._journal_batch([engine.Poll(0, sample(tick), None, False)], set())
        self.e._write_poll(0, sample(tick), None, False)
        self.assertEqual(list(self.journal.recover(0, CLOCK)), [])
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM readings"), 0)


if __name__ == "__main__" and sys.argv[1:2] == ["--crash"]:
    crash_during_write(sys.argv[2])
