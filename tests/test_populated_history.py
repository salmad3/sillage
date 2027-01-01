"""Exercise the populated benchmark against disposable replay storage."""

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "qa/closing"))
from test_engine import CLOCK, engine, replay, sample
import populated


class PopulatedHistoryTests(unittest.TestCase):
    def test_fixture_matches_the_real_limits(self):
        self.assertEqual(populated.LIMITS, dict(tasks=engine.MAX_TASKS, connections=engine.MAX_CONNECTIONS))
        self.assertEqual(populated.WEEK, engine.WEEK)

    def test_existing_history_is_never_opened_for_seeding(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(replay, "open_history") as open_history:
            (Path(folder) / "history.sqlite").touch()
            with self.assertRaisesRegex(AssertionError, "fresh database"):
                populated.seed(engine, replay, folder)
            open_history.assert_not_called()

    def test_cap_evictions_preserve_live_measurements(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(engine, "now", return_value=CLOCK), \
                patch.object(engine, "MAX_TASKS", 5000), patch.object(engine, "MAX_CONNECTIONS", 6000), \
                patch.object(populated, "LIMITS", dict(tasks=5000, connections=6000)):
            populated.seed(engine, replay, folder)
            with self.assertRaisesRegex(AssertionError, "fresh database"):
                populated.seed(engine, replay, folder)
            _, db = replay.open_history(Path(folder))
            try:
                for table, count in populated.LIMITS.items():
                    self.assertEqual(db.execute(f"""SELECT count(*) FROM {table}
                        WHERE length(id)=16 AND substr(id,13,1)='4'""").fetchone()[0], count)
                with self.assertRaisesRegex(AssertionError, "scattered"):
                    populated.baseline(db)
            finally:
                db.close()
            e = engine.Engine(folder, host=replay)
            try:
                self.assertEqual(e.history_size("readings"), engine.WEEK // engine.PERIOD)
                self.assertEqual(e.val("SELECT min(t) FROM readings"), CLOCK - engine.WEEK)
                self.assertEqual(e.val("SELECT max(t) FROM readings"), CLOCK - engine.PERIOD)
                self.assertEqual(e.history_size("socket_delta"), engine.MAX_CONNECTIONS)
                before = populated.baseline(e.db)

                def write(t):
                    e._save_polls([(sample(t, processes=[], flows=[]), False)])

                ingest = e.ingest

                def add_rows(poll):
                    ingest(poll)
                    populated.churn(e, int(poll["ts"]))

                with patch.object(e, "ingest", add_rows):
                    for t in (CLOCK, CLOCK + 3, CLOCK + 6):
                        write(t)
                populated.verify(e.db, before, CLOCK, CLOCK + 6)
                self.assertEqual(e.val("SELECT count(*) FROM socket_delta WHERE t>=?", (CLOCK,)), 0)
                self.assertEqual(e.val("SELECT rx FROM readings WHERE t=?", (CLOCK + 6,)), 3300)
                with self.assertRaisesRegex(AssertionError, "size-based eviction"):
                    populated.verify(e.db, populated.baseline(e.db), CLOCK, CLOCK + 6)
                write(CLOCK + 9)
                with self.assertRaisesRegex(AssertionError, "Missing per-poll churn"):
                    populated.verify(e.db, before, CLOCK, CLOCK + 9)
            finally:
                e.stop()
