"""Synthetic, pre-alert comparisons for one app and one public address."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, engine, replay_engine
import transfer_baseline


class TransferBaselineTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        with patch.object(engine, "now", return_value=CLOCK):
            self.e = replay_engine(folder.name)
        self.addCleanup(self.e.stop)
        self.db = self.e.db
        self.db.executemany(
            """INSERT INTO connections(id,app,remote,scope,tx)
               VALUES(?,?,?,?,900000000)""",
            [
                ("one", "Example", "8.8.8.8", "Internet"),
                ("two", "Example", "8.8.8.8", "Internet"),
                ("other", "Other", "8.8.8.8", "Internet"),
                ("elsewhere", "Example", "1.1.1.1", "Internet"),
                ("local", "Example", "8.8.8.8", "Local"),
            ],
        )
        self.report = dict(
            asOf=CLOCK + 120,
            note=dict(app="Example", t=CLOCK + 60),
            during=dict(start=CLOCK, end=CLOCK + 60, coverage=60, endValid=True),
        )
        self.peer = dict(remote="8.8.8.8", scope="Internet", tx=90)

    def minute(self, age, tx=0, polls=20):
        end = CLOCK - 60 * age
        rows = [(end - 3 * i,) for i in range(polls)]
        self.db.executemany("INSERT INTO readings(t,elapsed) VALUES(?,3)", rows)
        self.db.executemany("INSERT INTO detail_ticks VALUES(?)", rows)
        if tx:
            self.db.execute("INSERT INTO socket_delta VALUES(?,'one',0,?)", (end, tx))

    def inspect(self):
        writes = self.db.total_changes
        with self.e.lock:
            result = transfer_baseline.describe(self.e, self.report, self.peer)
        self.assertEqual(writes, self.db.total_changes)
        self.assertIs(type(result["oldest"]), int)
        encoded = json.dumps({k: v for k, v in result.items() if k != "oldest"}, allow_nan=False)
        for private in ("Example", "8.8.8.8", str(CLOCK)):
            self.assertNotIn(private, encoded)
        return result

    def test_same_app_and_ip_all_sockets_only_prior_active_minutes(self):
        for i in range(9):
            self.minute(i, (i + 1) * 10)
        self.minute(60, 70)
        self.minute(15)  # Idle and receive-only minutes both have coverage.
        self.minute(16)
        self.minute(-1, 90)
        self.minute(-2, 90000)
        self.db.execute("INSERT INTO socket_delta VALUES(?,'two',0,30)", (CLOCK - 3600,))
        self.db.execute("INSERT INTO socket_delta VALUES(?,'one',1000,0)", (CLOCK - 960,))
        self.db.executemany(
            "INSERT INTO socket_delta VALUES(?,?,0,1000)",
            [(CLOCK, sid) for sid in ("other", "elsewhere", "local", "orphan")],
        )
        self.assertEqual(
            self.inspect(),
            dict(status="compared", minutes=61, covered=12, active=10, activeHours=2,
                 currentTx=90, medianTx=55, maxTx=100, atOrAbove=2, shortened=False,
                 oldest=CLOCK - 3657, span=None),
        )

    def test_missing_markers_missing_readings_and_partial_minutes(self):
        self.minute(0, 17)
        self.minute(1, 900, polls=17)  # 51 s is insufficient.
        self.minute(2, 25, polls=18)  # 54 s is enough.
        self.minute(3, 500, polls=1)
        self.db.execute("UPDATE readings SET elapsed=600 WHERE t=?", (CLOCK - 180,))
        for i, table in enumerate(("detail_ticks", "readings"), 1):
            t = CLOCK - i * 3
            self.db.execute(f"DELETE FROM {table} WHERE t=?", (t,))
            self.db.execute("INSERT INTO socket_delta VALUES(?,'one',0,300)", (t,))
        r = self.inspect()
        self.assertEqual((r["covered"], r["active"], r["maxTx"], r["medianTx"]), (2, 2, 25, 21))
        self.assertEqual(r["status"], "sparse")
        self.assertIsNone(r["atOrAbove"])

    def test_one_run_straddling_an_hour_and_incomplete_event_are_unranked(self):
        for i in range(55, 65):
            self.minute(i, 50)
        self.assertEqual(self.inspect()["status"], "sparse")
        self.minute(1, 40)
        self.assertEqual(self.inspect()["atOrAbove"], 0)
        for coverage, valid in ((53, True), (60, False)):
            self.report["during"].update(coverage=coverage, endValid=valid)
            r = self.inspect()
            self.assertEqual(r["status"], "incomplete")
            self.assertIsNone(r["atOrAbove"])

    def test_retention_excludes_history_without_treating_it_as_zero(self):
        self.e.retention = 3600
        self.minute(58, 1000)
        self.minute(57, 1000)  # Would age out during an investigation.
        self.minute(0)
        r = self.inspect()
        self.assertEqual((r["status"], r["covered"], r["active"]), ("sparse", 1, 0))
        self.assertEqual(r["oldest"], CLOCK - 57)
        self.assertIsNone(r["maxTx"])
        self.assertIsNone(r["medianTx"])
        self.assertFalse(r["shortened"])

    def test_budgets_never_include_a_partial_minute_or_partial_poll(self):
        self.minute(0, 11)
        self.minute(1, 12)
        self.minute(2, 13)
        self.db.execute("INSERT INTO socket_delta VALUES(?,'two',0,70)", (CLOCK - 60,))
        for cap, count in (("MAX_DELTAS", 2), ("EXTRA_DELTAS", 2), ("MAX_READINGS", 39)):
            with self.subTest(cap=cap), patch.object(transfer_baseline, cap, count):
                r = self.inspect()
                self.assertTrue(r["shortened"])
                self.assertEqual((r["minutes"], r["covered"], r["maxTx"]), (1, 1, 11))

    def test_other_apps_do_not_consume_recipient_budget(self):
        self.minute(0, 11)
        self.minute(61, 22)
        self.db.executemany(
            "INSERT INTO socket_delta VALUES(?,'other',0,99)",
            [(CLOCK - i * 3,) for i in range(20)],
        )
        with patch.object(transfer_baseline, "EXTRA_DELTAS", 2):
            r = self.inspect()
            self.assertFalse(r["shortened"])
            self.assertEqual((r["covered"], r["active"], r["maxTx"]), (2, 2, 22))

    def test_shared_address_over_session_budget_falls_back_to_exact_join(self):
        self.minute(0, 11)
        self.db.execute("INSERT INTO socket_delta VALUES(?,'two',0,40)", (CLOCK,))
        with patch.object(transfer_baseline, "MAX_SESSIONS", 1):
            self.assertEqual(self.inspect()["maxTx"], 51)

    def test_corrupt_counters_discard_the_whole_window_and_big_totals_stay_exact(self):
        for i, invalid in enumerate((-100, 0.5, "unknown")):
            self.minute(i, 100)
            self.db.execute("INSERT INTO socket_delta VALUES(?,'two',0,?)", (CLOCK - i * 60, invalid))
        self.minute(3, 2**62)
        self.db.execute("INSERT INTO socket_delta VALUES(?,'two',0,?)", (CLOCK - 180, 2**62 + 7))
        r = self.inspect()
        self.assertEqual((r["covered"], r["active"], r["maxTx"]), (1, 1, 2**63 + 7))

    def test_whole_transfer_uses_equal_non_overlapping_prior_spans(self):
        self.report["follow"] = dict(end=CLOCK + 120, coverage=60)
        self.peer["followTx"] = 40
        for i in range(0, 80, 8):
            self.minute(i, 55)
            self.minute(i + 1, 75)
        self.minute(2, 9999)  # Half a span is insufficient.
        r = self.inspect()
        self.assertEqual((r["maxTx"], r["atOrAbove"]), (9999, 1))
        self.assertEqual(
            r["span"],
            dict(status="compared", seconds=120, intervals=37, covered=10, active=10,
                 activeHours=2, currentTx=130, medianTx=130, maxTx=130, atOrAbove=10),
        )
        self.report["follow"]["coverage"] = 45
        self.assertEqual(self.inspect()["span"]["status"], "incomplete")
        self.assertIsNone(self.inspect()["span"]["atOrAbove"])

    def test_span_uses_actual_elapsed_time_including_partial_followup(self):
        self.report["follow"] = dict(end=CLOCK + 81, coverage=21)
        self.peer["followTx"] = 70
        self.minute(0, 80)
        self.minute(1, 10)
        self.db.execute("INSERT INTO socket_delta VALUES(?,'one',0,700)", (CLOCK - 81,))
        span = self.inspect()["span"]
        self.assertEqual((span["status"], span["seconds"], span["currentTx"]), ("sparse", 81, 160))
        self.assertEqual((span["covered"], span["maxTx"]), (1, 90))
