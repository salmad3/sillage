"""Exercise the bounded saved-minute projection with synthetic socket and task records."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "scope")]
import alert_minute
from test_engine import CLOCK, engine, flow, process, replay_engine, sample


class AlertMinuteTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.now = CLOCK
        clock = patch.object(engine, "now", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.e = replay_engine(folder.name)
        self.addCleanup(self.e.stop)
        self.push(0, [])

    def push(self, offset, flows, tasks=None):
        self.now = CLOCK + offset
        self.sample = sample(self.now, tasks, flows)
        self.e.ingest(self.sample)

    def minute(self, *kinds, detailed=True):
        notes = [dict(id=i, app="Example", t=self.now, kind=kind) for i, kind in enumerate(kinds, 1)]
        changes = self.e.db.total_changes
        result = alert_minute.capture(self.e, self.sample, self.now, notes, detailed)
        self.assertEqual(changes, self.e.db.total_changes)
        json.dumps(result, allow_nan=False)
        return [result[n["id"]] for n in notes]

    def test_exact_minute_crosses_stale_session_writes_and_is_scanned_once(self):
        worker = dict(flow(pid=712, delta=210), name="Helper")
        for t in range(3, 64, 3):
            self.push(t, [flow(delta=10), worker, flow(ip="1.1.1.1", delta=15),
                          flow(ip="127.0.0.1", delta=999), flow("Other", pid=498, delta=9999)])
        self.assertLess(self.e.val("SELECT MAX(last) FROM connections"), self.now)
        queries = []
        self.e.db.set_trace_callback(queries.append)
        try:
            public, all_sockets = self.minute("burst", "upload")
        finally:
            self.e.db.set_trace_callback(None)
        self.assertEqual(sum("socket_delta" in q for q in queries), 1)
        self.assertEqual((public["scope"], all_sockets["scope"]), ("Internet", "All"))
        self.assertEqual((public["tx"], public["rx"], public["active"]), (4700, 18000, 2))
        self.assertEqual((public["samples"], public["good"], public["coverage"]), (20, 20, 60))
        self.assertEqual((all_sockets["tx"], all_sockets["publicTx"], all_sockets["active"]), (24680, 4700, 3))
        self.assertEqual(all_sockets["peers"], [
            dict(remote="8.8.8.8", rx=12000, tx=4400), dict(remote="1.1.1.1", rx=6000, tx=300)])
        self.assertIsNone(all_sockets["trace"], "The largest transfer was local")
        self.assertNotIn("127.0.0.1", json.dumps(all_sockets))
        self.assertEqual(public["trace"], dict(
            remote="8.8.8.8", tx=4400, later=0, until=self.now, coverage=0,
            senders=[dict(pid=712, name="Helper", tx=4200, later=0),
                     dict(pid=17, name="Example", tx=200, later=0)],
            otherTx=0, otherLater=0))

    def test_totals_never_copy_destinations_processes_or_listeners(self):
        for t in range(3, 61, 3):
            self.push(t, [flow(), flow(listen=True)])
        for row in self.minute("upload", "listen", "ram", "first", detailed=False):
            self.assertEqual(row["publicTx"], 6000)
            self.assertEqual((row["peers"], row["listeners"], row["processes"], row["trace"]), ([], [], [], None))
            self.assertEqual([v for v in row.values() if isinstance(v, str)], [row["scope"]])

    def test_recipients_and_senders_are_bounded_and_unknown_bytes_balance(self):
        for t in range(3, 60, 3):
            self.push(t, [])
        self.push(60, [flow(pid=i, delta=i) for i in range(1, 8)] +
                  [flow(pid=0, delta=20), dict(flow(pid=11, delta=60), name="private/filename"),
                   dict(flow(pid=12, delta=50), name="Unverified PID 12")] +
                  [flow(ip=f"1.1.1.{i}", delta=i) for i in range(1, 8)])
        row, = self.minute("spread")
        self.assertEqual(len(row["peers"]), 5)
        self.assertEqual(row["active"], 8)
        self.assertEqual([p["tx"] for p in row["peers"]], [158, 7, 6, 5, 4])
        trace = row["trace"]
        self.assertEqual([p["pid"] for p in trace["senders"]], [7, 6, 5, 4, 3])
        self.assertEqual(trace["otherTx"], 133)
        self.assertNotIn("private", json.dumps(row))

    def test_incomplete_final_poll_missing_coverage_and_ties_are_never_ranked(self):
        for t in range(3, 61, 3):
            self.push(t, [flow(delta=25), flow(ip="1.1.1.1", delta=25)])
        self.assertIsNone(self.minute("spread")[0]["trace"])
        self.push(63, [flow(delta=25)])
        self.assertIsNotNone(self.minute("burst")[0]["trace"])
        with self.e.db:
            self.e.db.execute("DELETE FROM detail_ticks WHERE t=?", (self.now,))
        incomplete, = self.minute("burst")
        self.assertEqual((incomplete["tx"], incomplete["good"]), (950, 19))
        self.assertIsNone(incomplete["trace"])
        self.push(66, [flow(delta=250)])
        with self.e.db:
            self.e.db.execute("DELETE FROM detail_ticks WHERE t BETWEEN ? AND ?", (self.now - 15, self.now - 9))
        gap, = self.minute("burst")
        self.assertLess(gap["coverage"], 54)
        self.assertIsNone(gap["trace"])

    def test_a_clipped_scan_never_reports_partial_totals_or_loses_resource_evidence(self):
        self.push(3, [flow(), flow(ip="1.1.1.1")], [dict(process(), cpu=14.2)])
        with patch.object(alert_minute, "MAX_DELTAS", 2):
            self.assertFalse(self.minute("spread")[0]["limited"])
        with patch.object(alert_minute, "MAX_DELTAS", 1):
            first, cpu = self.minute("first", "cpu")
        self.assertTrue(first["limited"])
        self.assertEqual((first["tx"], first["rx"], first["active"], first["peers"], first["trace"]),
                         (0, 0, 0, [], None))
        self.assertEqual(cpu["processes"][0]["cpu"], 14.2)

    def test_resource_and_listener_rows_use_only_the_same_app_at_the_flag(self):
        self.push(3, [flow(listen=True, port=8080), flow(listen=True, port=1234, local="127.0.0.1"),
                      flow("Other", listen=True, port=443), flow()],
                  [process(pid=i, cpu=i, rss=200 - i) for i in range(1, 8)] + [process("Other", cpu=100)])
        cpu, ram, listen = self.minute("cpu", "ram", "listen")
        self.assertEqual([p["pid"] for p in cpu["processes"]], [7, 6, 5, 4, 3])
        self.assertEqual([p["pid"] for p in ram["processes"]], [1, 2, 3, 4, 5])
        self.assertEqual(listen["listeners"], [dict(proto="TCP", port=8080, pid=17)])
        self.assertFalse(listen["processes"] or cpu["listeners"])
        self.assertFalse(cpu["peers"] or listen["peers"] or ram["peers"])

    def test_first_connection_retains_idle_public_peers_without_counting_them_as_transfers(self):
        idle = dict(flow(delta=0), drx=0)
        self.push(3, [idle, dict(idle, pid=19), dict(idle, remote="10.0.0.10"),
                      dict(idle, remote="9.9.9.9", state="SYN_SENT"),
                      dict(idle, remote="1.1.1.1", app="Other")])
        self.assertTrue(self.e.val("SELECT id FROM notes WHERE kind='first' AND app='Example'"))
        first, spread = self.minute("first", "spread")
        self.assertEqual(first["peers"], [dict(remote="8.8.8.8", rx=0, tx=0)])
        self.assertEqual((first["active"], first["rx"], first["tx"], first["trace"]), (0, 0, 0, None))
        self.assertEqual(spread["peers"], [])
        self.assertEqual(self.minute("first", detailed=False)[0]["peers"], [])

    def test_idle_peers_only_fill_free_slots_after_ranked_public_transfers(self):
        self.push(3, [dict(flow(ip=f"1.1.1.{i}", delta=0), drx=0, state="CONNECTED")
                      for i in range(1, 9)] + [flow(ip="1.1.1.1", pid=18, delta=50), flow(delta=70)])
        first, = self.minute("first")
        self.assertEqual([p["remote"] for p in first["peers"]],
                         ["8.8.8.8", "1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4"])
        self.assertEqual(first["active"], 2)

    def test_triggering_listener_precedes_existing_ports_and_later_additions(self):
        old = [flow(listen=True, port=i) for i in range(1, 8)]
        self.push(3, old)
        prior = self.e.listeners
        self.push(6, old + [flow(listen=True, port=51, local="127.0.0.1"),
                           flow(listen=True, port=9084), flow(listen=True, port=88)])
        notes = [dict(id=9, kind="listen", t=self.now, app="Example")]
        row = alert_minute.capture(self.e, self.sample, self.now, notes, True, previous_listeners=prior)[9]
        self.assertEqual([r["port"] for r in row["listeners"]], [9084, 88, 1, 2, 3])

    def test_saved_labels_are_unambiguous_and_public_addresses_have_no_zone_suffix(self):
        for name in ("", "Unknown", "Unverified PID 56", "a/b", "c:\\a", "user@site", "x --id", "a=b",
                     "a\nb", "x" * 97, "a\u202eb"):
            self.assertFalse(alert_minute.valid_sender(1, name))
        self.assertTrue(alert_minute.valid_sender(1, "Example (Renderer)"))
        self.assertFalse(alert_minute.valid_sender(True, "Example"))
        self.assertTrue(alert_minute.public_ip("2606:4700:4700::1111"))
        for ip in ("1.1.1.1%private", "127.0.0.1", "10.0.0.1", "::ffff:192.168.1.10", "example.test"):
            self.assertFalse(alert_minute.public_ip(ip))

    def test_since_barrier_never_reintroduces_an_earlier_consent_period(self):
        for t in range(3, 61, 3):
            self.push(t, [flow(ip="1.1.1.1" if t < 57 else "8.8.8.8")])
        notes = [dict(id=9, kind="burst", t=self.now, app="Example")]
        row = alert_minute.capture(self.e, self.sample, self.now, notes, True, since=CLOCK + 57)[9]
        self.assertEqual((row["tx"], row["good"], row["coverage"]), (600, 2, 6))
        self.assertEqual([p["remote"] for p in row["peers"]], ["8.8.8.8"])
        self.assertIsNone(row["trace"])

    def test_ambiguous_and_unrepresentable_bytes_cannot_establish_a_leader(self):
        for t in range(3, 61, 3):
            self.push(t, [flow(), flow(ip="*", delta=1)])
        upload, spread = self.minute("upload", "spread")
        self.assertIsNone(upload["trace"])
        self.assertEqual(spread["trace"]["tx"], 6000)
        with self.e.db:
            self.e.db.execute("UPDATE socket_delta SET tx=? WHERE t=?", (2**53, self.now))
        self.assertTrue(self.minute("burst")[0]["limited"])
        with self.e.db:
            self.e.db.execute("UPDATE socket_delta SET tx=5 WHERE t=?", (self.now,))
            self.e.db.execute("DELETE FROM connections WHERE remote='*'")
        missing, = self.minute("upload")
        self.assertTrue(missing["limited"])
        self.assertIsNone(missing["trace"])

    def test_already_observed_poll_is_not_kept_across_a_policy_barrier(self):
        self.push(3, [flow()])
        notes = [dict(id=9, kind="burst", t=self.now, app="Example")]
        self.assertEqual(alert_minute.capture(self.e, self.sample, self.now, notes, True, since=self.now + 1), {})
