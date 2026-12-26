"""Read-only replay of sender attribution on synthetic Mac and Windows polls."""

from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "scope")]
import casefile
import transfer_owner
from test_engine import CLOCK, engine, flow, process, replay_engine, sample


class TransferOwner(unittest.TestCase):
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
        self.e.ingest(sample(self.now, tasks, flows))

    def report(self, t=3, kind="burst"):
        with self.e.lock:
            self.e.flush()
            with self.e.db:
                note = self.e.db.execute(
                    "INSERT INTO notes(t,kind,app,title) VALUES(?,?,?,?)",
                    (CLOCK + t, kind, "Example", "Test"),
                ).lastrowid
            return casefile.describe(self.e, self.now, {"note": note})

    def owners(self, report):
        old = deepcopy(report)
        writes = self.e.db.total_changes
        peer = next(p for p in report["peers"] if p["remote"] == "8.8.8.8")
        with self.e.lock:
            result = transfer_owner.describe(self.e, report, peer)
        self.assertEqual(report, old)
        self.assertEqual(self.e.db.total_changes, writes)
        json.dumps(result, allow_nan=False)
        return result

    def test_same_address_only_by_socket_owner_in_both_windows(self):
        tasks = [process(), dict(process(pid=22), name="Worker", ppid=17)]
        worker = dict(flow(pid=22, delta=100), name="Worker")
        for t in range(3, 70, 3):
            flows = [flow(delta=15), worker, flow(ip="1.1.1.1", delta=110),
                     flow(ip="127.0.0.1", delta=700), flow("Other", pid=52, delta=500)]
            if t > 63:
                flows = [worker, flow(pid=19, delta=220), flow(ip="1.1.1.1", delta=800)]
            self.push(t, flows, tasks)
        for kind in ("burst", "upload"):
            result = self.owners(self.report(63, kind))
            self.assertEqual(result["status"], "matched")
            self.assertEqual((result["duringTx"], result["followTx"]), (2300, 640))
            rows = result["senders"]
            self.assertEqual([(p["name"], p["pid"], p["duringTx"], p["followTx"]) for p in rows],
                             [("Worker", 22, 2000, 200), ("Example", 19, 0, 440), ("Example", 17, 300, 0)])
            self.assertEqual((rows[0]["first"], rows[0]["last"]), (CLOCK + 6, CLOCK + 69))
            self.assertEqual((rows[0]["continuity"], rows[0]["ppid"], rows[0]["parent"]),
                             ("observed", 17, "Example"))
            self.assertTrue(rows[0]["present"])
            self.assertEqual(rows[0]["started"], CLOCK - 10)
            self.assertEqual(rows[1]["continuity"], "unavailable")
            self.assertFalse(rows[1]["present"])
            self.assertEqual(result["byName"], [
                dict(name="Worker", duringTx=2000, followTx=200, senders=1),
                dict(name="Example", duringTx=300, followTx=440, senders=2),
            ])

    def test_name_totals_include_hidden_senders_and_order_by_combined_upload(self):
        self.push(3, [dict(flow(pid=i, delta=10), name="Worker") for i in range(1, 10)]
                  + [dict(flow(pid=20, delta=60), name="Main")])
        self.push(6, [dict(flow(pid=10, delta=42), name="Worker"),
                      dict(flow(pid=21, delta=75), name="Sync")])
        with patch.object(transfer_owner, "MAX_SENDERS", 2):
            result = self.owners(self.report())
        self.assertEqual([s["pid"] for s in result["senders"]], [21, 20])
        self.assertEqual(result["senderCount"], 12)
        self.assertEqual(result["nameCount"], 3)
        self.assertEqual(result["byName"], [
            dict(name="Worker", duringTx=90, followTx=42, senders=10),
            dict(name="Sync", duringTx=0, followTx=75, senders=1),
        ])

    def test_valid_ticks_and_follow_edge_even_when_session_metadata_lags(self):
        for t in (3, 6, 9, 12):
            self.push(t, [flow(delta=t)])
        report = self.report()
        with self.e.db:
            self.e.db.execute("UPDATE connections SET last=?", (CLOCK,))
            self.e.db.execute("DELETE FROM detail_ticks WHERE t=?", (CLOCK + 6,))
        self.assertEqual(self.owners(report)["status"], "incomplete")
        report = self.report()
        self.assertEqual(self.owners(report)["followTx"], 21)
        report["follow"].update(end=CLOCK + 9, shortened=True, tx=9)
        report["peers"][0]["followTx"] = 9
        self.assertEqual(self.owners(report)["followTx"], 9)

    def test_no_partial_attribution_when_totals_or_ownership_change(self):
        self.push(3, [flow(delta=17), flow(ip="1.1.1.1", delta=2)])
        self.push(6, [flow(delta=12)])
        report = self.report()
        with patch.object(transfer_owner, "MAX_DELTAS", 1):
            self.assertEqual(self.owners(report)["status"], "incomplete")
        for row, field in ((report["during"], "tx"), (report["follow"], "tx"),
                           (report["peers"][0], "tx"), (report["peers"][0], "followTx"),
                           (report["processes"][0], "tx")):
            row[field] += 1
            self.assertEqual(self.owners(report)["senders"], [])
            row[field] -= 1
        with self.e.db:
            self.e.db.execute("UPDATE connections SET pid=411")
        self.assertEqual(self.owners(report)["status"], "incomplete")

    def test_reused_pid_across_follow_up_retains_socket_totals_only(self):
        self.push(3, [flow(delta=8)])
        self.push(6, [], [])
        self.push(9, [flow(delta=10)], [process(started=CLOCK + 9)])
        owner, = self.owners(self.report())["senders"]
        self.assertEqual((owner["duringTx"], owner["followTx"]), (8, 10))
        self.assertEqual(owner["continuity"], "ambiguous")
        self.assertIsNone(owner["ppid"])
        self.assertFalse(owner["present"])

    def test_missing_task_span_and_recycled_parent(self):
        sender = dict(process(), ppid=33)
        self.push(3, [flow()], [sender, process("Original", pid=33)])
        self.push(6, [flow()], [sender, process("Replacement", pid=33, started=CLOCK + 5)])
        owner, = self.owners(self.report())["senders"]
        self.assertIsNone(owner["parent"])
        self.assertTrue(owner["present"])
        with self.e.db:
            self.e.db.execute("UPDATE tasks SET first=? WHERE pid=17", (CLOCK + 6,))
        owner, = self.owners(self.report())["senders"]
        self.assertEqual(owner["continuity"], "unavailable")
        self.assertFalse(owner["present"])

    def test_gap_inside_task_span_disables_live_inspection(self):
        for t in (3, 6, 9):
            self.push(t, [flow()] if t != 6 else [])
        with self.e.db:
            self.e.db.execute("DELETE FROM detail_ticks WHERE t=?", (CLOCK + 6,))
        owner, = self.owners(self.report())["senders"]
        self.assertEqual(owner["continuity"], "unavailable")
        self.assertFalse(owner["present"])

    def test_missing_or_non_integral_byte_totals_fail_closed(self):
        self.push(3, [flow(delta=7)])
        report = self.report()
        for row in (report["peers"][0], report["processes"][0]):
            for tx in (None, -7, 7.0, "7", True, 2**64):
                row["tx"] = tx
                result = self.owners(report)
                self.assertEqual(result["status"], "incomplete")
                self.assertEqual(result["byName"], [])
            row["tx"] = 7

    def test_corrupt_local_deltas_cannot_overflow_or_cancel_one_another(self):
        self.push(3, [flow(delta=7), flow(port=8443, delta=5)])
        report = self.report()
        with self.e.db:
            self.e.db.execute("UPDATE socket_delta SET tx=CASE WHEN tx=7 THEN 13 ELSE -1 END")
        self.assertEqual(self.owners(report)["status"], "incomplete")
        with self.e.db:
            self.e.db.execute("UPDATE socket_delta SET tx=?", (2**62,))
        self.assertEqual(self.owners(report)["status"], "incomplete")

    def test_task_budget_never_turns_reused_pid_into_a_unique_match(self):
        self.push(3, [flow()])
        self.push(6, [], [])
        self.push(9, [flow()], [process(started=CLOCK + 9)])
        with patch.object(transfer_owner, "MAX_TASKS", 1):
            result = self.owners(self.report())
        owner, = result["senders"]
        self.assertEqual(result["status"], "matched")
        self.assertEqual(owner["continuity"], "unavailable")
        self.assertFalse(owner["present"])
        self.assertIsNone(owner["ppid"])

    def test_windows_lifetime_and_same_second_reuse(self):
        lifetime = "134444735900012345"
        task = dict(process(pid=18), lifetime=lifetime)
        self.push(3, [dict(flow(pid=18), lifetime=lifetime)], [task])
        sender, = self.owners(self.report())["senders"]
        self.assertEqual(sender["lifetime"], lifetime)
        self.assertTrue(sender["present"])
        self.push(6, [], [dict(task, lifetime="134444735900012346")])
        sender, = self.owners(self.report())["senders"]
        self.assertNotIn("lifetime", sender)
        self.assertFalse(sender["present"])

    def test_windows_socket_task_conflict_in_follow_up(self):
        task = dict(process(pid=19), lifetime="134444735900012345")
        self.push(3, [dict(flow(pid=19), lifetime=task["lifetime"])], [task])
        self.push(6, [dict(flow(pid=19), lifetime="134444735900012346")], [task])
        self.push(9, [], [task])
        sender, = self.owners(self.report())["senders"]
        self.assertEqual(sender["continuity"], "ambiguous")
        self.assertFalse(sender["present"])
        self.assertNotIn("lifetime", sender)

    def test_later_windows_conflict_does_not_hide_one_on_the_selected_transfer(self):
        task = dict(process(pid=19), lifetime="134444735900012345")
        self.push(3, [flow(delta=100)], [process(), task])
        self.push(6, [dict(flow(pid=19), lifetime="134444735900012346")], [task])
        # The engine records only the most recent conflict for this task.
        other = dict(flow(pid=19, ip="1.1.1.1"), lifetime="134444735900012347")
        self.push(9, [other], [task])
        self.push(12, [], [task])
        self.assertEqual(self.e.current_task(task)[1], CLOCK + 9)
        for age in (0, 16):
            self.now = CLOCK + 12 + age
            sender = self.owners(self.report())["senders"][0]
            self.assertEqual((sender["pid"], sender["last"]), (19, CLOCK + 6))
            self.assertEqual(sender["continuity"], "ambiguous")
            self.assertFalse(sender["present"])
            self.assertIsNone(sender["ppid"])
            self.assertNotIn("lifetime", sender)

    def test_late_close_cannot_link_to_a_new_task_with_the_same_name(self):
        task = dict(process(pid=19, started=CLOCK + 2), lifetime="134444735900012346")
        late = dict(flow(pid=19, delta=991), closed=True, state="CLOSED", lifetime="134444735900012345")
        self.push(3, [late], [task])
        self.push(6, [], [task])
        sender, = self.owners(self.report())["senders"]
        self.assertEqual(sender["duringTx"], 991)
        self.assertEqual(sender["continuity"], "ambiguous")
        self.assertFalse(sender["present"])
        self.assertIsNone(sender["parent"])

    def test_stale_sample_and_display_limit(self):
        self.push(3, [flow(pid=i, delta=i) for i in range(1, 18)])
        self.now += 16
        with patch.object(transfer_owner, "MAX_SENDERS", 2):
            result = self.owners(self.report())
        self.assertTrue(result["truncated"])
        self.assertEqual(result["senderCount"], 17)
        self.assertEqual(result["duringTx"], sum(range(1, 18)))
        self.assertEqual([r["pid"] for r in result["senders"]], [17, 16])
        self.assertFalse(result["senders"][0]["present"])
