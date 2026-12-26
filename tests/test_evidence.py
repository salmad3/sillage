"""Synthetic, offline checks for alert-specific historical investigations."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT), str(ROOT / "scope")]
import evidence
from test_engine import CLOCK, engine, flow, process, sample, replay_engine


def socket(ip="8.8.8.8", rx=1, tx=1, **options):
    return dict(flow(ip=ip, **options), drx=rx, dtx=tx)


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.now = CLOCK
        folder = tempfile.TemporaryDirectory(prefix="scope-evidence-")
        self.addCleanup(folder.cleanup)
        clock = patch.object(engine, "now", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.e = replay_engine(folder.name)
        self.addCleanup(self.e.stop)

    def push(self, offset, *flows, **kwargs):
        self.now = CLOCK + offset
        self.e.ingest(sample(self.now, flows=list(flows), **kwargs))

    def note(self, offset=120, kind="spread", app="Example"):
        with self.e.db:
            return self.e.db.execute(
                "INSERT INTO notes(t,kind,app,title,body,level) VALUES(?,?,?,?,?,?)",
                (
                    CLOCK + offset,
                    kind,
                    app,
                    "Recorded alert",
                    "Original observation",
                    "Info",
                ),
            ).lastrowid

    def inspect(self, ident):
        self.e.flush()
        before = self.e.db.total_changes
        result = evidence.investigation(self.e, self.now, {"id": ident})
        self.assertEqual(before, self.e.db.total_changes)
        json.dumps(result, allow_nan=False)
        return result

    def test_validation_retention_review_state_and_empty_history(self):
        for invalid in [None, 0, -4, 1.1, True, 2**63, "1"]:
            with self.assertRaises(ValueError):
                self.inspect(invalid)
        for offset in (1, -engine.WEEK - 1):
            with self.assertRaises(ValueError):
                self.inspect(self.note(offset))
        ident = self.note(0)
        self.e.handle({"action": "review", "note": ident, "value": True})
        case = self.inspect(ident)
        self.assertEqual(case["note"]["reviewed"], 1)
        self.assertEqual(case["note"]["id"], ident)
        self.assertEqual(case["note"]["body"], "Original observation")
        self.assertIsNone(case["historyStart"])
        self.assertEqual(case["peers"], [])
        self.assertIsNone(case["during"]["new"])
        self.assertEqual(case["during"]["coverage"], 0)
        self.assertEqual(case["after"]["samples"], 0)
        self.assertEqual(case["follow"]["start"], case["follow"]["end"])
        self.e.handle({"action": "clear"})
        with self.assertRaises(ValueError):
            self.inspect(ident)

    def test_adjacent_minutes_app_scope_arrival_and_recurrence(self):
        for second in range(0, 190, 3):
            old = socket("8.8.8.8", 100, 10)
            idle = socket("1.1.1.1", 0, 0)
            new = socket("9.9.9.9", 55, 6)
            other = socket("9.9.9.9", 4000, 4000, app="Other")
            private = socket("192.168.1.3", 10000, 10000)
            peers = [other, private]
            if second <= 120:
                peers += [old, idle]
            if second in (0, 120):  # outside the previous minute but retained
                peers.append(socket("8.8.4.4", 6, 0, port=80))
            if second in (120, 180, 183):
                peers += [new, socket("9.9.9.9", 4, 1, port=8443)]
            if second == 123:
                peers.append(socket("1.0.0.1", 8, 90))
            self.push(second, *peers)
        result = self.inspect(self.note())
        self.assertFalse(result["truncated"])
        self.assertEqual(result["scope"], "Internet")
        self.assertEqual(result["historyStart"], CLOCK)
        for key, sent, received in [
            ("before", 200, 2000),
            ("during", 207, 2065),
            ("after", 97, 67),
        ]:
            m = result[key]
            self.assertEqual((m["samples"], m["good"], m["coverage"]), (20, 20, 60))
            self.assertEqual((m["rx"], m["tx"]), (received, sent))
            self.assertEqual(m["tx"], m["publicTx"])
        event = result["during"]
        self.assertEqual(event["start"], CLOCK + 60)
        self.assertEqual(event["end"], CLOCK + 120)
        self.assertEqual(event["peakTx"], 17)
        self.assertEqual((event["visible"], event["active"]), (4, 3))
        self.assertEqual((event["new"], event["arrived"]), (1, 2))
        self.assertEqual(result["after"]["new"], 1)
        ips = {p["remote"]: p for p in result["peers"]}
        self.assertEqual(len(ips), 4)
        self.assertTrue(ips["8.8.4.4"]["arrived"])
        self.assertFalse(ips["8.8.4.4"]["new"])
        self.assertIsNone(ips["1.1.1.1"]["firstByte"])
        self.assertEqual(ips["8.8.8.8"]["firstByte"], CLOCK + 63)
        self.assertEqual(ips["8.8.8.8"]["lastByte"], CLOCK + 120)
        new = ips["9.9.9.9"]
        self.assertEqual(new["ports"], [443, 8443])
        self.assertTrue(new["new"])
        self.assertEqual((new["rx"], new["tx"]), (59, 7))
        self.assertEqual((new["followRx"], new["followTx"]), (118, 14))
        self.assertEqual(new["earlyFollowLast"], CLOCK + 180)
        self.assertEqual(new["followLast"], CLOCK + 183)
        self.assertEqual(result["follow"]["active"], 2)
        self.assertEqual(result["follow"]["returning"], 1)
        self.assertEqual(result["follow"]["coverage"], 69)
        self.assertEqual(sum(p["tx"] for p in result["ports"]), 207)
        self.assertEqual(sum(p["rx"] for p in result["processes"]), 2065)

    def test_upload_includes_loopback_and_wildcard_without_inventing_peer(self):
        for second in (0, 3, 6):
            self.push(
                second,
                socket(tx=5),
                socket("127.0.0.1", tx=20),
                dict(socket("*", tx=30, port=0), proto="UDP", state="BOUND"),
            )
        upload = self.inspect(self.note(6, "upload"))
        self.assertEqual(upload["scope"], "All")
        self.assertEqual(upload["during"]["tx"], 110)
        self.assertEqual(upload["during"]["publicTx"], 10)
        self.assertEqual(upload["during"]["visible"], 2)
        self.assertEqual(upload["during"]["active"], 2)
        self.assertEqual(upload["peers"][0]["scope"], "Loopback")
        self.assertEqual(sum(p["tx"] for p in upload["ports"]), 110)
        for kind in ("burst", "first", "spread", "listen", "ram", "cpu"):
            case = self.inspect(self.note(6, kind))
            self.assertEqual(case["during"]["tx"], 10)
            self.assertEqual(case["during"]["visible"], 1)

    def test_spread_crossing_distinguishes_idle_retained_new_and_last_poll(self):
        # Simulate a busy browser with 19 transferring and 10 idle sockets.
        # Eight addresses arrive three seconds before the flag, four at it.
        for second in range(0, 181, 3):
            peers = [
                socket(f"8.8.8.{i}", 200 if i <= 19 else 0, 10 if i <= 19 else 0)
                for i in range(1, 30)
            ]
            if second == 117:
                peers += [socket(f"1.1.1.{i}") for i in range(1, 9)]
            elif second == 120:
                peers += [socket(f"9.9.9.{i}") for i in range(1, 5)]
            elif second > 120:
                peers += [socket(f"1.1.1.{i}", tx=0) for i in (1, 2)]
            self.push(second, *peers)
        # Older builds flagged all visible sockets. The current detector
        # ignores retained idle sockets. A saved note still opens as-is.
        self.assertIsNone(self.e.val("SELECT id FROM notes WHERE kind='spread'"))
        case = self.inspect(self.note())
        during = case["during"]
        self.assertEqual(during["visible"], 41)
        self.assertEqual(during["active"], 31)
        self.assertEqual(during["new"], 12)
        self.assertEqual(during["arrived"], 4)
        self.assertEqual(case["after"]["active"], 21)
        self.assertEqual(case["after"]["new"], 0)
        last = [peer for peer in case["peers"] if peer["arrived"]]
        self.assertEqual(
            {peer["remote"] for peer in last}, {f"9.9.9.{i}" for i in range(1, 5)}
        )
        self.assertTrue(all(peer["followLast"] is None for peer in last))

    def test_resource_evidence_survives_network_detail_expiry(self):
        for second in range(0, 151, 3):
            self.push(second, processes=[process(cpu=75, rss=2048)])
        with self.e.db:
            self.e.db.execute("DELETE FROM detail_ticks")
        case = self.inspect(self.note(120, "ram"))
        self.assertEqual(case["during"]["coverage"], 0)
        (process_row,) = case["processes"]
        self.assertEqual(process_row["rss"], 2048)
        self.assertTrue(process_row["partial"])

    def test_missing_and_partial_detail_never_invents_traffic_or_new_peers(self):
        for second in range(0, 184, 3):
            self.push(second, socket(tx=45))
        note = self.note()
        with self.e.db:
            self.e.db.execute(
                "DELETE FROM detail_ticks WHERE t BETWEEN ? AND ?",
                (CLOCK + 63, CLOCK + 71),
            )
        case = self.inspect(note)
        self.assertEqual(case["during"]["coverage"], 51)
        self.assertEqual(case["during"]["tx"], 17 * 45)
        self.assertIsNone(case["during"]["new"])
        self.assertIsNone(case["after"]["new"])
        self.assertIsNone(case["peers"][0]["new"])
        with self.e.db:
            self.e.db.execute(
                "DELETE FROM detail_ticks WHERE t>? AND t<=?", (CLOCK + 60, CLOCK + 120)
            )
        case = self.inspect(note)
        self.assertEqual(case["during"]["tx"], 0)
        self.assertEqual(case["during"]["visible"], 0)
        self.assertEqual(case["during"]["good"], 0)
        self.assertEqual(case["during"]["samples"], 20)
        self.assertEqual(case["peers"], [])

    def test_missing_trigger_explicit_even_when_other_poll_coverage_high(self):
        for second in range(0, 121, 3):
            self.push(second, socket())
        note = self.note()
        case = self.inspect(note)
        self.assertTrue(case["during"]["endValid"])
        self.assertFalse(case["follow"]["endValid"])
        with self.e.db:
            self.e.db.execute("DELETE FROM detail_ticks WHERE t=?", (CLOCK + 120,))
        case = self.inspect(note)
        self.assertFalse(case["during"]["endValid"])
        self.assertEqual(case["during"]["coverage"], 57)
        self.assertEqual(case["during"]["tx"], 19)

    def test_session_listener_state_and_orphan_socket_owner(self):
        listener = socket(rx=0, tx=0, port=8000, listen=True)
        helper = dict(socket(pid=23), name="Worker")
        for second in range(0, 124, 3):
            self.push(
                second, listener, helper, processes=[process(cpu=second, rss=second)]
            )
        case = self.inspect(self.note(120, "listen"))
        (item,) = case["listeners"]
        self.assertEqual(item["lport"], 8000)
        self.assertFalse(item["confirmed"])
        procs = {p["pid"]: p for p in case["processes"]}
        self.assertTrue(procs[17]["atEvent"])
        self.assertTrue(procs[17]["present"])
        self.assertEqual(procs[17]["started"], CLOCK - 10)
        self.assertEqual(procs[17]["cpu"], 123)
        self.assertTrue(procs[17]["partial"])
        self.assertEqual(procs[23]["name"], "Worker")
        self.assertEqual(procs[23]["tx"], 20)
        self.assertIsNone(procs[23]["cpu"])
        self.assertFalse(procs[23]["present"])
        self.assertTrue(
            self.inspect(self.note(123, "listen"))["listeners"][0]["confirmed"]
        )

    def test_past_process_and_reused_pid_cannot_verify_as_running(self):
        self.push(0, socket())
        self.push(3, socket())
        self.push(6, processes=[])
        self.push(9, socket(), processes=[process(started=CLOCK + 9)])
        case = self.inspect(self.note(3, "cpu"))
        (p,) = case["processes"]
        self.assertFalse(p["present"])
        self.assertEqual(p["started"], 0)
        (composite,) = self.inspect(self.note(9, "cpu"))["processes"]
        self.assertTrue(composite["ambiguous"])
        self.assertFalse(composite["present"])
        self.assertIsNone(composite["cpu"])

    def test_windows_lifetime_only_for_a_matching_live_process(self):
        # Windows creation ticks exceed the exact integer range of JavaScript.
        lifetime = "134444735900012345"
        self.push(0, processes=[dict(process(), lifetime=lifetime)])
        note = self.note(0, "cpu")
        (current,) = self.inspect(note)["processes"]
        self.assertTrue(current["present"])
        self.assertEqual(current["lifetime"], lifetime)

        self.now += 16
        (stale,) = self.inspect(note)["processes"]
        self.assertFalse(stale["present"])
        self.assertNotIn("lifetime", stale)

        # A PID can be reused within the same rounded start second.
        replacement = dict(process(), lifetime="134444735900012346")
        self.push(21, processes=[replacement])
        (reused,) = self.inspect(note)["processes"]
        self.assertFalse(reused["present"])
        self.assertNotIn("lifetime", reused)
        (composite,) = self.inspect(self.note(21, "cpu"))["processes"]
        self.assertTrue(composite["ambiguous"])
        self.assertNotIn("lifetime", composite)

    def test_socket_owner_replaced_between_windows_snapshots(self):
        self.push(0, processes=[process(app="Other", pid=52)])
        task = dict(process(), lifetime="134444735900012346")
        peer = dict(socket(tx=999), proto="UDP", lifetime="134444735900012345")
        self.push(3, peer, processes=[task])
        note = self.note(3, "burst")
        self.push(6, processes=[task])
        (owner,) = self.inspect(note)["processes"]
        self.assertEqual(owner["tx"], 999)
        self.assertTrue(owner["ambiguous"])
        self.assertFalse(owner["present"])
        self.assertNotIn("lifetime", owner)
        # A later conflict replaces the recorded timestamp. It cannot
        # restore eligibility for inspection of the earlier transfer.
        self.push(9, peer, processes=[task])
        (again,) = self.inspect(note)["processes"]
        self.assertTrue(again.get("ambiguous"))
        self.assertFalse(again["present"])
        self.assertNotIn("lifetime", again)

    def test_committed_delta_survives_metadata_lag(self):
        for second in range(0, 121, 3):
            self.push(second, socket())
        self.e.flush()
        with self.e.db:
            self.e.db.execute("UPDATE connections SET last=?", (CLOCK + 57,))
        case = self.inspect(self.note())
        self.assertEqual(case["during"]["visible"], 1)
        self.assertEqual(case["during"]["active"], 1)
        self.assertEqual(case["during"]["tx"], 20)
        self.assertEqual(case["peers"][0]["last"], CLOCK + 120)

    def test_delayed_close_cannot_verify_the_replacement_executable(self):
        for offset, exact in ((3, True), (75, False)):
            self.push(offset - 3, processes=[])
            task = process(pid=offset, started=CLOCK + offset - 1)
            late = dict(socket(pid=offset, tx=991), started=CLOCK - 4, closed=True, state="CLOSED")
            if exact:
                task.update(lifetime="134444735900012346")
                late.update(lifetime="134444735900012345", started=task["started"])
            self.push(offset, late, processes=[task])
            self.push(offset + 3, processes=[task])
            owner = next(p for p in self.inspect(self.note(offset))["processes"] if p["pid"] == offset)
            self.assertEqual(owner["tx"], 991)
            self.assertFalse(owner["present"])
            self.assertTrue(owner["ambiguous"])
            self.assertNotIn("lifetime", owner)

    def test_followup_stops_at_complete_poll_before_budget(self):
        for second in range(0, 196, 3):
            self.push(second, socket(), socket("1.1.1.1"))
        with patch.object(evidence, "EXTRA_DELTAS", 3):
            case = self.inspect(self.note())
        self.assertTrue(case["follow"]["shortened"])
        self.assertEqual(case["follow"]["tx"], 42)
        self.assertEqual(case["after"]["tx"], 40)
        self.assertEqual(case["peers"][0]["followLast"], CLOCK + 183)

    def test_followup_does_not_treat_initially_idle_peers_as_repeat_transfers(self):
        self.push(0)
        self.push(3, socket(), socket("1.1.1.1", 0, 0))
        self.push(6, socket(), socket("1.1.1.1"), socket("9.9.9.9"))
        follow = self.inspect(self.note(3))["follow"]
        self.assertEqual(follow["active"], 3)
        self.assertEqual(follow["previouslyVisible"], 2)
        self.assertEqual(follow["returning"], 1)

    def test_counts_precede_limits_and_arrivals_survive_sort(self):
        for second in range(0, 121, 3):
            peers = [socket(tx=300)]
            if second == 120:
                peers += [socket(f"1.2.3.{i}") for i in range(1, 171)]
            self.push(second, *peers)
        case = self.inspect(self.note())
        self.assertTrue(case["truncated"])
        self.assertEqual(case["during"]["visible"], 171)
        self.assertEqual(case["during"]["new"], 170)
        self.assertEqual(case["during"]["arrived"], 170)
        self.assertEqual(len(case["peers"]), evidence.LIMIT)
        self.assertTrue(all(p["arrived"] for p in case["peers"]))


if __name__ == "__main__":
    unittest.main()
