"""Prove attribution boundaries without sampling a machine's TCP table."""

import io
import json
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import windows_live
from platforms.windows.estats import Counts, PathStats
from platforms.windows.monitor import Monitor
from platforms.windows.process import Process
from platforms.windows.tcp import TcpConnection


class AttributionTests(unittest.TestCase):
    def setUp(self):
        self.time = 0
        self.conn = TcpConnection(41, 4, "192.0.2.1", 43000, "198.51.100.1", 443, "ESTABLISHED")
        self.owner = Process(41, 100, "example.exe", "image-a")
        self.rows = [(self.conn, 150)]
        self.data = {self.conn: Counts(300, 600)}
        self.monitor = Monitor(table=self.table, lookup=lambda pid: self.owner,
                               read=self.read, clock=lambda: self.time)

    def table(self, family, timestamps):
        self.assertTrue(timestamps)
        return self.rows.copy() if family == socket.AF_INET else []

    def read(self, row):
        result = self.data[row]
        if isinstance(result, OSError):
            raise result
        return result

    def app(self):
        self.time += 1
        return self.monitor.sample()["processes"][0]

    def test_baseline_idle_and_partial_coverage(self):
        self.assertIsNone(self.app()["rx"])
        self.assertEqual(self.app()["rx"], 0)
        other = self.conn._replace(lport=43001)
        self.rows.append((other, 160))
        self.data[other] = Counts(24000, 15000)
        self.data[self.conn] = Counts(423, 656)
        app = self.app()
        self.assertEqual((app["rx"], app["tx"], app["measured"], app["established"]), (123, 56, 1, 2))
        self.data[other] = Counts(24113, 15079)
        self.data[self.conn] = Counts(434, 661)
        app = self.app()
        self.assertEqual((app["rx"], app["tx"], app["measured"]), (124, 84, 2))

    def test_reused_pid_or_endpoint_never_inherits_a_delta(self):
        self.monitor.read_path = lambda row: PathStats(500, 20)
        self.app()
        self.data[self.conn] = Counts(48000, 53000)
        self.rows = [(self.conn, 220)]
        app = self.app()
        self.assertIsNone(app["tx"])
        self.assertIsNone(app["retrans"])
        self.owner = self.owner._replace(created=219)
        app = self.app()
        self.assertIsNone(app["tx"])
        self.assertIsNone(app["retrans"])
        self.owner = self.owner._replace(created=221)
        self.assertIsNone(self.app()["name"])
        self.assertFalse(self.monitor.previous)

    def test_unverified_pid_does_not_receive_counts(self):
        self.owner = None
        self.data.clear()
        app = self.app()
        self.assertIsNone(app["created"])
        self.assertEqual(app["connections"][0]["status"], "no owner")

    def test_owner_changed_while_reading(self):
        self.monitor.read_path = lambda row: PathStats(500, 20)
        self.app()
        identities = iter([self.owner, self.owner._replace(created=145)])
        self.monitor.lookup = lambda pid: next(identities)
        app = self.app()
        self.assertEqual((app["name"], app["rx"]), (None, None))
        self.assertIsNone(app["connections"][0]["rtt"])
        self.assertIsNone(app["retrans"])
        self.assertFalse(self.monitor.previous)

    def test_replacement_between_tables_discards_counter(self):
        self.app()

        def replace(row):
            self.rows = [(row, 222)]
            return Counts(490, 992)

        self.monitor.read = replace
        result = self.monitor.sample()
        self.assertFalse(result["processes"])
        self.assertTrue(result["warnings"])
        self.assertFalse(self.monitor.previous)

    def test_duplicate_endpoints_excluded_even_when_filtering(self):
        self.monitor.pids = {41}
        self.rows.append((self.conn._replace(pid=42), 191))
        self.data.clear()
        app = self.app()
        self.assertIsNone(app["rx"])
        self.assertEqual(app["connections"][0]["status"], "ambiguous")

    def test_enabling_counters_always_sets_a_new_baseline(self):
        self.app()
        self.data[self.conn] = Counts(350, 660, enabled_now=True)
        self.assertIsNone(self.app()["tx"])
        self.data[self.conn] = Counts(374, 694)
        self.assertEqual(self.app()["tx"], 34)

    def test_gap_and_counter_reset_restart_measurement(self):
        self.app()
        self.data[self.conn] = Counts(100, 5000)
        self.assertIsNone(self.app()["tx"])
        self.assertEqual(self.app()["tx"], 0)
        self.time += 10
        self.assertIsNone(self.app()["tx"])
        self.assertEqual(self.app()["tx"], 0)

    def test_path_requires_adjacent_monotone_observations(self):
        self.monitor.read_path = Mock(side_effect=[
            PathStats(2**32 - 1, 0), PathStats(1, 20), PathStats(15, None),
            PathStats(35, 12, enabled_now=True), PathStats(35, 11), PathStats(700, 31),
        ])
        first = self.app()["connections"][0]
        self.assertIsNone(first["retrans"])
        self.assertEqual(first["rtt"], 0)
        self.assertIsNone(self.app()["retrans"])  # wrap or reset
        measured = self.app()["connections"][0]
        self.assertEqual(measured["retrans"], 14)
        self.assertIsNone(measured["rtt"])
        self.assertIsNone(self.app()["retrans"])  # re-enabled
        self.assertEqual(self.app()["retrans"], 0)
        self.time += 10
        self.assertIsNone(self.app()["retrans"])

    def test_path_failure_loses_no_data_and_cannot_replay_old_retransmissions(self):
        self.monitor.read_path = Mock(side_effect=[
            PathStats(12, 17), PermissionError(5, "denied"), PathStats(300, 12), PathStats(311, 14),
        ])
        self.app()
        self.data[self.conn] = Counts(390, 640)
        self.time += 1
        report = self.monitor.sample()
        self.assertTrue(report["warnings"])
        group, = report["applications"]
        self.assertEqual((group["rx"], group["tx"]), (90, 40))
        self.assertIsNone(group["retrans"])
        self.assertIsNone(group["connections"][0]["rtt"])
        self.assertIsNone(self.app()["retrans"])
        self.assertEqual(self.app()["retrans"], 11)

    def test_table_failure_invalidates_baseline(self):
        self.app()
        self.time += 1
        with patch.object(self.monitor, "table", side_effect=OSError()):
            result = self.monitor.sample()
        self.assertFalse(result["processes"])
        self.assertEqual(len(result["warnings"]), 2)
        self.assertIsNone(self.app()["tx"])

    def test_permission_loss_and_restoration(self):
        self.app()
        self.data[self.conn] = PermissionError(5, "deliberately denied")
        result = self.monitor.sample()
        self.assertTrue(result["warnings"])
        self.assertIsNone(result["processes"][0]["tx"])
        self.data[self.conn] = Counts(8900, 2100)
        self.assertIsNone(self.app()["tx"])

    def test_group_by_image_across_pids_never_by_name(self):
        self.monitor.lookup = lambda pid: Process(pid, 100, "same.exe", "b" if pid == 43 else "a")
        for pid in (42, 43):
            row = self.conn._replace(pid=pid, lport=43000 + pid)
            self.rows.append((row, 160))
            self.data[row] = Counts(0, 0)
        self.app()
        self.time += 1
        for row, _ in self.rows:
            self.data[row] = Counts(300 + row.pid, 600 + row.pid)
        result = self.monitor.sample()
        groups = {item["id"]: item for item in result["applications"]}
        self.assertEqual(len(result["processes"]), 3)
        self.assertEqual(set(groups), {"a", "b"})
        self.assertEqual(groups["a"]["pids"], [41, 42])
        self.assertEqual(groups["a"]["rx"], 41 + 342)
        self.assertEqual(groups["a"]["tx"], 41 + 642)
        self.assertEqual(groups["b"]["rx"], 343)
        self.assertEqual(groups["b"]["pids"], [43])

    def test_listener_and_time_wait_do_not_generate_transfers(self):
        self.rows = [(self.conn._replace(state=s), 150) for s in ("TIME_WAIT", "LISTEN", "CLOSED")]
        self.data.clear()
        app = self.app()
        self.assertEqual(len(app["connections"]), 1)
        self.assertEqual(app["connections"][0]["status"], "listener")
        self.assertIsNone(app["tx"])

    def test_json_stream_preserves_unavailable_values(self):
        self.owner = self.owner._replace(created=133000000000000001)
        self.rows = [(self.conn, self.owner.created + 1)]
        output = io.StringIO()
        with patch.object(sys, "stdout", output), patch.object(windows_live.time, "sleep") as delay:
            windows_live.stream(self.monitor, 1, 2)
        delay.assert_called_once()
        frames = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[0]["schema"], "sillage.tcp/v1")
        group = frames[0]["applications"][0]
        self.assertNotIn("connections", group)
        app = frames[0]["processes"][0]
        self.assertEqual(group["id"], app["image_id"])
        self.assertIsNone(app["rx"])
        self.assertEqual(app["created"], "133000000000000001")
        self.assertEqual(app["connections"][0]["created"], "133000000000000002")
