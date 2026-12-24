"""Exercise Windows samples, shared history and a private loopback transfer."""

from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE if (HERE / "platforms").is_dir() else HERE.parent / "scope"))
import engine
from platforms import replay
from platforms.windows import collector, identity, process, system
from platforms.windows.estats import Counts, PathStats
from platforms.windows.monitor import Monitor
from platforms.windows.tcp import TcpConnection

_CREATED = 133_000_000_000_000_001


def _link(rx, tx, kind="physical"):
    return dict(name="Ethernet", kind=kind, up=True, rx=rx, tx=tx, rxErrors=0, txErrors=0)


class SampleTests(unittest.TestCase):
    def setUp(self):
        self.when = int(time.time()) - 12
        self.wall = self.when
        self.task = dict(
            pid=41, created=_CREATED, name="chrome.exe", image_id="install",
            browser="Google Chrome", ticks=10_000_000, rss=4096, ppid=20,
        )
        self.owner = process.Process(41, _CREATED, "chrome.exe", "install")
        self.peer = TcpConnection(41, 4, "192.0.2.2", 56000, "1.1.1.1", 443, "ESTABLISHED")
        self.stamp = _CREATED + 20
        self.counts = Counts(9000, 5000)
        self.tcp = Monitor(
            table=lambda family, timestamps: [(self.peer, self.stamp)] if family == socket.AF_INET else [],
            lookup=lambda pid: self.owner, read=lambda peer: self.counts, clock=lambda: self.when,
        )
        self.packet = dict(
            **self.owner._asdict(), family=4, local=self.peer.local, lport=56001,
            remote=self.peer.remote, rport=443, rx=777, tx=32,
        )
        self.udp = Mock()
        self.udp.sample.return_value = ([self.packet], [], True)
        self.host = Mock()
        self.host.processes.return_value = [self.task]
        self.host.memory.return_value = 1000, 450
        self.host.cpu.return_value = 2300, 4500
        self.host.interfaces.return_value = {1: _link(250, 50)}
        self.sample = collector.Collector(
            self.udp, monitor=self.tcp, sources=self.host,
            clock=lambda: self.when, wall=lambda: self.wall,
        )
        self.addCleanup(self.sample.close)

    def poll(self):
        self.when += 2
        self.wall += 2
        return self.sample.sample()

    def test_path_gauge_and_deltas_stay_with_tcp_and_never_add_to_uploads(self):
        self.tcp.read_path = Mock(side_effect=[
            PathStats(9000, None), PathStats(9025, 0), PathStats(9025, 12),
            PathStats(9200, 22), PathStats(9203, 15),
        ])
        baseline = self.poll()
        self.assertFalse(baseline["sources"]["rtt"])
        self.assertFalse(baseline["sources"]["retrans"])
        self.assertIsNone(baseline["flows"][0]["retrans"])
        self.counts = Counts(9100, 5100)
        active = self.poll()
        self.assertTrue(active["sources"]["rtt"])
        self.assertTrue(active["sources"]["retrans"])
        tcp, udp = active["flows"]
        self.assertEqual((tcp["rtt"], tcp["dretrans"], tcp["retrans"]), (0, 25, 25))
        self.assertEqual((tcp["dtx"], tcp["tx"]), (100, 100))
        self.assertEqual((udp["rtt"], udp["dretrans"], udp["retrans"]), (None, None, None))
        idle = self.poll()["flows"][0]
        self.assertEqual((idle["rtt"], idle["dretrans"], idle["retrans"]), (12, 0, 25))
        self.wall += 600
        gap = self.poll()
        self.assertFalse(gap["sources"]["retrans"])
        self.assertIsNone(gap["flows"][0]["dretrans"])
        self.assertIsNone(gap["flows"][0]["retrans"])
        self.counts = Counts(9100, 5103)
        self.assertEqual(self.poll()["flows"][0]["retrans"], 3)

    def test_path_reset_leaves_measured_uploads_and_marks_partial_coverage(self):
        self.tcp.read_path = Mock(side_effect=[
            PathStats(1300, 30), PathStats(1, 25), PathStats(1, 24),
        ])
        self.poll()
        self.counts = Counts(9100, 5100)
        reset = self.poll()
        self.assertTrue(reset["sources"]["partial"])
        self.assertTrue(reset["sources"]["tcpRates"])
        self.assertFalse(reset["sources"]["retrans"])
        self.assertEqual(reset["flows"][0]["dtx"], 100)
        self.assertIsNone(reset["flows"][0]["dretrans"])
        valid = self.poll()
        self.assertFalse(valid["sources"]["partial"])
        self.assertTrue(valid["sources"]["retrans"])
        self.assertEqual(valid["flows"][0]["dretrans"], 0)

    def test_deltas_and_history_keep_socket_and_udp_measurements_distinct(self):
        self.tcp.read_path = Mock(side_effect=[
            PathStats(35, None), PathStats(46, 13), PathStats(46, 16),
        ])
        with tempfile.TemporaryDirectory() as folder:
            app = engine.Engine(folder, host=replay, collector_factory=lambda: self.sample)
            try:
                app.browser.enabled = True
                first = self.poll()
                app.ingest(first)
                self.assertFalse(first["sources"]["networkRates"])
                self.assertFalse(first["flows"][0]["measured"])
                self.assertEqual(len(first["flows"]), 1)
                self.counts = Counts(9017, 5030)
                self.task["ticks"] += 15_000_000
                self.host.cpu.return_value = 2320, 4600
                self.host.interfaces.return_value = {1: _link(650, 150)}
                second = self.poll()
                app.browser.pending.extend(
                    (self.wall, self.peer.remote, 443, "cdn.example", "site", "docs.example", browser)
                    for browser in ("Google Chrome", "Microsoft Edge")
                )
                app.ingest(second)
                self.assertEqual(app.val("SELECT app FROM browser_events"), "Google Chrome")
                self.assertEqual(app.val("SELECT count(*) FROM browser_events"), 1)
                self.assertEqual(second["system"]["cpu"], 80)
                self.assertEqual(second["system"]["usedRam"], 450)
                self.assertEqual(second["processes"][0]["cpu"], 75)
                self.assertEqual(second["processes"][0]["rss"], 4096)
                self.assertEqual((second["down"], second["up"]), (200, 50))
                self.assertTrue(second["sources"]["physicalRates"])
                self.assertTrue(second["sources"]["tcpRates"])
                self.assertTrue(second["sources"]["udpRates"])
                self.assertEqual(second["health"]["rtt"], 13)
                self.assertEqual(second["health"]["retrans"], 11)
                self.assertEqual(
                    [(r["proto"], r["service"], r["drx"], r["dtx"]) for r in second["flows"]],
                    [("TCP", "", 17, 30), ("UDP", "", 777, 32)],
                )
                self.udp.sample.return_value = ([], [], True)
                third = self.poll()
                app.ingest(third)
                self.assertTrue(third["flows"][0]["measured"])
                self.assertEqual(third["flows"][0]["drx"], 0)
                self.assertEqual(third["flows"][0]["rx"], 17)
                self.assertEqual(third["health"]["retrans"], 0)
                self.assertEqual(app.val("SELECT sum(rx) FROM activity"), 794)
                self.assertEqual(app.val("SELECT sum(tx) FROM socket_delta"), 62)
            finally:
                app.stop()
            self.udp.close.assert_called_once()
            history = engine.Engine(folder, host=replay)
            try:
                self.assertEqual(
                    history.rows("SELECT proto,rx,tx FROM connections ORDER BY proto"),
                    [dict(proto="TCP", rx=17, tx=30), dict(proto="UDP", rx=777, tx=32)],
                )
                self.assertEqual(history.val("SELECT rtt FROM connections WHERE proto='TCP'"), 16)
                self.assertIsNone(history.val("SELECT rtt FROM connections WHERE proto='UDP'"))
            finally:
                history.stop()

    def test_new_socket_and_reused_pid_do_not_inherit_counters_or_parent(self):
        initial = self.poll()
        self.counts = Counts(9100, 5001)
        self.task.update(created=_CREATED + 1, image_id="elsewhere", browser=None, ppid=80)
        self.stamp += 1
        current = self.poll()
        self.assertNotEqual(engine.keyproc(initial["processes"][0]), engine.keyproc(current["processes"][0]))
        self.assertFalse(current["processes"][0]["cpuKnown"])
        self.assertEqual(current["processes"][0]["app"], "chrome.exe")
        self.assertNotEqual(initial["flows"][0]["id"], current["flows"][0]["id"])
        self.assertFalse(current["flows"][0]["measured"])
        for flow in current["flows"]:
            self.assertEqual((flow["app"], flow["ppid"]), ("Google Chrome", 0))

    def test_coverage_distinguishes_loss_permission_failure_and_measured_zero(self):
        self.poll()
        self.udp.sample.return_value = ([self.packet], ["UDP events lost."], False)
        self.tcp.read = Mock(side_effect=PermissionError(5, "access denied"))
        limited = self.poll()
        self.assertEqual(len(limited["flows"]), 1)
        self.assertEqual(limited["flows"][0]["status"], "admin required")
        self.assertFalse(limited["sources"]["networkRates"])
        self.assertTrue(limited["sources"]["partial"])
        self.udp.sample.return_value = ([self.packet], [], True)
        partial = self.poll()
        self.assertTrue(partial["sources"]["networkRates"])
        self.assertFalse(partial["sources"]["tcpRates"])
        self.assertTrue(partial["sources"]["udpRates"])
        self.assertTrue(partial["sources"]["partial"])
        self.assertEqual(partial["flows"][1]["drx"], 777)

    def test_tcp_read_failure_never_replays_a_delta_and_still_drains_udp(self):
        self.poll()
        self.counts = Counts(9900, 5000)
        with patch.object(self.tcp, "sample", side_effect=OSError()):
            limited = self.poll()
        self.assertEqual([(f["proto"], f["drx"]) for f in limited["flows"]], [("UDP", 777)])
        self.assertFalse(limited["sources"]["tcpRates"])
        recovered = self.poll()
        self.assertFalse(recovered["flows"][0]["measured"])
        self.assertFalse(recovered["flows"][0]["observed"])
        self.counts = Counts(9920, 5010)
        current = self.poll()
        self.assertEqual(current["flows"][0]["rx"], 20)
        self.assertTrue(current["flows"][0]["observed"])

    def test_udp_exception_discard_first_recovery_drain(self):
        self.poll()
        self.udp.sample.side_effect = OSError()
        limited = self.poll()
        self.assertTrue(limited["sources"]["tcpRates"])
        self.assertFalse(limited["sources"]["udpRates"])
        self.udp.sample.side_effect = None
        self.assertEqual(len(self.poll()["flows"]), 1)
        self.assertEqual(self.poll()["flows"][1]["rx"], 777)

    def test_process_snapshot_recovery_does_not_bypass_engine_baseline(self):
        self.poll()
        self.host.processes.side_effect = OSError()
        self.counts = Counts(9900, 5000)
        missing = self.poll()
        self.assertFalse(missing["sources"]["processes"])
        self.assertFalse(missing["sources"]["networkRates"])
        self.assertFalse(missing["flows"][0]["measured"])
        self.host.processes.side_effect = None
        self.counts = Counts(9990, 5000)
        self.assertFalse(self.poll()["sources"]["networkRates"])
        self.counts = Counts(9991, 5000)
        self.assertEqual(self.poll()["flows"][0]["rx"], 1)

    def test_failed_start_closes_datagram_session(self):
        provider = Mock()
        with patch.object(collector, "Monitor", side_effect=OSError()):
            with self.assertRaises(OSError):
                collector.Collector(datagrams=provider)
        provider.close.assert_called_once()

    def test_pause_does_not_close_udp_under_an_inflight_drain(self):
        draining, release = threading.Event(), threading.Event()
        closing, closed = threading.Event(), threading.Event()

        def drain():
            draining.set()
            self.assertTrue(release.wait(5))
            self.assertFalse(closed.is_set())
            return [], [], True

        def pause():
            closing.set()
            self.sample.close()

        self.udp.sample.side_effect = drain
        self.udp.close.side_effect = closed.set
        with ThreadPoolExecutor(max_workers=2) as pool:
            poll = pool.submit(self.poll)
            try:
                self.assertTrue(draining.wait(5))
                stop = pool.submit(pause)
                self.assertTrue(closing.wait(5))
                self.assertFalse(closed.wait(0.05))
            finally:
                release.set()
            poll.result(timeout=5)
            stop.result(timeout=5)
        self.sample.close()
        self.udp.close.assert_called_once()
        self.assertFalse(self.poll()["sources"]["udp"])
        self.udp.sample.assert_called_once()

    def test_gap_resets_all_counters(self):
        self.poll()
        self.wall += 600
        self.counts = Counts(20000, 5000)
        self.task["ticks"] += 90_000_000
        self.host.interfaces.return_value = {1: _link(850, 150)}
        gap = self.poll()
        self.assertTrue(gap["sources"]["gap"])
        self.assertEqual(gap["elapsed"], 0)
        self.assertFalse(gap["sources"]["networkRates"])
        self.assertFalse(gap["sources"]["physicalRates"])
        self.assertFalse(gap["processes"][0]["cpuKnown"])
        self.assertEqual(len(gap["flows"]), 1)
        self.assertEqual(gap["flows"][0]["drx"], 0)
        self.counts = Counts(20001, 5000)
        self.assertEqual(self.poll()["flows"][0]["rx"], 1)

    def test_physical_coverage_requires_stable_adapter_set_and_counters(self):
        self.poll()
        self.host.interfaces.return_value = {1: _link(350, 100), 2: _link(123, 23)}
        self.assertFalse(self.poll()["sources"]["physicalRates"])
        self.host.interfaces.return_value = {1: _link(380, 112), 2: _link(1, 4)}
        reset = self.poll()
        self.assertFalse(reset["sources"]["physicalRates"])
        self.assertFalse(any(i["drx"] for i in reset["interfaces"]))
        self.host.interfaces.side_effect = OSError()
        self.assertFalse(self.poll()["sources"]["interfaces"])
        self.host.interfaces.side_effect = None
        self.assertFalse(self.poll()["sources"]["physicalRates"])

    def test_images_share_a_label_only_when_the_image_matches(self):
        self.task["browser"] = None
        self.host.processes.return_value += [
            dict(self.task, pid=42, image_id="other"), dict(self.task, pid=43),
            dict(self.task, pid=44, name="Google Chrome", image_id="lookalike"),
        ]
        a, b, c0, lookalike = self.poll()["processes"]
        self.assertEqual(a["app"], c0["app"])
        self.assertNotEqual(a["app"], b["app"])
        self.assertNotEqual(lookalike["app"], "Google Chrome")
        self.host.processes.return_value.reverse()
        self.assertEqual(self.poll()["processes"][2]["app"], b["app"])

    def test_engine_rechecks_the_exact_process_lifetime_at_both_boundaries(self):
        with tempfile.TemporaryDirectory() as folder:
            app = engine.Engine(folder, host=replay)
            try:
                item = self.poll()
                item["ts"] = engine.now()
                app.ingest(item)
                process_row, = item["processes"]
                query = dict(action="identity", pid=41, started=process_row["started"])
                with patch.object(replay, "inspect_process") as inspect:
                    with self.assertRaises(ValueError):
                        app.handle(dict(query, lifetime=str(_CREATED - 1)))
                    inspect.assert_not_called()

                    def replace_pid(*_):
                        item["processes"] = [dict(process_row, lifetime=str(_CREATED + 1))]
                        return {"signature": "valid"}

                    inspect.side_effect = replace_pid
                    with self.assertRaisesRegex(ValueError, "changed during"):
                        app.handle(dict(query, lifetime=process_row["lifetime"]))
            finally:
                app.stop()

    def test_inspection_rejects_reused_pid_before_file_access(self):
        def read(pid, callback):
            return callback(self.owner, 1, "unused", 0)

        with patch.object(process, "query", side_effect=read), patch("subprocess.run") as run:
            with self.assertRaises(ValueError):
                identity.inspect_process(41, collector._started(_CREATED), str(_CREATED + 1))
            run.assert_not_called()

    def test_version_is_the_one_the_process_was_started_from(self):
        with tempfile.NamedTemporaryFile() as file, patch.object(identity, "_check_local"), \
                patch.object(identity, "_file_version", return_value=("Notes", "1.2.0.0")) as read:
            info = os.stat(file.name)
            ticks = int((getattr(info, "st_birthtime", info.st_ctime) + 11_644_473_600) * 10_000_000)
            for start, lifetime, expected in ((ticks + 10_000_000, None, ("Notes", "1.2.0.0")), (ticks - 10_000_000, None, None),
                                              (ticks + 10_000_000, "1", None)):
                owner = self.owner._replace(created=start)
                with self.subTest(start=start - ticks, lifetime=lifetime), \
                        patch.object(process, "query", side_effect=lambda _, call: call(owner, 1, file.name, 0)):
                    self.assertEqual(identity.app_version(41, lifetime or str(start)), expected)
            read.assert_called_once()
        with patch.object(process, "query", return_value=None):
            self.assertIsNone(identity.app_version(41, "1"))

    @unittest.skipUnless(sys.platform == "win32", "Windows file versions")
    def test_version_of_a_live_windows_program(self):
        shell = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
        with subprocess.Popen([str(shell), "/d", "/q"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as child:
            owner = process.lookup(child.pid)
            product, version = identity.app_version(child.pid, str(owner.created))
            self.assertIn("Windows", product)
            self.assertRegex(version, r"^10\.0\.\d+\.\d+$")
            self.assertIsNone(identity.app_version(child.pid, str(owner.created - 1)))
            child.stdin.close()


class WindowsLayoutTests(unittest.TestCase):
    def test_x64_and_arm64_sdk_layout(self):
        self.assertEqual(c.sizeof(system._Memory), 64)
        self.assertEqual(c.sizeof(system._Counters), 72)
        self.assertEqual(c.sizeof(system._ProcessEntry), 568)
        self.assertEqual(c.sizeof(system._Interface), 1352)
        self.assertEqual(system._Table.rows.offset, 8)
        self.assertEqual((system._Interface.rx.offset, system._Interface.tx.offset), (1208, 1280))
        self.assertEqual(c.sizeof(identity._Data), 88)
        self.assertEqual(c.sizeof(identity._FixedVersion), 16)

    def test_no_virtual_adapter_double_counting_or_private_fields(self):
        for kind, flags, label in ((24, 1, "loopback"), (131, 1, "tunnel"),
                                   (6, 0, "other"), (6, 3, "other"), (6, 1, "physical")):
            row = system._Interface(kind=kind, flags=flags, status=1, rx=2**54 + 5)
            row.alias[0] = ord("A")
            item = system._link(row)
            self.assertEqual(item["kind"], label)
            self.assertEqual(item["rx"], 2**54 + 5)
            self.assertEqual(item["name"], "A")
            self.assertNotIn("guid", item)
            self.assertNotIn("addresses", item)


@unittest.skipUnless(sys.platform == "win32", "Windows workbench sources")
class LiveWindowsTests(unittest.TestCase):
    def test_ipv4_and_ipv6_tcp_path_measurements(self):
        for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            with self.subTest(host=host), socket.socket(family) as server:
                server.settimeout(10)
                server.bind((host, 0))
                server.listen()
                port = server.getsockname()[1]
                monitor = Monitor(pids=[os.getpid()], interval=3)
                source = collector.Collector(monitor=monitor)
                self.addCleanup(source.close)
                with socket.create_connection((host, port), 10) as client, server.accept()[0] as peer:
                    peer.settimeout(10)
                    first = source.sample()
                    self.assertFalse(first["sources"]["retrans"])
                    # Exchange data both ways so the TCP stack can time ACKs.
                    for _ in range(8):
                        client.sendall(b"x")
                        self.assertEqual(peer.recv(1), b"x")
                        peer.sendall(b"y")
                        self.assertEqual(client.recv(1), b"y")
                    time.sleep(0.1)
                    second = source.sample()
                    ends = [f for f in second["flows"] if f["state"] == "ESTABLISHED"
                            and port in (f["lport"], f["rport"])]
                    self.assertEqual(len(ends), 2)
                    for flow in ends:
                        self.assertEqual((flow["drx"], flow["dtx"]), (8, 8))
                        self.assertEqual((flow["retrans"], flow["dretrans"]), (0, 0),
                                         second["warnings"])
                        self.assertIsNotNone(flow["rtt"])
                        self.assertGreaterEqual(flow["rtt"], 0)
                        self.assertLess(flow["rtt"], 10_000)
                    self.assertTrue(second["sources"]["retrans"])
                    self.assertTrue(second["sources"]["rtt"])

    def test_real_system_and_loopback_transfer(self):
        pid = os.getpid()
        monitor = Monitor(pids=[pid], interval=3)
        source = collector.Collector(monitor=monitor)
        self.addCleanup(source.close)
        with socket.socket() as server:
            server.settimeout(10)
            server.bind(("127.0.0.1", 0))
            server.listen()
            with socket.create_connection(server.getsockname(), 10) as client, server.accept()[0] as peer:
                peer.settimeout(10)
                first = source.sample()
                task = next(p for p in first["processes"] if p["pid"] == pid)
                self.assertGreater(task["rss"], 0)
                self.assertGreater(first["system"]["usedRam"], 0)
                self.assertTrue(any(i["kind"] == "loopback" for i in first["interfaces"]))
                self.assertEqual(system.identity(pid)[1:], (int(task["lifetime"]), os.getppid()))
                client.sendall(b"x" * 321)
                received = 0
                while received < 321:
                    data = peer.recv(321 - received)
                    self.assertTrue(data)
                    received += len(data)
                time.sleep(0.1)
                second = source.sample()
                flow = next(f for f in second["flows"] if f["lport"] == client.getsockname()[1]
                            and f["rport"] == server.getsockname()[1])
                self.assertTrue(flow["measured"])
                self.assertEqual((flow["drx"], flow["dtx"]), (0, 321))
                self.assertEqual(flow["app"], task["app"])
                self.assertEqual(flow["started"], task["started"])
                self.assertTrue(second["sources"]["tcpRates"])
                self.assertFalse(second["sources"]["udp"])
        result = identity.inspect_process(pid, task["started"], task["lifetime"])
        self.assertGreater(result["size"], 0)
        self.assertEqual(result["signing"], "Authenticode")


if __name__ == "__main__":
    unittest.main()
