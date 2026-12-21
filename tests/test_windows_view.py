"""Exercise the TCP viewer with synthetic data. No native collection or storage."""

from pathlib import Path
import sys
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
from platforms.windows import view


def process(pid, created, amount):
    connections = [
        dict(pid=pid, family=4, local="127.0.0.1", lport=45000 + pid, remote="127.0.0.1", rport=443,
             state="ESTABLISHED", created=301, rx=amount, tx=0, status="measured", rtt=0, retrans=0),
        dict(pid=pid, family=6, local="::1", lport=45001 + pid, remote="::1", rport=443,
             state="ESTABLISHED", created=302, rx=None, tx=None, status="admin required",
             rtt=None, retrans=None),
    ]
    return dict(pid=pid, created=created, name="test.exe", rx=amount, tx=0, measured=1,
                established=2, connections=connections)


def application(identity, *processes):
    return dict(id=identity, name="test.exe", pids=[p["pid"] for p in processes],
                rx=sum(p["rx"] for p in processes), tx=0, measured=len(processes),
                established=2 * len(processes),
                connections=[c for p in processes for c in p["connections"]])


class ViewerTests(unittest.TestCase):
    def test_path_readings_distinguish_measured_zero_and_independent_gaps(self):
        self.assertEqual(view._path_readings(dict(rtt=0, retrans=0)), ("0 ms", "0 B"))
        self.assertEqual(view._path_readings(dict(rtt=None, retrans=3072)), ("—", "3,072 B"))
        self.assertEqual(view._path_readings(dict(rtt=21, retrans=None)), ("21 ms", "—"))

    def test_rates_distinguish_missing_idle_and_small_transfers(self):
        self.assertEqual(view._rate(None, 2), "—")
        self.assertEqual(view._rate(34, None), "—")
        self.assertEqual(view._rate(0, 0), "—")
        self.assertEqual(view._rate(0, 2), "0 B/s")
        self.assertEqual(view._rate(1, 3), "<1 B/s")
        self.assertEqual(view._rate(3072, 2), "1.5 KiB/s")
        self.assertEqual(view._endpoint("fe80::1%2", 80), "[fe80::1%2]:80")
        self.assertEqual(view._endpoint("*", 0), "—")
        self.assertIn("partial", view._coverage(process(5, 1, 0)))
        self.assertEqual(view._coverage(dict(measured=0, established=2)), "0 / 2")
        self.assertEqual(view._coverage(dict(measured=0, established=0)), "—")

    def test_only_verified_process_lifetimes_can_stay_selected(self):
        app = process(13, 133000000000000001, 400)
        first = view._identity(app, 1, 4)
        self.assertEqual(first, view._identity(app, 2, 0))
        self.assertNotEqual(first, view._identity(dict(app, created=app["created"] + 1), 2, 4))
        app["created"] = None
        self.assertNotEqual(view._identity(app, 1, 4), view._identity(app, 2, 4))

    def test_groups_match_any_pid_and_use_only_verified_ids_for_selection(self):
        row = dict(id="first", name="test.exe", pids=[10, 20, 30])
        self.assertEqual(view._labels(row, "30"), ("test.exe", "30, 10   +1"))
        self.assertEqual(view._labels(row, "test")[0], "test.exe")
        self.assertIsNone(view._labels(row, "xyz"))
        self.assertEqual(view._identity(row, 1, 2), view._identity(dict(row, pids=[40]), 3, 0))
        self.assertNotEqual(view._identity(row, 1, 2), view._identity(dict(row, id="other"), 1, 2))
        row["id"] = None
        self.assertNotEqual(view._identity(row, 1, 2), view._identity(row, 2, 2))

    def test_pause_drops_a_busy_poll_and_restart_uses_a_new_monitor(self):
        entered, release = threading.Event(), threading.Event()
        instances = []

        class Monitor:
            def __init__(self):
                instances.append(self)

            def sample(self):
                if self is instances[0]:
                    entered.set()
                    release.wait(5)
                return self

        feed = view._Feed(Monitor, 60)
        try:
            self.assertTrue(entered.wait(3))
            feed.toggle()
            feed.toggle()
            release.set()
            deadline = time.monotonic() + 4
            while (result := feed.take()) is None and time.monotonic() < deadline:
                time.sleep(.01)
            self.assertEqual(len(instances), 2)
            self.assertIs(result, instances[1])
        finally:
            release.set()
            feed.close()
        self.assertFalse(feed.worker.is_alive())

    @unittest.skipUnless(sys.platform == "win32", "Windows Tk viewer")
    def test_linked_tables_preserve_selection_and_drop_a_reused_pid(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("Tk is not installed")

        class Monitor:
            def sample(self):
                one, two, three = process(10, 11, 2048), process(20, 21, 400), process(30, 31, 1024)
                return dict(applications=[application("first", one, three), application("second", two)],
                            processes=[one, two, three], elapsed=2, warnings=[])

        root = tk.Tk()
        root.withdraw()
        feed = view._Feed(Monitor, 60)
        window = view._Window(root, feed)
        self.addCleanup(window.close)
        deadline = time.monotonic() + 4
        while not window.tick and time.monotonic() < deadline:
            root.update()
            time.sleep(.01)
        table = window.table
        self.assertEqual(window.mode.get(), "applications")
        first, second = table.get_children()
        self.assertEqual(table.set(first, "Name"), table.set(second, "Name"))
        self.assertEqual(table.set(first, "PID"), "10, 30")
        self.assertEqual(table.set(first, "Download"), "1.5 KiB/s")
        self.assertIn("partial", table.set(first, "Measured / established"))
        sockets = window.sockets
        self.assertEqual({int(sockets.set(key, "PID")) for key in sockets.get_children()}, {10, 30})
        table.selection_set(second)
        root.update()
        self.assertIn("PID 20", window.detail.cget("text"))
        good, missing = sockets.get_children()
        self.assertEqual(sockets.set(good, "Download"), "200 B/s")
        self.assertEqual(sockets.set(good, "RTT"), "0 ms")
        self.assertEqual(sockets.set(good, "Retransmitted"), "0 B")
        self.assertEqual(sockets.set(missing, "Download"), "—")
        self.assertEqual(sockets.set(missing, "RTT"), "—")
        self.assertEqual(sockets.set(missing, "Retransmitted"), "—")
        self.assertEqual(sockets.set(missing, "Measurement"), "Admin required")

        window.modes["processes"].invoke()
        root.update()
        one, three, two = table.get_children()
        self.assertEqual(int(table.set(three, "PID")), 30)
        table.selection_set(three)
        root.update()
        window.modes["applications"].invoke()
        root.update()
        self.assertEqual(table.selection(), (second,))
        window.search.insert(0, "30")
        window._owners()
        self.assertEqual(table.get_children(), (first,))
        self.assertFalse(table.selection())
        window.search.delete(0, "end")
        window._owners()
        self.assertEqual(table.selection(), (second,))
        window.modes["processes"].invoke()
        root.update()
        self.assertEqual(table.selection(), (three,))
        good, missing = sockets.get_children()
        sockets.selection_set(good)
        updated = process(30, 31, 5000)
        updated["tx"] = 9000
        updated["connections"][0].update(rtt=23, tx=updated["tx"], retrans=1320)
        window.frame["processes"][2] = updated
        window._owners()
        self.assertEqual(table.get_children()[0], three)
        self.assertEqual(table.selection(), (three,))
        self.assertEqual(sockets.selection(), (good,))
        self.assertEqual(sockets.set(good, "RTT"), "23 ms")
        self.assertEqual(sockets.set(good, "Retransmitted"), "1,320 B")
        window.frame["processes"][2]["connections"][0]["created"] += 1
        window._connections()
        self.assertFalse(sockets.selection())
        window.frame["processes"][2] = process(30, 32, 7000)
        window.tick += 1
        window._owners()
        self.assertFalse(table.selection())
        self.assertFalse(sockets.get_children())
        window.button.invoke()
        self.assertTrue(feed.paused)
        self.assertEqual(window.status.cget("text"), "Paused")
