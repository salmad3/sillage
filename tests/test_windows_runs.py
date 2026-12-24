"""Follow one Windows process tree from synthetic events, without native calls."""

from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scope"), str(ROOT / "tests")]
from platforms.windows import runs
from platforms.windows.process import Process
from test_windows_closed import NOW, SHELL, connected, started, summary

TICKS = 10_000_000
_MARK = runs._mark
ROOT = 4  # A real process ID could match one that a test makes up.
NONE = dict(lost=False, surviving=0)


class TreeTests(unittest.TestCase):
    def setUp(self):
        self.session = Mock()
        self.session.losses.return_value = (0, 0, 0)
        with patch.object(runs.os, "getpid", return_value=ROOT):
            self.watcher = runs.Watcher(session=lambda sink: self.session, lookup=Mock(return_value=SHELL),
                                        drives=lambda: {r"\Device\HarddiskVolume3": "C:"})
        self.addCleanup(self.watcher.close)
        # The connection that marks the end arrives only after a flush.
        self.watcher._tree._lookup = lambda pid: Process(pid, NOW, "node.exe", "id")
        self.marked = [(1033, 1, NOW + 8 * TICKS, connected(ROOT, 99, lport=6000)),
                       (1477, 1, NOW + 8 * TICKS, summary(99, 0, 0))]
        self.session.flush.side_effect = lambda: self.feed(*self.marked)
        mark = patch.object(runs, "_mark", return_value=6000)
        self.mark = mark.start()
        self.addCleanup(mark.stop)

    def feed(self, *events):
        for event, version, stamp, data in events:
            self.watcher._tree._record(event, version, stamp, data)

    def start(self, pid, ppid, name="curl.exe"):
        self.feed((1, 3, NOW, started(pid, NOW, "\\Device\\HarddiskVolume3\\" + name, ppid)))

    def test_descendants_are_kept_after_their_parents_exit(self):
        self.start(41, ROOT, "npm.cmd.exe")
        self.start(42, 41, "node.exe")
        self.start(43, 42)
        self.start(90, 20, "other.exe")
        self.feed(*((1033, 1, NOW + TICKS, connected(pid, pid)) for pid in (41, 43, 90, 20)),
                  *((1477, 1, NOW + 2 * TICKS, summary(pid, 900, 70, 3)) for pid in (43, 90, 20)))
        (closed,), (live,), gaps = self.watcher.poll()
        self.assertEqual((closed["process"], closed["parents"]), ("curl.exe", ["npm.cmd.exe", "node.exe"]))
        self.assertEqual((closed["rx"], closed["tx"], closed["retrans"], closed["measured"]), (900, 70, 3, True))
        self.assertAlmostEqual(closed["closed"] - closed["opened"], 1, places=3)
        self.assertEqual((live["pid"], live["closed"], live["measured"]), (41, None, False))
        self.assertEqual(gaps, NONE)
        self.assertEqual(self.watcher.poll()[0], [])

    def test_a_reused_process_id_leaves_the_tree(self):
        self.start(41, ROOT)
        self.start(41, 20)
        self.start(42, 41)
        self.feed((1033, 1, NOW + 5, connected(41, 1)), (1033, 1, NOW + 5, connected(42, 2)))
        self.assertEqual(self.watcher.poll(), ([], [], NONE))

    def test_loss_is_reported_once_and_unmatched_rows_are_dropped(self):
        self.start(41, ROOT)
        self.feed((1033, 1, NOW + 5, connected(41, 1)))
        self.session.losses.return_value = (1, 0, 0)
        self.assertTrue(self.watcher.poll()[2]["lost"])
        self.feed((1477, 1, NOW + 9, summary(1, 5, 5)))
        self.assertEqual(self.watcher.poll(), ([], [], NONE))

    def running(self, *pids):
        self.watcher._tree._lookup = lambda pid: Process(pid, NOW, "node.exe", "id") if pid in pids else None

    def test_loss_keeps_only_members_that_verifiably_still_run(self):
        self.start(41, ROOT, "node.exe")
        self.start(42, ROOT, "node.exe")
        self.session.losses.return_value = (1, 0, 0)
        self.running(41)
        self.assertTrue(self.watcher.poll()[2]["lost"])
        self.running(41, 42)  # Another process took the second ID meanwhile.
        self.feed((1033, 1, NOW + 5, connected(41, 1)), (1033, 1, NOW + 5, connected(42, 2)))
        self.assertEqual([row["pid"] for row in self.watcher.poll()[1]], [41])

    def test_programs_left_running_are_counted_at_the_end(self):
        self.start(41, ROOT)
        self.start(42, 41)
        self.running(42, ROOT)
        self.assertEqual(self.watcher.poll()[2]["surviving"], 0)
        self.assertEqual(self.watcher.poll(last=True)[2]["surviving"], 1)

    def test_the_last_reading_waits_for_late_events(self):
        self.start(41, ROOT)
        self.marked = [(1033, 1, NOW + 5, connected(41, 1)), (1477, 1, NOW + 9, summary(1, 900, 70)), *self.marked]
        self.assertEqual(self.watcher.poll(), ([], [], NONE))
        self.session.flush.assert_not_called()
        self.running(ROOT)
        self.session.flush.side_effect = lambda: threading.Timer(0.2, self.feed, self.marked).start()
        (closed,), live, gaps = self.watcher.poll(last=True)
        self.assertEqual((closed["pid"], closed["rx"], live, gaps), (41, 900, [], NONE))

    def test_a_run_is_incomplete_if_the_end_never_arrives(self):
        self.marked = []
        with patch.object(runs, "_DELIVERY", 0.1):
            self.assertTrue(self.watcher.poll(last=True)[2]["lost"])
        self.mark.side_effect = OSError
        self.assertTrue(self.watcher.poll(last=True)[2]["lost"])

    def test_the_mark_is_one_closed_local_connection(self):
        self.assertIn(_MARK(), range(1, 65536))

    def test_a_long_chain_and_a_full_tree_are_bounded(self):
        for pid in range(1000, 1100):
            self.start(pid, ROOT if pid == 1000 else pid - 1)
        self.feed((1033, 1, NOW + 5, connected(1099, 1)))
        self.assertEqual(len(self.watcher.poll()[1][0]["parents"]), runs._MAX_DEPTH - 1)
        self.running(*range(1000, 1100))
        with patch.object(runs, "_MAX_KIN", 100):
            self.start(2000, 1099)
        self.assertTrue(self.watcher.poll()[2]["lost"])

    def test_wall_clock(self):
        self.assertEqual(runs._wall(116_444_736_000_000_000), 0)

    def test_missing_access_is_explained_before_anything_runs(self):
        def refused(_):
            raise OSError(5, "Access denied")

        with self.assertRaisesRegex(RuntimeError, "administrator"):
            runs.Watcher(session=refused, drives=dict)


if __name__ == "__main__":
    unittest.main()
