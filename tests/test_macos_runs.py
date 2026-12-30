"""Read the Mac helper's tree reports, including a helper that misbehaves."""

import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))

# Stands in for the compiled helper and answers each request with the next reply.
_HELPER = """
import json, sys, time
replies = json.loads(sys.argv[1])
assert sys.argv[2] == "--tree" and len(sys.argv) == 4
for line in replies.pop(0):
    print(line, flush=True)
for request in sys.stdin:
    if request.startswith("="):
        continue
    if not replies:
        break
    for line in replies.pop(0):
        if type(line) is float:
            time.sleep(line)
        else:
            print(line, flush=True)
"""
READY = '{"ready":true}'


def done(number, **changes):
    return json.dumps(dict(dict(snapshot=number, unknown=0, unaddressed=0, surviving=0, lost=False), **changes))


NONE = dict(unknown=0, unaddressed=0, lost=False)


@unittest.skipUnless(sys.platform == "darwin", "macOS helper")
class WatcherTests(unittest.TestCase):
    def watch(self, *replies):
        from platforms import macos_runs
        watcher = macos_runs.Watcher([sys.executable, "-IBc", _HELPER, json.dumps(replies)])
        self.addCleanup(watcher.close)
        return watcher

    def report(self, **changes):
        uptime = time.clock_gettime(time.CLOCK_UPTIME_RAW)
        row = dict(pid=70, ppid=1, name="curl", path="/usr/bin/curl", started=1, proto="TCP", local=["192.0.2.2", 50000],
                   remote=["198.51.100.1", 443], interface="en0", rx=900, tx=70, retrans=0, rtt=1.0,
                   opened=uptime - 2, parents=["sh"], open=False)
        return json.dumps(dict(row, **changes))

    def test_closed_open_and_unidentified(self):
        # The socket is already two seconds old when we prepare the report.
        # Starting the helper can take longer than the timestamp tolerance.
        opened = time.time() - 2
        watcher = self.watch([READY], [self.report(), self.report(pid=71, open=True), done(1, unknown=1, surviving=2)],
                             [done(2, surviving=2)], [done(3, surviving=2)])
        requested = time.time()
        (closed,), (live,), gaps = watcher.poll()
        received = time.time()
        self.assertEqual((closed["parents"], closed["rx"], closed["tx"], closed["measured"]), (["sh"], 900, 70, True))
        self.assertAlmostEqual(closed["opened"], opened, delta=0.5)
        self.assertLessEqual(requested, closed["closed"])
        self.assertLessEqual(closed["closed"], received)
        self.assertEqual((live["pid"], live["closed"], gaps), (71, None, dict(NONE, unknown=1)))
        self.assertEqual(watcher.poll(), ([], [], NONE))
        # Only the end of the command turns a running program into a gap.
        self.assertEqual(watcher.poll(last=True), ([], [], dict(NONE, surviving=2)))

    def test_a_malformed_report_or_stopped_helper_counts_as_lost(self):
        watcher = self.watch([READY], ["{", "[" * 100000, self.report(parents="sh"), self.report(pid=-1),
                                       self.report(), done(1, unknown=3)])
        closed, _, gaps = watcher.poll()
        self.assertEqual((len(closed), gaps["lost"]), (1, True))
        for _ in range(2):
            # What was already known to be missing stays known.
            self.assertEqual(watcher.poll(), ([], [], dict(NONE, unknown=3, lost=True)))

    def test_a_late_answer_is_not_taken_for_the_next_one(self):
        from platforms import macos_runs
        watcher = self.watch([READY], [0.4, self.report(open=True), done(1)], [self.report(pid=71, open=True), done(2)])
        watcher._wait = 0.1
        self.assertTrue(watcher.poll()[2]["lost"])
        watcher._wait = macos_runs._WAIT
        _, live, gaps = watcher.poll()
        self.assertEqual(([row["pid"] for row in live], gaps), ([71], NONE))

    def test_a_stopped_helper_holds_up_the_command_only_once(self):
        from platforms import macos_runs
        with patch.object(macos_runs, "_WAIT", 1.5), patch.object(macos_runs, "_WAIT_AGAIN", 0.05):
            watcher = self.watch([READY], [], [])
            began = time.monotonic()
            for _ in range(3):
                self.assertTrue(watcher.poll()[2]["lost"])
            self.assertLess(time.monotonic() - began, 2.5)

    def test_one_slow_answer_does_not_shorten_the_last_reading(self):
        from platforms import macos_runs
        with patch.object(macos_runs, "_WAIT", 1.5), patch.object(macos_runs, "_WAIT_AGAIN", 0.01):
            watcher = self.watch([READY], [], [0.3, self.report(), done(2)])
            watcher._wait = 0.01
            self.assertTrue(watcher.poll()[2]["lost"])
            closed, _, gaps = watcher.poll(last=True)
        self.assertEqual((len(closed), gaps["lost"]), (1, False))

    def test_the_command_is_identified_after_it_exits(self):
        from platforms import macos_runs
        child = subprocess.Popen(["/usr/bin/true"])
        time.sleep(0.2)
        unique = macos_runs.unique_id(child.pid)
        child.wait()
        self.assertGreater(unique, macos_runs.unique_id(os.getpid()))
        self.assertEqual(macos_runs.unique_id(child.pid), 0)

    def test_a_helper_that_cannot_start_is_refused(self):
        from platforms import macos_runs
        with self.assertRaisesRegex(RuntimeError, "did not start"):
            macos_runs.Watcher(["/usr/bin/false"])
        with self.assertRaisesRegex(RuntimeError, "missing"):
            macos_runs.Watcher([os.devnull + "/none"])


if __name__ == "__main__":
    unittest.main()
