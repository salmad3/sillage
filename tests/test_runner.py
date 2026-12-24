"""Running a command unchanged while its connections are recorded."""

import contextlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scope"), str(ROOT / "tests")]
import run_cli
import runner
import runs
from run_samples import START, connection
from test_runs import OPERATORS


class FakeWatcher:
    protocols = ("TCP", "UDP")
    settle = 0

    def __init__(self, *readings):
        self.readings, self.closed, self.command = list(readings), False, None

    def started(self, pid, name):
        self.command = pid, name

    def poll(self, last=False):
        closed, live, unknown, lost = self.readings.pop(0) if self.readings else ([], [], 0, False)
        return closed, live, dict(unknown=unknown, lost=lost)

    def close(self):
        self.closed = True


def python(code):
    return [sys.executable, "-IBc", code]


class RunnerCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.store = runs.Store(self.folder)

    def run_command(self, argv, watcher=None, **options):
        watcher = watcher or FakeWatcher()
        try:
            return runner.run(argv, self.store, lambda: watcher, **options)
        finally:
            self.assertTrue(watcher.closed)


class RunnerTests(RunnerCase):
    def test_the_exit_status_and_final_reading_are_kept(self):
        reading = ([connection()], [connection(closed=None)], 2, True)
        status, summary = self.run_command(python("raise SystemExit(7)"), FakeWatcher(reading))
        self.assertEqual((status, summary["exit"], summary["status"]), (7, 7, "finished"))
        saved, rows = self.store.load(summary["id"])
        self.assertEqual([row["closed"] is None for row in rows], [False, True])
        self.assertEqual((saved["coverage"]["unknown"], saved["coverage"]["lost"]), (2, True))
        self.assertGreaterEqual(saved["ended"], saved["started"])

    def test_a_long_command_is_saved_as_it_runs(self):
        first = ([connection(port=1)], [connection(port=2, closed=None)], 0, False)
        last = ([connection(port=2)], [], 0, False)
        seen = []
        save = runs.Store.save

        def record(store, summary, rows, beyond):
            seen.append((summary["status"], [row["rport"] for row in rows]))
            return save(store, summary, rows, beyond)

        with patch.object(runner, "CHECKPOINT", 0.4), patch.object(runs.Store, "save", record):
            self.run_command(python("import time; time.sleep(0.6)"), FakeWatcher(first, last))
        self.assertEqual(seen, [("running", []), ("running", [1, 2]), ("finished", [1, 2])])

    def test_commands_that_cannot_start_follow_shell_conventions(self):
        with self.assertRaises(runner.CannotRun) as missing:
            runner.run(["sillage-no-such-command"], self.store, FakeWatcher)
        self.assertEqual(missing.exception.status, 127)
        plain = self.folder / "plain"
        plain.write_text("data")
        with self.assertRaises(runner.CannotRun) as refused:
            runner.run([str(plain)], self.store, FakeWatcher)
        self.assertEqual(refused.exception.status, 126)
        with patch.object(runner.subprocess, "Popen", side_effect=OSError(8, "Exec format error")), \
             self.assertRaises(runner.CannotRun) as broken:
            self.run_command(python(""))
        self.assertEqual(broken.exception.status, 126)
        self.assertEqual(self.store.summaries(), [])

    def test_nothing_runs_without_capture(self):
        marker = self.folder / "ran"

        def unavailable():
            raise RuntimeError("No access")

        with self.assertRaises(runner.CannotRun) as error:
            runner.run(python(f"open({str(marker)!r}, 'w')"), self.store, unavailable)
        self.assertEqual((error.exception.status, str(error.exception), marker.exists()), (125, "No access", False))

    def test_a_full_disk_does_not_hide_the_exit_status(self):
        with patch.object(runs.Store, "save", side_effect=OSError(28, "Full")), \
             self.assertRaises(runner.CannotRun) as error:
            self.run_command(python("raise SystemExit(4)"))
        self.assertEqual(error.exception.status, 4)

    def test_names_group_different_arguments(self):
        first = self.run_command(python("1"), name="build")[1]
        second = self.run_command(python("2"), name="build")[1]
        third, again = (self.run_command(python("1"))[1] for _ in range(2))
        self.assertEqual((first["key"], first["name"]), (second["key"], "build"))
        self.assertEqual(third["key"], again["key"])
        self.assertNotEqual(first["key"], third["key"])

    def test_the_trace_context_is_read_and_passed_on(self):
        value = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        code = f"import os; raise SystemExit(os.environ.get('TRACEPARENT') != {value!r})"
        status, summary = self.run_command(python(code), environment=dict(os.environ, TRACEPARENT=value))
        self.assertEqual((status, summary["trace"]["parent"]), (0, "00f067aa0ba902b7"))

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_signals(self):
        status, summary = self.run_command(python("import os; os.kill(os.getpid(), 9)"))
        self.assertEqual((status, summary["exit"]), (-9, 137))
        before = signal.getsignal(signal.SIGTERM)
        ready = self.folder / "ready"
        code = ("import signal, sys, time; signal.signal(15, lambda *_: sys.exit(9)); "
                f"open({str(ready)!r}, 'w').close(); time.sleep(20)")

        def stop():
            while not ready.exists():
                time.sleep(0.01)
            os.kill(os.getpid(), signal.SIGINT)
            os.kill(os.getpid(), signal.SIGTERM)

        threading.Thread(target=stop, daemon=True).start()
        self.assertEqual(self.run_command(python(code))[0], 9)
        self.assertEqual(signal.getsignal(signal.SIGTERM), before)

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_a_signal_during_startup_reaches_the_command(self):
        start = runner._start

        def early(*options):
            os.kill(os.getpid(), signal.SIGUSR1)
            return start(*options)

        with patch.object(runner, "_start", early):
            status, _ = self.run_command(["/bin/sleep", "20"])
        self.assertEqual(status, -signal.SIGUSR1)

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_an_interrupt_is_passed_on_only_if_the_terminal_did_not(self):
        # A shell starts background jobs with this signal ignored.
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))
        for keyboard, status in ((True, 0), (False, -signal.SIGINT)):
            start = runner._start

            def interrupted(*options):
                process = start(*options)
                threading.Timer(0.2, os.kill, (os.getpid(), signal.SIGINT)).start()
                return process

            with self.subTest(keyboard), patch.object(runner, "_keyboard", lambda: keyboard), \
                 patch.object(runner, "_start", interrupted):
                self.assertEqual(self.run_command(["/bin/sleep", "0.8"])[0], status)

    def test_a_busy_run_keeps_its_totals_but_not_every_row(self):
        readings = [([connection()] * 3, [], 0, False), ([connection()] * 3, [], 0, False)]
        with patch.object(runs, "MAX_CONNECTIONS", 4), patch.object(runner, "CHECKPOINT", 0.3):
            _, summary = self.run_command(python("import time; time.sleep(0.4)"), FakeWatcher(*readings))
        self.assertEqual((summary["totals"]["connections"], summary["coverage"]["truncated"]), (6, True))
        self.assertEqual(len(self.store.load(summary["id"])[1]), 4)

    def test_a_quiet_run_is_not_rewritten_at_every_checkpoint(self):
        seen, save = [], runs.Store.save

        def record(*options):
            seen.append(options[1]["status"])
            return save(*options)

        # The two clocks place an open connection slightly differently each time.
        still = [([], [connection(closed=None, opened=START + index / 1e6)], 0, False) for index in range(100)]
        with patch.object(runner, "CHECKPOINT", 0.05), patch.object(runs.Store, "save", record):
            self.run_command(python("import time; time.sleep(0.5)"), FakeWatcher(*still))
        self.assertEqual(seen, ["running", "running", "finished"])
        self.assertLess(runner.REFRESH + runner.CHECKPOINT, runs.STALE)

    @unittest.skipIf(os.name == "nt", "POSIX descriptors")
    def test_inherited_descriptors_reach_the_command(self):
        read, write = os.pipe()
        os.set_inheritable(write, True)
        self.run_command(python(f"import os; os.write({write}, b'kept')"))
        os.close(write)
        with os.fdopen(read, "rb") as stream:
            self.assertEqual(stream.read(), b"kept")


class CommandLineTests(RunnerCase):
    def setUp(self):
        super().setUp()
        for patcher in (patch.object(run_cli, "_store", lambda: self.store),
                        patch.object(run_cli, "_watch", lambda: FakeWatcher(*self.readings)),
                        patch("run_compare.routing.lookup", OPERATORS.get)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.readings = []

    def cli(self, *arguments):
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = run_cli.main(arguments)
        return status, output.getvalue(), errors.getvalue()

    def record(self, *rows, options=(), code="pass"):
        self.readings = [(list(rows), [], 0, False)]
        return self.cli("run", *options, "--name", "job", "--", *python(code))

    def test_new_destinations_can_fail_the_run(self):
        self.assertEqual(self.record(connection(), options=["--fail-on-new"])[0], 0)
        status, output, errors = self.record(connection(), connection("9.9.9.9"), options=["--fail-on-new"])
        self.assertEqual((status, output), (run_cli.NEW, ""))
        self.assertRegex(errors, r"Two +443/tcp +100 B +10 B +curl +NEW")
        self.assertRegex(errors, r"One +443/tcp +100 B +10 B +curl +1 of 1")
        status, _, errors = self.record(connection(), options=["--fail-on-new", "-q"], code="raise SystemExit(5)")
        self.assertEqual((status, errors), (5, ""))
        self.assertEqual(self.cli("compare", "last", "last")[0], 0)

    def test_a_gate_that_cannot_see_everything_does_not_pass(self):
        gate = ["--fail-on-new", "-q"]
        self.record(connection())
        self.readings = [([connection()], [], 0, True)]
        status, _, errors = self.cli("run", *gate, "--name", "job", "--", *python("pass"))
        self.assertEqual((status, errors), (125, "sillage: Some connection reports were lost.\n"))
        with patch.object(run_cli.run_compare, "load", side_effect=ValueError("Damaged run record.")):
            self.assertEqual(self.record(connection(), options=gate)[0], 125)
            self.assertEqual(self.record(connection())[0], 0)
            self.assertEqual(self.record(connection(), options=gate, code="raise SystemExit(4)")[0], 4)
        with patch.object(runs.Store, "save", side_effect=OSError(28, "Full")):
            self.assertEqual(self.record(connection(), options=gate)[0], 125)

    def test_a_closed_pipe_does_not_hide_a_new_destination(self):
        self.record(connection())
        old = self.store.summaries()[0]["id"]
        self.record(connection("9.9.9.9"))
        with patch.object(sys, "stdout", Mock(**{"write.side_effect": BrokenPipeError, "fileno.side_effect": OSError})):
            self.assertEqual(run_cli.main(["compare", "last", old, "--fail-on-new"]), run_cli.NEW)

    def test_nothing_after_the_command_replaces_its_status(self):
        with patch.object(runs.Store, "prune", side_effect=PermissionError("Denied")):
            status, _, errors = self.record(connection(), code="raise SystemExit(6)")
        self.assertEqual(status, 6)
        self.assertIn("Could not compare this run. Denied", errors)
        self.readings = []
        with patch.object(sys, "stderr", Mock(**{"write.side_effect": BrokenPipeError, "fileno.side_effect": OSError})):
            self.assertEqual(run_cli.main(["run", "--", *python("raise SystemExit(6)")]), 6)

    def test_the_locale_python_added_is_undone(self):
        for passed, expected in (("", None), ("=C", "C"), ("=", ""), (None, "C.UTF-8")):
            values = dict(LC_CTYPE="C.UTF-8", **({} if passed is None else dict(SILLAGE_LC_CTYPE=passed)))
            with self.subTest(passed), patch.dict(os.environ, values):
                run_cli._restore_locale()
                self.assertEqual(os.environ.get("LC_CTYPE"), expected)
                self.assertNotIn("SILLAGE_LC_CTYPE", os.environ)

    def test_every_kind_of_status_can_be_passed_on(self):
        for status, code in ((0, 0), (255, 255), (0xC0000005, -1073741819)):
            with self.subTest(status), self.assertRaises(SystemExit) as end:
                run_cli._leave(status)
            self.assertEqual(end.exception.code, code)
        if os.name != "nt":
            for number in (signal.SIGINT, signal.SIGKILL, signal.SIGQUIT):
                done = subprocess.run(python(f"import sys; sys.path.insert(0, {str(ROOT / 'scope')!r}); "
                                             f"import run_cli; run_cli._leave({-number})"))
                self.assertEqual(done.returncode, -number)

    def test_reading_saved_runs(self):
        self.assertIn("No runs yet", self.cli("list")[1])
        self.record(connection())
        self.record(connection("9.9.9.9"))
        run = self.store.summaries()[0]["id"]
        self.assertIn(run, self.cli("list")[1])
        self.assertEqual(len(json.loads(self.cli("list", "--json", "--limit", "1")[1])), 1)
        self.assertIn("Not reached this time: One (1 of 1 earlier runs)", self.cli("show", "last")[1])
        self.assertEqual(json.loads(self.cli("show", run[-6:], "--json")[1])["run"]["id"], run)
        self.assertIn("resourceSpans", json.loads(self.cli("export", "last")[1]))
        self.assertIn(run, self.cli("remove", "last")[1])
        self.assertEqual(self.cli("show", run), (2, "", f"sillage: No saved run matches '{run}'.\n"))
        self.assertEqual(self.cli("run")[0], 2)
        self.assertEqual(self.cli("run", "--", "sillage-no-such-command")[0], 127)

    def test_gaps_are_stated(self):
        self.readings = [([connection(rx=0, tx=0, measured=False, closed=None)], [], 1, True)]
        errors = self.cli("run", "--", *python("pass"))[2]
        self.assertRegex(errors, r"One +443/tcp +— +—")
        self.assertIn("Some connection reports were lost.", errors)
        self.assertIn("1 connection on this computer", errors)

    def test_units(self):
        self.assertEqual([run_cli._bytes(n) for n in (0, 1023, 1024, 1500000, 1024**2 * 1010, 5 * 1024**4)],
                         ["0 B", "1023 B", "1 KiB", "1.43 MiB", "1010 MiB", "5120 GiB"])
        self.assertEqual([run_cli._duration(n) for n in (0.04, 59.94, 61, 3700)],
                         ["0.0 s", "59.9 s", "1 min 1 s", "1 h 1 min"])

    def test_the_file_runs_on_its_own(self):
        result = subprocess.run([sys.executable, "-IB", str(ROOT / "scope/run_cli.py"), "--version"],
                                capture_output=True, text=True, check=True)
        self.assertTrue(result.stdout.startswith("Sillage "))


if __name__ == "__main__":
    unittest.main()
