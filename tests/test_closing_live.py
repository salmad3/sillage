"""Close, reopen and quit the real Mac app. Opt in with SILLAGE_APP=<app>.

The test runs a copy with its own bundle identifier and home folder, so the
history and preferences of an installed Sillage are never opened."""

import json
import os
from pathlib import Path
import plistlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "qa/closing"))
import sampling

APP = os.environ.get("SILLAGE_APP")
IDENTIFIER = "local.macscope.closing-test"
FRAMEWORKS = ("AppKit", "WebKit", "UniformTypeIdentifiers")


def prepare(folder):
    app = folder / "Closing.app"
    shutil.copytree(APP, app, symlinks=True)
    info = app / "Contents/Info.plist"
    values = plistlib.loads(info.read_bytes())
    info.write_bytes(plistlib.dumps({**values, "CFBundleIdentifier": IDENTIFIER, "CFBundleName": "Closing"}))
    sampling.install_probe(app / "Contents/Resources")
    sources = [p for p in sorted((ROOT / "scope").glob("*.swift")) if p.name != "main.swift"]
    subprocess.run(["/usr/bin/xcrun", "swiftc", "-swift-version", "5", "-module-name", "Sillage",
                    "-module-cache-path", str(folder / "modules"),
                    *(word for name in FRAMEWORKS for word in ("-framework", name)),
                    *map(str, sources), str(ROOT / "qa/closing/main.swift"),
                    "-o", str(app / "Contents/MacOS/Sillage")], check=True, timeout=300)
    subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", str(app)],
                   check=True, capture_output=True, timeout=60)
    return app


@unittest.skipUnless(APP, "Set SILLAGE_APP to a built Sillage.app")
class ClosingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        cls.app = prepare(Path(cls.folder.name))

    def setUp(self):
        self.forget()
        self.addCleanup(self.forget)
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.home = Path(home.name)

    # macOS writes preferences to the account's own folder, whatever HOME says.
    def forget(self):
        subprocess.run(["/usr/bin/defaults", "delete", IDENTIFIER], capture_output=True, timeout=20)
        (Path.home() / "Library/Preferences" / (IDENTIFIER + ".plist")).unlink(missing_ok=True)

    def run_plan(self, plan, last):
        command = [str(self.app / "Contents/MacOS/Sillage"), plan]
        env = {**os.environ, "HOME": str(self.home), "CFFIXED_USER_HOME": str(self.home)}
        if plan == "minimized":
            output = sampling.run(command, self.home, env)
        else:
            result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=240)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            output = result.stdout
        # The app exits cleanly when it quits too early, so check how far it got.
        self.assertEqual(output.splitlines()[-1], "ok " + last)
        running = subprocess.run(["/usr/bin/pgrep", "-f", str(self.app)], capture_output=True, timeout=20)
        self.assertEqual(running.stdout, b"", "The engine outlived the app")
        return output

    def test_hidden_graph_advances_without_menu_bar_rates(self):
        self.run_plan("background", "hidden graph reading 2 without menu bar rates")

    def test_installed_probe_runs_once_with_numeric_output_only(self):
        output = self.run_plan("--graph-probe=12", "probe stopped")
        reports = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
        started, report = reports
        self.assertEqual(started, {"state": "started", "seconds": 12})
        self.assertEqual(set(report), {"frames", "timing"})
        timing = report["timing"]
        self.assertEqual(set(timing), {"updates", "refreshes", "duration"})
        self.assertGreaterEqual(timing["duration"], 12)
        self.assertTrue(timing["refreshes"])
        self.assertEqual(len(timing["updates"]), len(report["frames"]))
        self.assertGreaterEqual(len(report["frames"]), 2)
        for frame in report["frames"]:
            self.assertEqual(len(frame), 4)
            self.assertTrue(all(v is None or isinstance(v, (float, int)) for v in frame))

    def test_restoring_cancels_the_probe_without_exporting_samples(self):
        output = self.run_plan("--graph-probe=30", "probe stopped")
        reports = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
        self.assertEqual(reports, [{"state": "started", "seconds": 30}, {"state": "cancelled"}])

    def test_minimized_recording_stays_current_without_menu_bar_rates(self):
        output = self.run_plan("minimized", "resume starts a new activity")
        marks = {name: float(value) for name, value in
                 (line.split() for line in output.splitlines()
                  if line.startswith(("minimized ", "checked ", "graphGap ")))}
        start, end = marks["minimized"], marks["checked"]
        self.assertGreaterEqual(end - start, sampling.DURATION)
        ages = [float(line.split()[1]) for line in output.splitlines() if line.startswith("graphAge ")]
        print(sampling.verify_graph_timing(ages, marks["graphGap"]))
        timing = json.loads((self.home / "graph-timing.json").read_bytes())
        self.assertTrue(timing["refreshes"], "No native refresh reached the minimized page")
        self.assertEqual(len(timing["updates"]), len(ages))
        times = [0, *timing["updates"], timing["duration"]]
        self.assertAlmostEqual(max(b - a for a, b in zip(times, times[1:])), marks["graphGap"])
        frames = json.loads((self.home / "graph.json").read_bytes())
        self.assertEqual(len(frames), len(ages))

    def test_recording_continues_while_the_window_is_closed(self):
        output = self.run_plan("keep", "reopens again")
        marks = {name: float(value) for name, value in
                 (line.split() for line in output.splitlines() if line.startswith(("closed", "reopened")))}
        history = next(self.home.rglob("history.sqlite"))
        with sqlite3.connect(f"file:{history}?mode=ro", uri=True) as db:
            readings, = db.execute("SELECT count(*) FROM readings WHERE t BETWEEN ? AND ?",
                                   (marks["closed"], marks["reopened"])).fetchone()
        self.assertGreaterEqual(readings, 3)

    def test_quitting_stays_available_from_the_first_close(self):
        self.run_plan("quit", "asks before the first close")

    def test_an_unanswered_question_does_not_block_quitting(self):
        self.run_plan("interrupt", "asks before the first close")


if __name__ == "__main__":
    unittest.main()
