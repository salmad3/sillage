"""Close, reopen and quit the real Mac app. Opt in with SILLAGE_APP=<app>.

The test runs a copy with its own bundle identifier and home folder, so the
history and preferences of an installed Sillage are never opened."""

import os
from pathlib import Path
import plistlib
import shutil
import sqlite3
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP = os.environ.get("SILLAGE_APP")
IDENTIFIER = "local.macscope.closing-test"
FRAMEWORKS = ("AppKit", "WebKit", "UniformTypeIdentifiers")


def prepare(folder):
    app = folder / "Closing.app"
    shutil.copytree(APP, app, symlinks=True)
    info = app / "Contents/Info.plist"
    values = plistlib.loads(info.read_bytes())
    info.write_bytes(plistlib.dumps({**values, "CFBundleIdentifier": IDENTIFIER, "CFBundleName": "Closing"}))
    engine = app / "Contents/Resources/engine.py"
    engine.rename(engine.with_name("workbench.py"))
    shutil.copyfile(ROOT / "qa/closing/slow_history.py", engine)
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
        result = subprocess.run([str(self.app / "Contents/MacOS/Sillage"), plan],
                                env={**os.environ, "HOME": str(self.home), "CFFIXED_USER_HOME": str(self.home)},
                                capture_output=True, text=True, timeout=240)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # The app exits cleanly when it quits too early, so check how far it got.
        self.assertEqual(result.stdout.splitlines()[-1], "ok " + last)
        running = subprocess.run(["/usr/bin/pgrep", "-f", str(self.app)], capture_output=True, timeout=20)
        self.assertEqual(running.stdout, b"", "The engine outlived the app")
        return result.stdout

    def test_hidden_graph_advances_without_menu_bar_rates(self):
        self.run_plan("background", "hidden graph reading 2 without menu bar rates")

    def test_minimized_recording_stays_current_without_menu_bar_rates(self):
        output = self.run_plan("minimized", "resume starts a new activity")
        marks = {name: float(value) for name, value in
                 (line.split() for line in output.splitlines()
                  if line.startswith(("minimized ", "checked ", "graphGap ")))}
        start, end = marks["minimized"], marks["checked"]
        self.assertGreaterEqual(end - start, 79)
        blocked, released = map(float, (self.home / "stall-times").read_text().split())
        self.assertLessEqual(start, blocked)
        self.assertGreaterEqual(released - blocked, 29)
        self.assertLess(released, end)
        self.assertLessEqual(marks["graphGap"], 12)
        history = next(self.home.rglob("history.sqlite"))
        with sqlite3.connect(f"file:{history}?mode=ro", uri=True) as db:
            samples = [row[0] for row in db.execute(
                "SELECT t FROM readings WHERE t BETWEEN ? AND ? ORDER BY t", (start, end))]
        # A final fresh point can hide a stall in the middle of the recording.
        self.assertGreaterEqual(len(samples), 20)
        self.assertGreaterEqual(sum(blocked < t < released for t in samples), 6)
        ticks = [start, *samples, end]
        self.assertLessEqual(max(b - a for a, b in zip(ticks, ticks[1:])), 12)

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
