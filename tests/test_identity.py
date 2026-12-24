"""Offline process-identity checks, limited to this test and its own child."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import identity
from collector import PS_ENV, _processes, process_start


def birth(pid):
    date = subprocess.check_output(["/bin/ps", "-p", str(pid), "-o", "lstart="], env=PS_ENV)
    _, month, day, clock, year = date.decode().split()
    return process_start(month, day, clock, year)


class IdentityTests(unittest.TestCase):
    def test_repeated_local_hour_has_two_distinct_start_times(self):
        # Both UTC instants display as 01:30 in New York on this date.
        for hour, expected in (("05", 1793511000), ("06", 1793514600)):
            date = f"Sun Nov 1 {hour}:30:00 2026"
            row = _processes(f"123 1 0.0 1024 {date} /bin/sleep")[123]
            self.assertEqual(row["started"], expected)
            with patch.object(identity.subprocess, "check_output", return_value=date.encode()) as ps:
                identity._verify_start(123, row["started"])
                self.assertEqual(ps.call_args.kwargs["env"]["TZ"], "UTC0")
                with self.assertRaisesRegex(ValueError, "exited or changed"):
                    identity._verify_start(123, expected - 3600)

    def test_signed_apple_child(self):
        proc = subprocess.Popen(["/bin/sleep", "20"], env=identity._ENV)
        try:
            started = birth(proc.pid)
            found = identity.inspect_process(proc.pid, started)
            self.assertEqual(found["pid"], proc.pid)
            self.assertEqual(found["started"], started)
            self.assertEqual(found["path"], "/bin/sleep")
            self.assertEqual(found["identifier"], "com.apple.sleep")
            self.assertEqual(found["signature"], "valid")
            self.assertEqual(found["signing"], "Apple")
            self.assertTrue(found["architectures"])
            self.assertFalse(found["bundleID"])
            content = Path("/bin/sleep").read_bytes()
            self.assertEqual(found["size"], len(content))
            self.assertEqual(found["sha256"], hashlib.sha256(content).hexdigest())
            with self.assertRaisesRegex(ValueError, "exited or changed"):
                identity.inspect_process(proc.pid, started - 1)
        finally:
            proc.terminate()
            proc.wait()
        with self.assertRaisesRegex(ValueError, "exited or changed"):
            identity.inspect_process(proc.pid, started)

    def test_own_python_bundle(self):
        found = identity.inspect_process(os.getpid(), birth(os.getpid()))
        self.assertEqual(found["signature"], "valid")
        self.assertIn(found["signing"], ("Apple", "Ad hoc", "Developer ID", "Other"))
        self.assertEqual(found["bundleName"], "Python")
        self.assertTrue(found["version"].startswith(f"{sys.version_info.major}.{sys.version_info.minor}"))
        self.assertEqual(set(found), set(
            "pid started executable path bundlePath bundleName bundleID version developer teamID "
            "identifier hardened signature signing architectures size sha256 warnings".split()
        ))
        self.assertEqual(json.loads(json.dumps(found)), found)

    def test_arbitrary_paths_and_invalid_pids(self):
        with patch.object(identity.subprocess, "run") as runner:
            for pair in [("/bin/sleep", 1), (0, 1), (1, 0), (True, 1), (1, None),
                         (1, True), (-1, 1), (1, 1.25), (2**31, 1)]:
                with self.subTest(pair=pair), self.assertRaises(ValueError):
                    identity.inspect_process(*pair)
            runner.assert_not_called()

    def test_timeout_and_pid_change(self):
        with patch.object(identity, "_verify_start") as verify, patch.object(identity.subprocess, "run") as run:
            run.side_effect = subprocess.TimeoutExpired("worker", 4.5)
            with self.assertRaisesRegex(ValueError, "timed out"):
                identity.inspect_process(123, 123)
            command = run.call_args.args[0]
            self.assertIn("(deny network*)", command[2])
            self.assertIn("(deny file-write*)", command[2])
            self.assertEqual(json.loads(run.call_args.kwargs["input"]), [123, 123])
            run.side_effect = None
            run.return_value.stdout = b'{"signature": "valid"}'
            verify.side_effect = [None, ValueError(identity._CHANGED)]
            with self.assertRaisesRegex(ValueError, "exited or changed"):
                identity.inspect_process(123, 123)

    def test_developer_metadata(self):
        raw = (b"Identifier=org.example.Client\nFormat=app bundle with Mach-O universal (x86_64 arm64)\n"
               b"CodeDirectory v=20500 size=427 flags=0x10000(runtime) hashes=10+7\n"
               b"Authority=Developer ID Application: Example Org (1234567890)\n"
               b"Authority=Developer ID Certification Authority\nTeamIdentifier=1234567890\n")
        result = {}
        with patch.object(identity.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stderr=raw)):
            identity._metadata(Path("/bin/sleep"), result)
        self.assertTrue(result["hardened"])
        self.assertEqual(result["architectures"], ["x86_64", "arm64"])
        self.assertEqual(result["teamID"], "1234567890")
        self.assertEqual(result["developer"], "Example Org")
        self.assertEqual(result["signing"], "Developer ID")

    def test_version_is_the_one_the_app_was_started_from(self):
        with tempfile.TemporaryDirectory() as folder:
            app = Path(folder).resolve() / "Notes.app"
            main = app / "Contents" / "MacOS" / "Notes"
            helper = app / "Contents" / "Frameworks" / "Help.app" / "Contents" / "MacOS" / "Help"
            for path in (main, helper):
                path.parent.mkdir(parents=True)
                (path.parents[1] / "Info.plist").write_bytes(plistlib.dumps(
                    dict(CFBundleIdentifier="example.notes", CFBundleShortVersionString="1.2")))
            started = int(time.time()) + 1

            def version(path, stamp, asked=started):
                with patch.object(identity, "_proc", return_value=(path, stamp)):
                    return identity.app_version(42, asked)

            self.assertEqual(version(main, (started, 5)), ("example.notes", "1.2"))
            for name, args in dict(helper=(helper, (started, 5)), tool=(app / "Contents" / "tool", (started, 5)),
                                   plain=(Path("/bin/sh"), (started, 5)), unknown=(main, None), reused=(main, (started + 1, 5)),
                                   updated=(main, (started - 60, 5), started - 60)).items():
                with self.subTest(name):
                    self.assertIsNone(version(*args))

    def test_nonlocal_path_rejected_before_open(self):
        with patch.object(identity, "_proc", return_value=(Path("/bin/sleep"), (100, 1))), \
             patch.object(identity, "_local", return_value=False), \
             patch.object(identity, "_open_regular") as opening:
            with self.assertRaisesRegex(ValueError, "locally mounted"):
                identity._inspect(123, 100)
            opening.assert_not_called()


if __name__ == "__main__":
    unittest.main()
