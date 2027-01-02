"""Opt in on a test host with the official engine and current databases.

This test checks a disposable text document using the normal production
entry point. It does not install software or update signatures.
"""

from contextlib import closing
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import traceback
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import protection


def diagnostic_stage(function, stages):
    """Record the stage and bounded categories, never paths or raw tool output."""
    def run(*args, **kwargs):
        try:
            result = function(*args, **kwargs)
        except Exception as exc:
            location = traceback.extract_tb(exc.__traceback__)[-1]
            stages.append((function.__name__, type(exc).__name__, location.name, location.lineno,
                           getattr(exc, "winerror", None)))
            raise
        if function.__name__ == "_run":
            code, report = result
            labels = ("certificate", "database", "permission", "access denied", "path", "directory",
                      "temporary", "not found", "not open", "unsupported", "warning", "error", "invalid",
                      "signature", "input: ok", "memory", "option", "scan summary", "scanned files: 1",
                      "unlink", "remove", "chmod", "cvd", "certs", "verify", "bytecode", "freshclam",
                      "tempdir", "open", "stat", "write", "create", "main.cvd", "daily.cvd",
                      "invalid cvd file path", "access is denied", "file in use", "sharing violation",
                      "another process", "cvdgetfileage", "not find", "not have access", "not supported")
            matches = [s for s in labels if s.encode() in report.lower()]
            system_errors = re.findall(rb"\(os error (\d{1,6})\)", report.lower())
            stages.append(("cli", code, len(report), len(report.splitlines()), matches, system_errors))
        else:
            stages.append(function.__name__)
        return result
    return run


@unittest.skipUnless(os.environ.get("SILLAGE_FILE_CHECK_LIVE") == "1", "Opt in with SILLAGE_FILE_CHECK_LIVE=1")
class InstalledScanner(unittest.TestCase):
    def test_check_local_document(self):
        content = b"Sample invoice for the workbench test.\n" * 200
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root).resolve()
            profile = directory / "profile"
            profile.mkdir(mode=0o700)
            document = directory / "test document.txt"
            # Make creation and last modification distinct even on a fast disk.
            document.touch()
            time.sleep(.1)
            document.write_bytes(content)
            stages = []
            with patch.multiple(protection, **{name: diagnostic_stage(getattr(protection, name), stages)
                                               for name in ("_prepare", "_run", "_copy", "_verdict")}), \
                    closing(protection.Scanner(profile)) as scanner:
                self.assertEqual(scanner.status(), {"state": "idle"}, "Install the supported ClamAV package first")
                # Reopen with a fresh sandbox. A success must not mask a
                # failed attempt or leave a prior workspace in use.
                for attempt in range(2):
                    with self.subTest(attempt=attempt):
                        stages.clear()
                        self.assertEqual(scanner.start(str(document))["state"], "running")
                        deadline = time.monotonic() + protection.TIMEOUT + 5
                        while True:
                            result = scanner.status()
                            if result["state"] != "running":
                                break
                            self.assertLess(time.monotonic(), deadline, "File check did not finish")
                            time.sleep(.1)
                        self.assertEqual(result["state"], "no_match", (result, stages))
                        self.assertEqual(set(result), {"state", "engine", "bytes", "definitions", "elapsed"})
                        self.assertEqual(result["bytes"], len(content))
                        self.assertLessEqual(time.time() - result["definitions"], 3 * 86400 + protection.TIMEOUT)
                        self.assertEqual(document.read_bytes(), content)
                        scanner.cancel()
                        self.assertEqual(scanner.status(), {"state": "idle"})
            self.assertFalse(any(f.is_file() for f in profile.rglob("*")), "Scanner left files in its profile")


if __name__ == "__main__":
    unittest.main()
