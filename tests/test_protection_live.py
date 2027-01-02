"""Opt in on a test host with the official engine and current databases.

This test checks a disposable text document using the normal production
entry point. It does not install software or update signatures.
"""

from contextlib import closing
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import protection


@unittest.skipUnless(os.environ.get("SILLAGE_FILE_CHECK_LIVE") == "1", "Opt in with SILLAGE_FILE_CHECK_LIVE=1")
class InstalledScanner(unittest.TestCase):
    def test_check_local_document(self):
        content = b"Sample invoice for the workbench test.\n" * 200
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root).resolve()
            profile = directory / "profile"
            profile.mkdir(mode=0o700)
            document = directory / "test document.txt"
            document.write_bytes(content)
            with closing(protection.Scanner(profile)) as scanner:
                self.assertEqual(scanner.status(), {"state": "idle"}, "Install the supported ClamAV package first")
                self.assertEqual(scanner.start(str(document))["state"], "running")
                deadline = time.monotonic() + protection.TIMEOUT + 5
                while True:
                    result = scanner.status()
                    if result["state"] != "running":
                        break
                    self.assertLess(time.monotonic(), deadline, "File check did not finish")
                    time.sleep(.1)
                self.assertEqual(result["state"], "no_match", result)
                self.assertEqual(set(result), {"state", "engine", "bytes", "definitions", "elapsed"})
                self.assertEqual(result["bytes"], len(content))
                self.assertLessEqual(time.time() - result["definitions"], 3 * 86400 + protection.TIMEOUT)
                self.assertEqual(document.read_bytes(), content)
                scanner.cancel()
                self.assertEqual(scanner.status(), {"state": "idle"})
            self.assertFalse(any(f.is_file() for f in profile.rglob("*")), "Scanner left files in its profile")


if __name__ == "__main__":
    unittest.main()
