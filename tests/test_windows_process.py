"""Process identity checks with a simulated Kernel32 and Windows-only smoke tests."""

import ctypes as c
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
from platforms.windows import process


class ProcessTests(unittest.TestCase):
    def setUp(self):
        self.api = Mock()
        self.handle = 0x100000055
        self.api.OpenProcess.return_value = self.handle
        self.api.GetProcessTimes.side_effect = self.times
        self.api.QueryFullProcessImageNameW.side_effect = self.image
        self.api.WaitForSingleObject.return_value = 0x102
        self.path = r"C:\Private\Subfolder\Tést.exe"
        self.created = 133_000_000_000_000_001
        override = patch.object(process, "_kernel", return_value=self.api)
        override.start()
        self.addCleanup(override.stop)

    def times(self, handle, started, *others):
        self.assertEqual(handle, self.handle)
        stamp = c.cast(started, c.POINTER(process._FileTime)).contents
        stamp.low = self.created & 0xFFFFFFFF
        stamp.high = self.created >> 32
        return True

    def image(self, handle, flags, target, size):
        self.assertEqual((handle, flags), (self.handle, 0))
        capacity = c.cast(size, c.POINTER(c.c_uint32))
        self.assertGreater(capacity[0], len(self.path))
        target.value = self.path
        capacity[0] = len(self.path)
        return True

    def test_same_pid_different_start_tick_is_a_different_process(self):
        first = process.lookup(42)
        self.assertEqual(first[:3], (42, self.created, "Tést.exe"))
        self.api.OpenProcess.assert_called_once_with(0x101000, False, 42)
        self.api.WaitForSingleObject.assert_called_once_with(self.handle, 0)
        self.api.CloseHandle.assert_called_once_with(self.handle)
        self.created += 1
        self.assertNotEqual(process.lookup(42), first)

    def test_identical_basenames_at_different_paths_are_distinct(self):
        first = process.lookup(42)
        self.created += 1
        self.assertEqual(first.image_id, process.lookup(43).image_id)
        self.path = r"D:\Other\Tést.exe"
        second = process.lookup(43)
        self.assertEqual(first.name, second.name)
        self.assertNotEqual(first.image_id, second.image_id)
        self.assertNotIn("Private", repr(first))

    def test_invalid_pids_and_denied_access_never_produce_an_identity(self):
        for pid in (0, -1, 1 << 32, "123", True, None):
            self.assertIsNone(process.lookup(pid))
        self.api.OpenProcess.assert_not_called()
        self.api.OpenProcess.return_value = None
        self.assertIsNone(process.lookup(42))
        self.api.CloseHandle.assert_not_called()

    def test_process_exit_or_wait_failure_always_releases_the_handle(self):
        for status in (0, 0xFFFFFFFF):
            self.api.WaitForSingleObject.return_value = status
            self.assertIsNone(process.lookup(42))
            self.api.CloseHandle.assert_called_once_with(self.handle)
            self.api.CloseHandle.reset_mock()

    def test_missing_time_or_image_never_yields_a_partial_identity(self):
        self.created = 0
        self.assertIsNone(process.lookup(42))
        self.created = 1
        self.api.QueryFullProcessImageNameW.side_effect = lambda *args: False
        self.assertIsNone(process.lookup(42))
        self.api.GetProcessTimes.side_effect = lambda *args: False
        self.assertIsNone(process.lookup(42))
        self.assertEqual(self.api.CloseHandle.call_count, 3)

    def test_a_process_has_ended_only_if_that_is_certain(self):
        self.assertFalse(process.ended(42, self.created))
        self.assertFalse(process.ended(42, 0))  # Its creation time was never known.
        self.assertTrue(process.ended(42, self.created - 1))  # Another process has the ID now.
        self.api.GetProcessTimes.side_effect = lambda *args: False
        self.assertFalse(process.ended(42, self.created))
        self.api.WaitForSingleObject.return_value = 0  # Something still holds it open.
        self.assertTrue(process.ended(42, self.created))
        self.assertEqual(self.api.CloseHandle.call_count, 5)
        self.api.OpenProcess.return_value = None
        for error, expected in ((87, True), (5, False)):
            with patch.object(process.c, "get_last_error", return_value=error, create=True):
                self.assertEqual(process.ended(42, self.created), expected)


@unittest.skipUnless(sys.platform == "win32", "Windows process identity")
class WindowsProcessTests(unittest.TestCase):
    def test_self_has_stable_identity_and_only_the_image_name(self):
        current = process.lookup(os.getpid())
        self.assertIsNotNone(current)
        self.assertEqual(current.pid, os.getpid())
        self.assertGreater(current.created, 0)
        self.assertEqual(current.name.casefold(), Path(sys.executable).name.casefold())
        self.assertEqual(process.lookup(os.getpid()), current)

    def test_exited_process_with_still_active_exit_code(self):
        with subprocess.Popen([sys.executable, "-IB", "-c", "raise SystemExit(259)"]) as child:
            self.assertEqual(child.wait(timeout=15), 259)
            self.assertIsNone(process.lookup(child.pid))
            self.assertTrue(process.ended(child.pid, 1))  # This test still holds it open.
        current = process.lookup(os.getpid())
        self.assertFalse(process.ended(current.pid, current.created))


if __name__ == "__main__":
    unittest.main(verbosity=2)
