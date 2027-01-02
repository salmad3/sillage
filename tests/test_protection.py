"""An explicit local file check must never turn an uncertain answer into reassurance."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import sys
import sysconfig
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import engine
import protection
from platforms import replay
from platforms.windows import clamav

database_stamps = protection._databases


def summary(verdict="OK", infected=0):
    return (f"input: {verdict}\n\n----------- SCAN SUMMARY -----------\n"
            "Known viruses: 12345\nEngine version: 1.5.5\nScanned directories: 0\n"
            f"Scanned files: 1\nInfected files: {infected}\nData scanned: 24 B\nData read: 24 B (ratio 1.00:1)\n"
            "Time: 0.005 sec (0 m 0 s)\nStart Date: 2026:12:12 11:20:05\nEnd Date:   2026:12:12 11:20:05\n").encode()


class FileChecks(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.file = self.root / "selected personal file"
        self.file.write_bytes(b"synthetic only")
        self.profile = self.root / "profile"
        self.profile.mkdir()
        self.scanner = protection.Scanner(self.profile)
        self.program = self.root / "clamscan"
        self.program.touch(mode=0o700)
        self.program.chmod(0o700)
        self.calls = []
        self.stamp = time.strftime("%a %b %d %H:%M:%S %Y", time.gmtime(time.time() - 60))
        self.version = (0, f"ClamAV 1.5.5/12345/{self.stamp}\n".encode())
        self.reply = (0, summary())
        self.output = None
        for name, value in (("_program", lambda: self.program), ("_prepare", lambda _: None),
                            ("_databases", lambda _: ()),
                            ("_run", self.run_tool)):
            mock = patch.object(protection, name, value)
            mock.start()
            self.addCleanup(mock.stop)
        if os.name == "nt":
            # Keep synthetic scanner tests offline. The installed smoke test
            # separately checks AppContainer launch and ACLs on Windows.
            @contextmanager
            def private(job, parent):
                job.folder = parent / ("sillage-lab-" + "a" * 32)
                job.folder.mkdir()
                try:
                    yield
                finally:
                    protection.shutil.rmtree(job.folder)

            folder_mock = patch.object(protection, "_private_folder", private)
            folder_mock.start()
            self.addCleanup(folder_mock.stop)
        self.addCleanup(self.scanner.close)

    def run_tool(self, job, arguments):
        self.calls.append(arguments)
        if "--version" in arguments:
            return self.version
        self.output = job.folder / "input"
        if self.output.read_bytes() != b"synthetic only":
            raise AssertionError("Wrong input")
        return self.reply

    def check(self, path=None):
        start = self.scanner.start(str(self.file) if path is None else path)
        if start["state"] != "running":
            return start
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            result = self.scanner.status()
            if result["state"] != "running":
                self.assertNotIn(self.file.name, json.dumps(result))
                return result
            time.sleep(.005)
        self.fail("The file check did not end")

    def test_starts_only_on_demand_and_exposes_no_paths(self):
        self.assertEqual(self.scanner.status(), dict(state="idle"))
        self.assertEqual(self.calls, [])
        result = self.check()
        self.assertEqual(result["state"], "no_match")
        self.assertEqual(result["bytes"], len(b"synthetic only"))
        self.assertEqual(result["engine"], "1.5.5")
        self.assertLess(time.time() - result["definitions"], 120)
        self.assertGreaterEqual(result["elapsed"], 0)
        self.assertEqual(len(self.calls), 2)
        self.assertNotIn(self.file.name, str(self.calls))
        options = self.calls[-1]
        for option in ("--official-db-only=yes", "--fail-if-cvd-older-than=3", "--alert-encrypted=yes",
                       "--alert-exceeds-max=yes", "--follow-file-symlinks=0", "--follow-dir-symlinks=0",
                       "--max-filesize=64M", "--max-scansize=128M", "--tempdir=tmp"):
            self.assertIn(option, options)
        self.assertEqual(options[-1], "input")
        self.assertFalse(any(x.startswith(("--remove", "--move", "--copy")) for x in options))
        self.assertFalse(self.output.parent.exists())
        self.assertEqual(self.file.read_bytes(), b"synthetic only")
        self.scanner.cancel()
        self.assertEqual(self.scanner.status(), dict(state="idle"))

    def test_positive_requires_a_named_match_and_compatible_counts(self):
        self.reply = 1, summary("Doc.Test-301-0 FOUND", 1).replace(b"\n", b"\r\n")
        result = self.check()
        self.assertEqual((result["state"], result["signature"]), ("match", "Doc.Test-301-0"))
        for report in (summary("Whatever FOUND"), summary("private text FOUND", 1),
                       summary("Doc.Test FOUND", 1) + b"Total errors: 1\n", summary("OK", 1)):
            self.reply = 1, report
            result = self.check()
            self.assertEqual(result["state"], "incomplete")
            self.assertNotIn("signature", result)

    def test_encryption_and_limits_are_evidence_of_incomplete_coverage(self):
        for signature, reason in (("Heuristics.Encrypted.Zip", "encrypted"),
                                  ("Heuristics.Encrypted.PDF", "encrypted"),
                                  ("Heuristics.Limits.Exceeded.MaxFileSize", "limit"),
                                  ("Heuristics.Limits.Exceeded", "limit")):
            self.reply = 1, summary(signature + " FOUND", 1)
            result = self.check()
            self.assertEqual((result["state"], result["reason"]), ("incomplete", reason))
            self.assertNotIn("signature", result)

    def test_fail_closed_on_partial_conflicting_or_unsupported_reports(self):
        good = summary()
        for status, data in ((2, good), (1, good), (0, b""), (0, good + good),
                             (0, good.replace(b"Scanned files: 1", b"Scanned files: 0")),
                             (0, good.replace(b"Infected files: 0", b"Infected files: 1")),
                             (0, good.replace(b"12345", b"0")),
                             (0, good.replace(b"1.5.5", b"1.5.4")),
                             (0, good.replace(b"input: OK", b"input: Empty file")),
                             (0, b"WARNING: partial scan\n" + good),
                             (0, b"LibClamAV Error: private text\n" + good),
                             (0, good + b"Total errors: 1\n"), (0, good + b"x" * 50000)):
            with self.subTest(status=status, prefix=data[:30]):
                self.reply = status, data
                self.assertEqual(self.check()["state"], "incomplete")

    def test_missing_unsupported_untrusted_or_outdated_engine_fails_closed(self):
        with patch.object(protection, "_program", return_value=None):
            self.assertEqual(self.scanner.status(), dict(state="unavailable", reason="missing"))
            self.assertEqual(self.check()["reason"], "missing")
        with patch.object(protection, "_prepare", side_effect=OSError(str(self.file))):
            self.assertEqual(self.check()["state"], "unavailable")
        for version in (b"ClamAV 1.4.6/12345/date", b"ClamAV 1.5.4/12345/date",
                        b"other cli", b"ClamAV 1.5.5-beta/12345/date"):
            self.version = 0, version
            self.assertEqual(self.check()["reason"], "unsupported")
        for stale in [b"ClamAV 1.5.5\n", b"ClamAV 1.5.5/987/Fri Jan 1 10:15:00 2021\n",
                      b"ClamAV 1.5.5/987/Thu Jan 1 10:15:00 2099\n"]:
            self.version = 0, stale
            self.assertEqual(self.check()["reason"], "stale")
        self.assertIsNone(self.output)
        self.version = 0, f"ClamAV 1.4.7/12345/{self.stamp}\n".encode()
        self.reply = 2, b"ERROR: Virus database is older than 3 days!\n"
        self.assertEqual(self.check()["reason"], "stale")

    def test_unsupported_unreadable_and_oversized_files_never_reach_the_parser(self):
        for path in ("", "relative", "bad\0name", {}, False, str(self.root),
                     str(self.root / ".." / self.root.name / self.file.name)):
            self.assertEqual(self.check(path)["reason"], "invalid_file")
        self.assertEqual(self.check(str(self.root / "missing"))["reason"], "unreadable")
        self.file.write_bytes(b"")
        self.assertEqual(self.check()["reason"], "empty")
        with self.file.open("wb") as out:
            out.truncate(64 * 1024**2 + 1)
        self.assertEqual(self.check()["reason"], "too_large")
        self.assertEqual(self.calls, [])

    @unittest.skipIf(os.name == "nt", "No symlink creation privilege required in Windows CI")
    def test_links_and_fifos_are_rejected_before_open(self):
        link = self.root / "ref"
        link.symlink_to(self.file)
        folder = self.root / "folder"
        folder.symlink_to(self.root)
        special = self.root / "fifo"
        os.mkfifo(special)
        for path in (link, folder / self.file.name, special):
            self.assertEqual(self.check(str(path))["reason"], "invalid_file")
        self.assertEqual(self.calls, [])

    @unittest.skipUnless(sys.platform == "darwin", "Darwin volume flags")
    def test_mac_requires_a_local_volume_using_the_64_bit_inode_layout(self):
        import ctypes

        cases = ((0, 0x1000, "no_match"), (0, 0, "invalid_file"), (-1, 0x1000, "invalid_file"))
        for intel in (True, False):
            for code, flags, expected in cases:
                def statfs(fd, buffer):
                    ctypes.c_uint32.from_buffer(buffer, 64).value = flags
                    return code

                libc = SimpleNamespace(fstatfs=statfs)
                if intel:
                    setattr(libc, "fstatfs$INODE64", statfs)
                    libc.fstatfs = Mock(side_effect=AssertionError("Legacy Intel layout"))
                with self.subTest(intel=intel, code=code, flags=flags):
                    with patch.object(ctypes, "CDLL", return_value=libc):
                        result = self.check()
                    self.assertEqual(result.get("reason", result["state"]), expected)

    def test_changed_target_or_io_failure_cannot_reassure(self):
        def change(job, args):
            answer = self.run_tool(job, args)
            if "--version" not in args:
                self.file.write_bytes(b"different content")
            return answer

        with patch.object(protection, "_run", change):
            self.assertEqual(self.check()["reason"], "changed")
        with patch.object(protection, "_run", side_effect=OSError(str(self.file))):
            self.assertEqual(self.check()["state"], "incomplete")
        self.assertFalse(self.output.exists())

    def test_windows_compares_the_same_timestamp_across_path_and_handle(self):
        fields = dict(st_dev=2, st_ino=9, st_size=12, st_mode=0o100600, st_birthtime_ns=7, st_mtime_ns=18)
        path = SimpleNamespace(**fields, st_ctime_ns=7)
        handle = SimpleNamespace(**fields, st_ctime_ns=21)
        with patch.object(protection.os, "name", "nt"):
            protection._unchanged(path, handle, opening=True)
            # On the same handle a change in ctime is still meaningful.
            with self.assertRaisesRegex(protection.Incomplete, "changed"):
                protection._unchanged(path, handle)
            for key in fields.keys() - {"st_mode"}:
                other = SimpleNamespace(**{**vars(handle), key: 900})
                with self.subTest(key=key), self.assertRaisesRegex(protection.Incomplete, "changed"):
                    protection._unchanged(path, other, opening=True)

    def test_timeout_discards_even_a_late_success(self):
        with patch.object(protection, "TIMEOUT", 0):
            self.assertEqual(self.check()["reason"], "timeout")
        self.assertEqual(self.calls, [])

    def test_missing_scanner_on_next_file_cannot_reveal_last_result(self):
        self.assertEqual(self.check()["state"], "no_match")
        with patch.object(protection, "_program", return_value=None):
            self.assertEqual(self.check("other")["reason"], "missing")
            self.assertEqual(self.scanner.status(), dict(state="unavailable", reason="missing"))
        self.assertEqual(self.scanner.status(), dict(state="idle"))

    def test_stopping_is_distinct_until_cleanup_finishes(self):
        started, release = threading.Event(), threading.Event()

        def blocked(job, arguments):
            if "--version" in arguments:
                return self.version
            started.set()
            release.wait(5)
            return self.reply

        with patch.object(protection, "_run", blocked):
            self.scanner.start(str(self.file))
            try:
                self.assertTrue(started.wait(5))
                self.assertEqual(self.scanner.cancel(), dict(state="stopping"))
                self.assertEqual(self.scanner.status(), dict(state="stopping"))
                self.assertEqual(self.scanner.start(str(self.file))["reason"], "busy")
            finally:
                release.set()
            self.scanner.worker.join(5)
            self.assertEqual(self.scanner.status(), dict(state="cancelled"))
            self.assertFalse(any(self.scanner.parent.iterdir()))

    def test_definition_change_during_check_invalidates_report(self):
        with patch.object(protection, "_databases", side_effect=[("first",), ("second",)]):
            self.assertEqual(self.check()["reason"], "stale")

    def test_changing_one_of_two_daily_databases_or_optional_bytecode_invalidates_report(self):
        db = self.root / "database"
        db.mkdir()
        for name in ("daily.cld", "daily.cvd", "main.cvd", "bytecode.cvd"):
            (db / name).write_bytes(b"original")

        for name in ("daily.cvd", "bytecode.cvd"):
            def update(job, arguments):
                answer = self.run_tool(job, arguments)
                if "--version" not in arguments:
                    (db / name).write_bytes(b"replacement")
                return answer

            with patch.object(protection, "_databases", lambda _: database_stamps(db)), \
                    patch.object(protection, "_run", update):
                self.assertEqual(self.check()["reason"], "stale")

    def test_failed_cleanup_is_visible_until_the_next_recovery(self):
        with patch.object(protection.shutil, "rmtree", side_effect=OSError("simulated failure")):
            problem = dict(state="incomplete", reason="cleanup")
            self.assertEqual(self.check(), problem)
            self.assertEqual(self.scanner.cancel(clear=True), problem)
            self.assertEqual(self.scanner.status(), problem)
            self.assertTrue(self.output.is_file())
            prior = self.output
        self.assertEqual(self.check()["state"], "no_match")
        self.assertFalse(prior.exists())

    def test_engine_keeps_the_graph_available_and_cancels_on_close(self):
        started, finished = threading.Event(), threading.Event()

        def blocked(job, arguments):
            if "--version" in arguments:
                return self.version
            started.set()
            if job.cancelled.wait(5):
                finished.set()
            return self.reply

        e = engine.Engine(self.root / "history", host=replay)
        self.addCleanup(e.stop)
        with patch.object(protection, "_run", blocked):
            for close in ("cancelScan", "windowClosed"):
                with self.subTest(close=close):
                    started.clear()
                    finished.clear()
                    request = dict(action="pickScan", path=str(self.file), id=1)
                    self.assertEqual(e.handle(request)["state"], "running")
                    self.assertTrue(started.wait(5))
                    self.assertEqual(e.handle(dict(request, path="other"))["reason"], "busy")
                    self.assertEqual(e.handle(dict(action="scanStatus"))["state"], "running")
                    self.assertIn("points", e.handle(dict(action="liveGraph")))
                    e.handle(dict(action=close))
                    self.assertTrue(finished.wait(2))
                    e.scanner.close()
                    self.assertEqual(e.handle(dict(action="scanStatus")), dict(state="idle"))
                    self.assertFalse(any(self.file.name in s for s in e.db.iterdump()))


class IsolationTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()

    def test_requires_main_and_daily_databases_and_rejects_placeholders(self):
        for name in ("daily.cvd", "main.cld"):
            with self.assertRaises(protection.Incomplete):
                protection._databases(self.root)
            (self.root / name).write_bytes(b"mock")
        first = protection._databases(self.root)
        (self.root / "main.cld").write_bytes(b"updated")
        self.assertNotEqual(first, protection._databases(self.root))
        for flags, attrs in ((0x40000000, 0), (0, 0x40000), (0, 0x400000), (0, 0x1000), (0, 0x400)):
            self.assertFalse(protection._plain(Mock(st_flags=flags, st_mode=0o100644, st_file_attributes=attrs)))

    def test_recover_only_the_interrupted_private_job(self):
        parent = self.root / ".scan-jobs"
        protection._private(parent, create=True)
        job = parent / ("sillage-lab-" + "a" * 32)
        unrelated = parent / ("sillage-lab-" + "b" * 32)
        for folder in (job, unrelated):
            folder.mkdir(mode=0o700)
            (folder / "input").write_bytes(b"sample")
        (parent / "active").write_text(job.name)
        protection.Scanner(self.root)
        self.assertFalse(job.exists())
        self.assertTrue((unrelated / "input").exists())
        (parent / "active").write_text("../elsewhere")
        with self.assertRaises(protection.Incomplete):
            protection._recover(parent)

    @unittest.skipUnless(sys.platform in ("win32", "darwin"), "native desktop hosts")
    def test_production_scratch_is_separate_from_history_and_tests(self):
        if sys.platform == "darwin":
            import pwd
            profile = Path(pwd.getpwuid(os.getuid()).pw_dir) / "Library/Application Support/MacScope"
        else:
            profile = Path(os.environ["LOCALAPPDATA"]) / "Sillage"
        self.assertNotIn(profile, protection._cache(profile).parents)
        self.assertEqual(protection._cache(self.root), self.root / ".scan-jobs")

    @unittest.skipUnless(sys.platform == "darwin", "Darwin cache is shared across HOME overrides")
    def test_disposable_dashboard_cannot_recover_the_installed_job(self):
        from pwd import getpwuid
        suffix = Path("Library/Application Support/MacScope")
        production = protection._cache(Path(getpwuid(os.getuid()).pw_dir) / suffix)
        for home in (self.root / "first", self.root / "second"):
            with patch.dict(os.environ, HOME=str(home)):
                profile = Path.home() / suffix
                self.assertNotEqual(protection._cache(profile), production)
                self.assertEqual(protection._cache(profile), profile / ".scan-jobs")

    @unittest.skipIf(os.name == "nt", "Windows uses protected ACLs")
    def test_recovery_rejects_loose_parent_permissions(self):
        parent = self.root / ".scan-jobs"
        parent.mkdir()
        parent.chmod(0o755)
        with self.assertRaises(protection.Incomplete):
            protection._recover(parent)

    def test_scratch_space_is_bounded_even_if_cli_ignores_limits(self):
        with (self.root / "expanded").open("wb") as stream:
            stream.truncate(129 * 1024**2)
        with self.assertRaisesRegex(protection.Incomplete, "limit"):
            protection._scratch(self.root)

    def test_windows_stages_only_official_database_names_and_their_signatures(self):
        source = self.root / "installed"
        source.mkdir()
        names = {"daily.cvd", "main.cld", "daily-28228.cvd.sign", "bytecode.cvd", "main-63.cvd.sign"}
        for name in names | {"freshclam.dat", "test.ndb", "other.cvd", "unexpected.dll", "notes.txt"}:
            (source / name).write_bytes(b"sample")
        target = self.root / "private"
        clamav.stage_databases(source, target, lambda: None)
        self.assertEqual({p.name for p in target.iterdir()}, names)
        self.assertEqual((target / "daily.cvd").read_bytes(), b"sample")
        with (source / "main.cld").open("wb") as stream:
            stream.truncate(513 * 1024**2)
        with self.assertRaises(OSError):
            clamav.stage_databases(source, self.root / "huge", lambda: None)

    def test_windows_engine_requires_a_verified_inventory(self):
        import hashlib
        source = self.root / "install"
        source.mkdir()
        (source / "clamscan.exe").write_bytes(b"sample")
        (source / "clam.dll").write_bytes(b"library")
        digest = hashlib.sha256(b"clam.dll\0" + hashlib.sha256(b"library").digest()
                                + b"clamscan.exe\0" + hashlib.sha256(b"sample").digest()).hexdigest()
        with self.assertRaises(OSError):
            clamav.stage(source, self.root / "unverified", lambda: None)
        with patch.object(clamav, "INVENTORIES", {"different-cpu": digest}):
            with self.assertRaises(OSError):
                clamav.stage(source, self.root / "wrong-platform", lambda: None)
        with patch.object(clamav, "INVENTORIES", {sysconfig.get_platform(): digest}):
            clamav.stage(source, self.root / "approved", lambda: None)
            self.assertEqual((self.root / "approved" / "clam.dll").read_bytes(), b"library")
            (source / "clam.dll").write_bytes(b"changed")
            with self.assertRaises(OSError):
                clamav.stage(source, self.root / "modified", lambda: None)
