"""Check Windows capture boundaries with test-owned files and no native processes."""

import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scope"), str(ROOT)]
from platforms.windows import analyzers
from scripts import windows, wireshark


def write(path, data=b"fixture"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


class AnalyzerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "Packet Lab" / "Zeek"
        self.manifest = self.source / "files.json"
        self.target = self.root / "staged"
        self.logs = self.root / "logs"
        self.logs.mkdir()

    def test_only_inventoried_files_reach_the_worker(self):
        names = ("zeek.exe", "scripts/base/init-default.zeek", "scripts/base/init-bare.zeek")
        inventory = {name: write(self.source / name, name.encode()) for name in names}
        write(self.manifest, json.dumps(inventory).encode())
        write(self.source / "scripts/local.zeek")
        write(self.source / "extra.dll")
        analyzers._copy_program(self.source, self.target, lambda: None)
        staged = {p.relative_to(self.target).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in self.target.rglob("*") if p.is_file()}
        self.assertEqual(staged, inventory)

    def test_reject_bad_inventories_and_nonlocal_names_before_copy(self):
        for body in (b"broken", b"[]", b"{}", b" " * (2 * 1024**2 + 1)):
            write(self.manifest, body)
            with self.assertRaises(ValueError):
                analyzers._copy_program(self.source, self.target, lambda: None)
        bad_names = ("", "/absolute", "../outside", "a//b", "scripts/./file", "c:/path", "file:stream",
                     "a\\b", "a. /b", "a./b", "a\0b", "*.dll", "CON.exe", "COM1/data", "NUL")
        for i, name in enumerate(bad_names):
            write(self.manifest, json.dumps({name: "0" * 64}).encode())
            with self.subTest(name=name), self.assertRaises(ValueError):
                analyzers._copy_program(self.source, self.root / str(i), lambda: None)

    def test_integrity_size_and_links_are_independent_checks(self):
        tool = self.source / "zeek.exe"
        digest = write(tool, b"clean")
        write(self.manifest, json.dumps({"zeek.exe": digest}).encode())
        write(tool, b"other")
        with self.assertRaises(ValueError):
            analyzers._copy_program(self.source, self.target, lambda: None)
        write(tool, b"clean")
        with patch.object(analyzers, "_MAX_TOOL_BYTES", 4), self.assertRaises(ValueError):
            analyzers._copy_program(self.source, self.root / "large", lambda: None)
        os.link(tool, self.root / "alias")
        with self.assertRaises(ValueError):
            analyzers._copy_program(self.source, self.root / "linked", lambda: None)

    def test_reparse_points_are_rejected_even_when_they_look_like_directories(self):
        junction = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        with patch.object(Path, "lstat", return_value=junction):
            with self.assertRaises(ValueError):
                analyzers._logs(self.logs)
            with self.assertRaises(ValueError):
                analyzers._copy_program(self.source, self.target, lambda: None)

    def test_every_output_counts_toward_limits_including_unprojected_logs(self):
        log = self.logs / "private.log"
        write(log, b"1234")
        with patch.object(analyzers.summary, "MAX_LOGS", 4):
            analyzers._logs(self.logs)
            write(self.logs / "other", b"x")
            with self.assertRaisesRegex(ValueError, "log limit"):
                analyzers._logs(self.logs)
        with patch.object(os, "scandir") as scan:
            scan.return_value.__enter__.return_value = iter([log] * 513)
            with self.assertRaisesRegex(ValueError, "log limit"):
                analyzers._logs(self.logs)

    def test_log_links_and_subdirectories_abort_projection(self):
        result = dict(flows=[], dns=[], tls=[], http=[], warnings=[])
        private = self.root / "private"
        write(private, b'{"uid":"private"}')
        os.link(private, self.logs / "conn.log")
        with self.assertRaises(ValueError):
            analyzers._project(self.logs, {}, result, lambda: None)
        self.assertFalse(result["flows"])
        (self.logs / "conn.log").unlink()
        (self.logs / "scratch").mkdir()
        with self.assertRaises(ValueError):
            analyzers._logs(self.logs)

    def test_projection_reads_only_fixed_log_names_and_closes_streams(self):
        write(self.logs / "conn.log", b'{"uid":"A","proto":"tcp","service":"smtp"}\r\n')
        write(self.logs / "smtp.log", b"private mail metadata")
        write(self.logs / "ssl.log", b'{"uid":"A","server_name":"mail.example","session_id":"private"}')
        result = dict(flows=[], dns=[], tls=[], http=[], warnings=[])
        analyzers._project(self.logs, {}, result, lambda: None)
        flow, = result["flows"]
        self.assertEqual((flow["service"], flow["host"]), ("smtp", "mail.example"))
        self.assertNotIn("private", json.dumps(result))
        for path in self.logs.iterdir():
            path.unlink()  # A leaked reader prevents deletion on Windows.


class PackagingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.zeek = self.root / "Zeek"
        names = (
            "zeek.exe", "COPYING", "COPYING-3rdparty", "scripts/base/init-default.zeek",
            "scripts/base/misc/installation.zeek", "scripts/base/bif/__load__.zeek",
            "scripts/base/bif/plugins/__load__.zeek", "scripts/builtin-plugins/__load__.zeek",
            "scripts/base/empty/__load__.zeek", "scripts/example.fp", "scripts/example.sig",
            "licenses/auxil-broker-COPYING", "licenses/auxil-spicy-LICENSE",
            *(f"licenses/vcpkg-{name}.txt" for name in ("c-ares", "libpcap", "openssl", "pcre", "zlib")),
        )
        self.inventory = {name: write(self.zeek / name, b"" if "/empty/" in name else name.encode())
                          for name in names}

    def test_archive_contains_only_runtime_files_and_matching_checksums(self):
        for item in ("private.log", "scripts/out.pcap", "plugins/library.dll", "outside.zeek", "licenses/note.log"):
            write(self.zeek / item, b"private")
        files = windows.packet_lab(self.zeek, self.root)
        prefix = "Packet Lab/Zeek/"
        with ZipFile(windows._archive(self.root, "packet.zip", files)) as archive:
            expected = {prefix + name for name in self.inventory}
            expected.update(("Set up Packet Lab.cmd", "Packet Lab/wireshark.py", prefix + "files.json", "LICENSE"))
            expected.update("Packet Lab/Notices/" + path.name
                            for path in (windows.WINDOWS / "notices").glob("*.txt"))
            self.assertEqual(set(archive.namelist()), expected)
            self.assertEqual(json.loads(archive.read(prefix + "files.json")), self.inventory)
            for name, digest in self.inventory.items():
                self.assertEqual(hashlib.sha256(archive.read(prefix + name)).hexdigest(), digest)

    def test_empty_executable_and_redirected_root_cannot_be_archived(self):
        write(self.zeek / "zeek.exe", b"")
        with self.assertRaises(ValueError):
            windows._archive(self.root, "packet.zip", windows.packet_lab(self.zeek, self.root))
        self.assertFalse((self.root / "packet.zip").exists())
        junction = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        with patch.object(Path, "lstat", return_value=junction), self.assertRaises(ValueError):
            windows.packet_lab(self.zeek, self.root)

    def test_reject_missing_or_linked_runtime(self):
        os.link(self.zeek / "zeek.exe", self.root / "outside")
        with self.assertRaises(ValueError):
            windows.packet_lab(self.zeek, self.root)
        (self.zeek / "zeek.exe").unlink()
        with self.assertRaises(ValueError):
            windows.packet_lab(self.zeek, self.root)

    def test_existing_wireshark_installation_is_left_alone(self):
        marker = self.root / "Wireshark/existing.dll"
        write(marker)
        with patch.object(wireshark.sysconfig, "get_platform", return_value="win-amd64"), \
                patch.object(wireshark, "urlopen", side_effect=AssertionError), \
                self.assertRaises(FileExistsError):
            wireshark.stage(self.root)
        self.assertEqual(marker.read_bytes(), b"fixture")

    def test_bad_download_never_starts_an_extractor_or_publishes_a_partial_install(self):
        with patch.object(wireshark.sysconfig, "get_platform", return_value="win-arm64"), \
                patch.object(wireshark, "urlopen", return_value=BytesIO(b"incorrect digest")), \
                patch.object(wireshark.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "digest"):
                wireshark.stage(self.root)
            run.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [self.zeek])


if __name__ == "__main__":
    unittest.main()
