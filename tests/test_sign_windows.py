"""Exercise the release archive boundary without signing credentials or native tools."""

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import sign_windows as signing


def image(machine=0x14c):
    data = bytearray(512)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 128)
    struct.pack_into("<4sH", data, 128, b"PE\0\0", machine)
    struct.pack_into("<H", data, 152, 0x10b if machine == 0x14c else 0x20b)
    return bytes(data)


class WindowsSigningTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.stage = Path(tmp.name) / "stage"
        self.source = Path(tmp.name) / "input.zip"
        self.output = Path(tmp.name) / "output.zip"
        self.files = {
            "Sillage.exe": image(), "SiteInspector.exe": image(), "sillage.com": image(),
            "runtime/python.exe": image(0xaa64), "scope/windows_workbench.py": b"workbench",
            "Packet Lab/Zeek/zeek.exe": image(0x8664),
            "Packet Lab/Zeek/scripts/example.zeek": b"example",
        }
        self.inventory = {
            name[len(signing.ZEEK):]: hashlib.sha256(data).hexdigest()
            for name, data in self.files.items() if name.startswith(signing.ZEEK)
        }
        self.files[signing.MANIFEST] = json.dumps(self.inventory, sort_keys=True).encode()
        self.write_archive()
        verifier = patch.object(signing, "verify")
        self.verify = verifier.start()
        self.addCleanup(verifier.stop)

    def write_archive(self):
        with ZipFile(self.source, "w") as archive:
            for name, data in sorted(self.files.items()):
                info = ZipInfo(name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                archive.writestr(info, data)

    def prepare(self):
        signing.prepare(self.source, self.stage, "arm64")
        self.assertEqual({p.name for p in self.stage.iterdir()}, {"Sillage.exe", "SiteInspector.exe", "sillage.com", "zeek.exe"})
        self.verify.assert_called_once_with(self.stage, unsigned=True)

    def change_headers(self):
        # Mimic only the expected layout changes. Native trust is checked separately on Windows.
        for path in self.stage.iterdir():
            data = bytearray(path.read_bytes())
            struct.pack_into("<I", data, 152 + 64, 42)
            table = 152 + (144 if path.name == "zeek.exe" else 128)
            struct.pack_into("<II", data, table, len(data), 8)
            path.write_bytes(data + b"fixture!")

    def repack(self, **kwargs):
        signing.repack(self.source, self.stage, "arm64", self.output, **kwargs)

    def test_only_tested_executables_and_the_zeek_digest_change(self):
        self.prepare()
        self.change_headers()
        self.repack()
        self.assertEqual(self.verify.call_count, 2)
        self.assertFalse(self.verify.call_args.kwargs["unsigned"])
        self.assertIsNone(self.verify.call_args.kwargs["runtime"])
        self.assertNotEqual(self.verify.call_args.args[0], self.stage)
        with ZipFile(self.output) as archive:
            self.assertEqual(archive.namelist(), sorted(self.files))
            for name, data in self.files.items():
                if name in signing.TARGETS:
                    data = (self.stage / Path(name).name).read_bytes()
                if name != signing.MANIFEST:
                    self.assertEqual(archive.read(name), data)
            zeek = archive.read("Packet Lab/Zeek/zeek.exe")
            self.inventory["zeek.exe"] = hashlib.sha256(zeek).hexdigest()
            self.assertEqual(json.loads(archive.read(signing.MANIFEST)), self.inventory)
        with self.assertRaises(FileExistsError):
            self.repack()

    def test_rehearsal_never_writes_a_release(self):
        self.prepare()

        def check_fixture(directory, *, unsigned, runtime):
            self.assertTrue(unsigned)
            self.assertNotIn(directory, runtime.parents)
            self.assertNotIn(self.stage, runtime.parents)
            self.assertEqual(runtime.read_bytes(), self.files["runtime/python.exe"])

        self.verify.side_effect = check_fixture
        self.repack(rehearsal=True)
        self.assertFalse(self.verify.call_args.kwargs["runtime"].exists())
        with self.assertRaisesRegex(ValueError, "Signature missing"):
            self.repack()
        self.assertFalse(self.output.exists())

    def test_refuses_wrong_edition_ambiguous_paths_and_modified_zeek(self):
        with self.assertRaises(ValueError):
            signing.prepare(self.source, self.stage, "x64")
        for name in ("sillage.exe", "../extra.exe", "Packet Lab/Zeek/scripts/example.zeek"):
            with self.subTest(name=name), patch.dict(self.files, {name: b"changed"}):
                self.write_archive()
                with self.assertRaises(ValueError):
                    signing.prepare(self.source, self.stage, "arm64")
                self.assertFalse(self.stage.exists())
        self.verify.assert_not_called()

    def test_refuses_unexpected_or_substituted_files(self):
        self.prepare()
        self.change_headers()
        extra = self.stage / "extra.exe"
        extra.write_bytes(image())
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.repack()
        extra.unlink()
        path = self.stage / "SiteInspector.exe"
        data = bytearray(path.read_bytes())
        data[450] ^= 1
        path.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "executable changed"):
            self.repack()
        self.assertFalse(self.output.exists())

    def test_verification_failure_blocks_release(self):
        self.prepare()
        self.change_headers()
        self.verify.side_effect = subprocess.CalledProcessError(1, "pwsh.exe")
        with self.assertRaises(subprocess.CalledProcessError):
            self.repack()
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
