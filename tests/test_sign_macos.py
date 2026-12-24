"""Exercise the release gates without touching a keychain or contacting Apple."""

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import sign_macos as mac

VALUES = {
    "APPLE_TEAM_ID": "AB12345XYZ",
    "APPLE_DEVELOPER_ID_P12_BASE64": "aWRlbnRpdHk=",
    "APPLE_DEVELOPER_ID_PASSWORD": 'test \\ "passphrase"',
    "APPLE_API_KEY_BASE64": "a2V5",
    "APPLE_API_KEY_ID": "CD12345XYZ",
    "APPLE_API_ISSUER_ID": "12345678-1234-1234-1234-123456789abc",
}
FINGERPRINT = "A" * 40
IDENTITY = f'  1) {FINGERPRINT} "Developer ID Application: Example (AB12345XYZ)"'


class MacSigningTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.archive = self.root / "ci.zip"
        self.output = self.root / "signed.zip"
        runner = patch.object(subprocess, "run", side_effect=self.command)
        self.commands = runner.start()
        self.addCleanup(runner.stop)
        self.identity = IDENTITY
        self.status = "Accepted"
        self.gatekeeper = 0
        self.private_files = []

    def command(self, args, **kwargs):
        self.assertNotIn(VALUES["APPLE_DEVELOPER_ID_PASSWORD"], str(args))
        result = subprocess.CompletedProcess(args, 0, stdout="", stderr="")
        if args[0] == "/usr/bin/security":
            self.assertEqual(args[1:], ("-i",))
            tokens = shlex.split(kwargs["input"])
            if tokens[0] == "import":
                self.assertEqual(tokens[tokens.index("-P") + 1], VALUES["APPLE_DEVELOPER_ID_PASSWORD"])
                self.assertEqual(Path(tokens[1]).read_bytes(), b"identity")
                self.private_files.append(Path(tokens[1]))
            if tokens[0] == "find-identity":
                result.stdout = self.identity
        elif args[1] == "--force":
            self.assertEqual(args[args.index("--sign") + 1], FINGERPRINT)
            self.assertIn("--timestamp", args)
            self.assertIn("runtime", args)
        elif args[1] == "-d":
            result.stderr = "CodeDirectory flags=0x10000(runtime)\nTimestamp=sample\n"
        elif args[1] == "notarytool":
            key = args[args.index("--key") + 1]
            self.assertEqual(key.read_bytes(), b"key")
            self.private_files.append(key)
            self.assertIn("--wait", args)
            result.stdout = json.dumps({"id": VALUES["APPLE_API_ISSUER_ID"], "status": self.status})
        elif args[1] == "-c":
            args[-1].write_bytes(b"archive")
        elif args[1] == "-x":
            shutil.copytree(args[-1].parent / "payload", args[-1])
        elif args[1] == "--assess":
            result.returncode = self.gatekeeper
        return result

    def test_unexpected_archive_members_are_never_extracted(self):
        with ZipFile(self.archive, "w") as package:
            package.writestr("../escape", b"unexpected")
        with self.assertRaisesRegex(ValueError, "archive contents"):
            mac.unpack(self.archive, self.root / "payload")
        self.assertFalse((self.root / "escape").exists())
        self.commands.assert_not_called()

    def test_tampered_extension_and_symlink_rejected_before_signing(self):
        def minimal(folder):
            folder.mkdir()
            (folder / "manifest.json").write_bytes(b"original")

        for mode in (0o100644, 0o120644):
            with ZipFile(self.archive, "w") as package:
                for name in ("Info.plist", "MacOS/Sillage", "MacOS/SillageEvents", "_CodeSignature/CodeResources",
                             "Resources/manifest.json", "Resources/Sillage.icns"):
                    info = ZipInfo("Sillage.app/Contents/" + name)
                    info.external_attr = (0o100755 if name.startswith("MacOS/") else 0o100644) << 16
                    data = (mac.bundle.ROOT / "Sillage.icns").read_bytes() if name.endswith(".icns") else b"original"
                    package.writestr(info, data)
                info = ZipInfo("Sillage Precision/manifest.json")
                info.external_attr = mode << 16
                package.writestr(info, b"altered")
            with patch.object(mac.bundle, "stage_macos", minimal), patch.object(
                    mac.precision, "build", lambda path: minimal(path / "Sillage Precision")):
                with self.assertRaisesRegex(ValueError, "Sillage Precision"):
                    mac.unpack(self.archive, self.root / str(mode))
        self.commands.assert_not_called()

    def test_wrong_team_or_certificate_class_deletes_keychain_before_exit(self):
        for wrong in ("Other (AB12345XYZ)", "Developer ID Application: Example (ZZ12345XYZ)"):
            self.identity = f'  1) {FINGERPRINT} "{wrong}"'
            with self.assertRaisesRegex(ValueError, "Developer ID Application"):
                mac.sign(self.root / "app", VALUES)
            self.assertIn("delete-keychain", self.commands.call_args.kwargs["input"])
        self.assertTrue(all(not p.parent.exists() for p in self.private_files))

    def test_rejects_missing_timestamp_or_runtime_on_second_slice(self):
        for bad in (["Timestamp=sample"], ["flags=0x10000(runtime)", "Signed Time=sample"]):
            with patch.object(mac, "signature", side_effect=[["flags=0x10000", "Timestamp=sample"], bad]):
                with self.assertRaisesRegex(ValueError, "x86_64"):
                    mac.verify_signer(self.root / "app", VALUES["APPLE_TEAM_ID"], FINGERPRINT)

    def test_signs_and_verifies_the_nested_helper_before_the_app(self):
        app = self.root / "Sillage.app"
        mac.sign(app, VALUES)
        mac.verify_signer(app, VALUES["APPLE_TEAM_ID"], FINGERPRINT)
        calls = [call.args[0] for call in self.commands.call_args_list if call.args[0][0] == "/usr/bin/codesign"]
        for step in ("--force", "--verify"):
            self.assertEqual([args[-1] for args in calls if args[1] == step], [app / mac.EVENTS, app])
        identifiers = [args[args.index("--identifier") + 1] for args in calls if args[1] == "--force"]
        self.assertEqual(identifiers, [mac.EVENTS_IDENTIFIER, mac.IDENTIFIER])

    def test_security_rejects_multiline_input_and_redacts_errors(self):
        with self.assertRaises(ValueError):
            mac.security("import", "-P", "password\ndelete-keychain")
        self.commands.assert_not_called()
        self.commands.side_effect = None
        self.commands.return_value = subprocess.CompletedProcess([], 1, stderr="secret", stdout="secret")
        with self.assertRaisesRegex(ValueError, "^security import failed$"):
            mac.security("import", "-P", "secret")

    def test_missing_secret_and_existing_output_stop_before_signing(self):
        with patch.dict(os.environ, dict(VALUES, APPLE_API_KEY_BASE64="")):
            with self.assertRaisesRegex(ValueError, "Missing APPLE_API_KEY_BASE64"):
                mac.process(self.archive, self.output)
        self.output.write_bytes(b"previous release")
        with self.assertRaisesRegex(ValueError, "new output"):
            mac.process(self.archive, self.output)
        self.assertEqual(self.output.read_bytes(), b"previous release")
        self.commands.assert_not_called()

    @staticmethod
    def unpack_stub(archive, payload):
        (payload / "Sillage Precision").mkdir(parents=True)
        (payload / "Sillage Precision/manifest.json").write_bytes(b"original")
        (payload / "Sillage.app").mkdir()
        return payload / "Sillage.app"

    def test_check_only_needs_no_credentials_or_security_commands(self):
        with patch.object(mac, "unpack", self.unpack_stub), patch.object(mac.macos, "verify"), \
                patch.object(mac, "credentials", side_effect=AssertionError):
            mac.process(self.archive)
        self.assertEqual([call.args[0][0] for call in self.commands.call_args_list], ["/usr/bin/ditto"] * 2)

    def test_release_requires_acceptance_staple_and_gatekeeper(self):
        for self.status, self.gatekeeper in (("Invalid", 0), ("Accepted", 1), ("Accepted", 0)):
            with patch.object(mac, "unpack", self.unpack_stub), patch.object(mac.macos, "verify"), \
                    patch.dict(os.environ, VALUES), patch("builtins.print"):
                if self.status == "Invalid" or self.gatekeeper:
                    with self.assertRaises(ValueError):
                        mac.process(self.archive, self.output)
                    self.assertFalse(self.output.exists())
                else:
                    mac.process(self.archive, self.output)
                    self.assertEqual(self.output.read_bytes(), b"archive")
                self.assertFalse(set(mac.SETTINGS) & os.environ.keys())
            self.assertTrue(all(not p.parent.exists() for p in self.private_files))
            actions = [call.args[0][2] for call in self.commands.call_args_list if call.args[0][1] == "stapler"]
            self.assertEqual(actions, [] if self.status == "Invalid" else ["staple", "validate"])
            self.commands.reset_mock()
