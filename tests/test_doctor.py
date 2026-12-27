"""Local synthetic installation tests. No user installation or browser is accessed."""

import base64
from contextlib import redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import plistlib
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import doctor


class DoctorTests(unittest.TestCase):
    def setUp(self):
        # Darwin has a short Unix socket path limit.
        temp = tempfile.TemporaryDirectory(dir="/tmp", prefix="mst-")
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        # Derive a distinct ID from fixture bytes, independent of the real key.
        for mock in (
            patch.object(doctor, "EXT", "dogdjhfjdmkebmimendkabkakebmdich"),
            patch.object(Path, "home", return_value=self.home),
        ):
            mock.start()
            self.addCleanup(mock.stop)
        self.public = base64.b64encode(b"companion fixture public bytes").decode()
        self.manifest = {
            "manifest_version": 3, "version": "1.5.3", "key": self.public,
            "incognito": "not_allowed",
            "permissions": ["webRequest", "nativeMessaging"],
            "host_permissions": ["http://*/*", "https://*/*"],
            "background": {"service_worker": "worker.js"},
            "action": {"default_popup": "status.html"},
            "options_page": "status.html",
            "content_security_policy": {"extension_pages": doctor.POLICY},
        }
        self.registration = {
            "name": "local.macscope.brave", "type": "stdio",
            "description": "Sillage · Site Inspector",
            "path": str(self.home / "Applications/Sillage.app/Contents/Resources/brave_host"),
            "allowed_origins": ["chrome-extension://" + doctor.EXT + "/"],
        }
        self.receiver = self.home / doctor.DATA / "brave.sock"

    def put(self, name, data, mode=0o600):
        path = self.home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)

    def prepare(self, **updates):
        manifest = json.dumps(dict(self.manifest, **updates)).encode()
        for folder in (doctor.PREPARED, doctor.BUNDLED):
            for name in doctor.FILES:
                data = manifest if name == "manifest.json" else name.encode()
                self.put(folder / name, data)
        (self.home / doctor.DATA).chmod(0o700)
        (self.home / doctor.PREPARED).chmod(0o700)

    def register(self, **updates):
        data = json.dumps(dict(self.registration, **updates)).encode()
        self.put(doctor.REGISTRATION, data)

    def install(self, receiver=True):
        self.put(doctor.APP / "Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "local.macscope.desktop",
            "CFBundleShortVersionString": doctor.APP_VERSION.partition("-")[0],
            "SillageReleaseVersion": doctor.APP_VERSION,
            "CFBundleExecutable": "Sillage",
        }))
        self.put(doctor.APP / "MacOS/Sillage", b"fixture", 0o755)
        self.put(doctor.HELPER, b"fixture", 0o755)
        self.put(doctor.BROWSERS, b"fixture", 0o644)
        self.put(doctor.READER, b"fixture", 0o644)
        self.prepare()
        self.register()
        for directory in (doctor.APP.parent, doctor.REGISTRATION.parent):
            (self.home / directory).chmod(0o755)
        if receiver:
            # A deliberately stale socket. The tool can attest only to its presence.
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
                s.bind(str(self.receiver))
            self.receiver.chmod(0o600)

    def cli(self, *args):
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            code = doctor.main(list(args))
        text = output.getvalue() + errors.getvalue()
        for secret in (str(self.home), self.public, doctor.EXT, "PRIVATE_SENTINEL"):
            self.assertNotIn(secret, text)
        return code, text

    def result(self, expected=2):
        code, text = self.cli("--json")
        self.assertEqual(code, expected, text)
        r = json.loads(text)
        self.assertEqual(r["exitCode"], code)
        self.assertEqual(r["schema"], "macscope.doctor/v1")
        self.assertEqual(set(r["checks"]), set(doctor.LABELS))
        return r

    def test_absent_setup_is_incomplete_and_does_not_create_files(self):
        self.assertEqual(self.result(1)["status"], "incomplete")
        self.assertEqual(list(self.home.iterdir()), [])

    def test_true_for_presence_only_and_no_io_beyond_named_inputs(self):
        self.install()
        with (patch.object(socket, "socket", side_effect=AssertionError),
              patch.object(os, "listdir", side_effect=AssertionError),
              patch.object(os, "scandir", side_effect=AssertionError)):
            r = self.result(0)
            self.assertEqual(r["status"], "ok")
            self.assertEqual(set(r["checks"].values()), {"ok"})
            self.assertIn("verify_popup", r["actions"])
            self.assertEqual(self.result(0), r)
            code, text = self.cli()
            self.assertEqual(code, 0)
            self.assertIn("presence alone", text)

    def test_paused_receiver_missing(self):
        self.install(receiver=False)
        r = self.result(1)
        self.assertEqual(r["checks"]["receiver"], "missing")
        self.assertIn("check_monitoring", r["actions"])

    def test_socket_must_be_private_owned_and_have_the_right_type(self):
        self.install()
        with patch.object(os, "getuid", return_value=os.getuid() + 1):
            self.assertEqual(self.result()["checks"]["receiver"], "invalid")
        self.receiver.chmod(0o660)
        self.assertEqual(self.result()["checks"]["receiver"], "invalid")
        self.receiver.unlink()
        self.put(self.receiver, b"PRIVATE_SENTINEL")
        self.assertEqual(self.result()["checks"]["receiver"], "invalid")

    def test_full_bundle_comparison_including_non_code_assets(self):
        self.install()
        self.assertEqual(len(doctor.FILES), 12)
        for name in doctor.FILES:
            with self.subTest(name=name):
                f = self.home / doctor.PREPARED / name
                original = f.read_bytes()
                f.write_bytes(original + b"PRIVATE_SENTINEL")
                self.assertEqual(self.result()["checks"]["files"], "invalid")
                f.write_bytes(original)
        (self.home / doctor.BUNDLED / "regular.ttf").unlink()
        self.assertIn("install_app", self.result(1)["actions"])

    def test_exact_identity_version_and_manifest_policy_even_when_files_match(self):
        self.install()
        for key, update in [
            ("identity", {"key": "YQ=="}),
            ("identity", {"key": "PRIVATE_SENTINEL"}),
            ("companion", {"version": "1.1.0"}),
            ("companion", {"background": {"service_worker": "wrong.js"}}),
            ("permissions", {"incognito": "split"}),
            ("permissions", {"permissions": ["webRequest", "nativeMessaging", "cookies"]}),
            ("permissions", {"host_permissions": ["<all_urls>"]}),
            ("permissions", {"optional_permissions": ["tabs"]}),
            ("permissions", {"content_scripts": [{}]}),
            ("permissions", {"content_security_policy": {"extension_pages": "default-src *"}}),
        ]:
            with self.subTest(key=key, update=update):
                self.prepare(**update)
                r = self.result()
                self.assertEqual(r["checks"][key], "invalid")
                self.assertEqual(r["checks"]["files"], "ok")

    def test_registration_never_opens_browser_profile_root(self):
        self.install()
        original = os.open
        def restricted(path, flags, *args, **kwargs):
            if Path(path).name == "Chrome" and flags & os.O_DIRECTORY:
                raise PermissionError()
            return original(path, flags, *args, **kwargs)
        with patch.object(os, "open", restricted):
            self.assertTrue(doctor._registration(self.home))

    def test_registration_rejects_extra_origins_old_paths_and_duplicate_fields(self):
        self.install()
        for update in (
            {"path": "/PRIVATE_SENTINEL/Sillage.app/Contents/Resources/brave_host"},
            {"allowed_origins": self.registration["allowed_origins"] + ["PRIVATE_SENTINEL"]},
            {"type": "stream"},
            {"extra": "PRIVATE_SENTINEL"},
        ):
            self.register(**update)
            r = self.result()
            self.assertEqual(r["checks"]["registration"], "invalid")
            self.assertIn("review_registration", r["actions"])
        self.put(doctor.REGISTRATION, b'{"type":"stdio",' + json.dumps(self.registration).encode()[1:])
        self.assertEqual(self.result()["checks"]["registration"], "invalid")

    def test_unsafe_links_special_files_and_size_limit(self):
        self.install()
        path = self.home / doctor.PREPARED / "worker.js"
        target = self.home / doctor.BUNDLED / "worker.js"
        path.unlink()
        path.symlink_to(target)
        self.assertEqual(self.result()["checks"]["files"], "invalid")
        path.unlink()
        os.mkfifo(path, 0o600)
        self.assertEqual(self.result()["checks"]["files"], "invalid")
        path.unlink()
        self.put(path, b"x" * (1024 * 1024 + 1))
        self.assertEqual(self.result()["checks"]["files"], "invalid")
        parent = self.home / doctor.REGISTRATION.parent
        moved = parent.with_name("renamed")
        parent.rename(moved)
        parent.symlink_to(moved, target_is_directory=True)
        self.assertEqual(self.result()["checks"]["registration"], "invalid")

    def test_app_metadata_bad_plist_and_non_executable_helper(self):
        self.install()
        path = self.home / doctor.APP / "Info.plist"
        metadata = plistlib.loads(path.read_bytes())
        metadata["CFBundleShortVersionString"] = "PRIVATE_SENTINEL"
        path.write_bytes(plistlib.dumps(metadata))
        self.assertEqual(self.result()["checks"]["app"], "invalid")
        path.write_bytes(b"<?xml version='1.0'?><plist>PRIVATE_SENTINEL")
        (self.home / doctor.HELPER).chmod(0o644)
        r = self.result()
        self.assertEqual(r["checks"]["app"], "invalid")
        self.assertEqual(r["checks"]["helper"], "invalid")

    def test_unsafe_popup_reader_invalidates_helper(self):
        self.install()
        (self.home / doctor.READER).chmod(0o666)
        self.assertEqual(self.result()["checks"]["helper"], "invalid")

    def test_arguments_and_errors_never_echo_local_data(self):
        self.assertEqual(self.cli("--help")[0], 0)
        self.assertEqual(self.cli("--PRIVATE_SENTINEL")[0], 64)
        with patch.object(Path, "home", side_effect=RuntimeError("PRIVATE_SENTINEL")):
            code, text = self.cli("--json")
            self.assertEqual(code, 2)
            r = json.loads(text)
            self.assertIn("check_access", r["actions"])
            self.assertEqual(r["checks"], dict.fromkeys(doctor.LABELS, "unchecked"))


if __name__ == "__main__":
    unittest.main()
