"""The optional debugger build must stay separate from the normal companion."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import precision


class PrecisionBuildTest(unittest.TestCase):
    def test_opt_in_build_preserves_identity_and_only_adds_expected_permissions(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            base = precision.BASE
            original = json.loads((base / "manifest.json").read_bytes())
            self.assertEqual(set(original["permissions"]), {"nativeMessaging", "webRequest"})
            self.assertNotIn("chrome.debugger", (base / "worker.js").read_text())
            built = precision.build(root)
            manifest = json.loads((built / "manifest.json").read_bytes())
            self.assertEqual(set(manifest["permissions"]), set(original["permissions"]) | {"debugger", "storage"})
            for key in ("key", "content_security_policy", "host_permissions", "action", "background"):
                self.assertEqual(manifest[key], original[key])
            self.assertEqual(manifest["incognito"], "not_allowed")
            self.assertNotIn("content_scripts", manifest)
            self.assertNotIn("externally_connectable", manifest)
            self.assertIn("importScripts('meter.js', 'relay.js')", (built / "worker.js").read_text())
            self.assertTrue((built / "meter.js").is_file())
            self.assertTrue((built / "relay.js").is_file())
            html = (built / "status.html").read_text()
            self.assertEqual(html.count('id="showMeter"'), 1)
            self.assertIn('src="panel.js"', html)
            files = {p.name: p.read_bytes() for p in built.iterdir()}
            self.assertEqual({p.name: p.read_bytes() for p in precision.build(root).iterdir()}, files)
            self.assertEqual(json.loads((base / "manifest.json").read_bytes()), original)

    def test_build_does_not_replace_an_unrelated_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / "Sillage Precision"
            target.mkdir()
            file = target / "unrelated"
            file.write_text("keep")
            with self.assertRaises(ValueError):
                precision.build(root)
            self.assertEqual(file.read_text(), "keep")
