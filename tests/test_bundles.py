"""Check the contents of each target using only the source checkout."""

import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import bundle, doctor


class BundleTests(unittest.TestCase):
    def test_desktop_build_labels_leave_the_numeric_version_intact(self):
        self.assertEqual(bundle.desktop_title("1.0.0-beta.1"), "Sillage 1.0.0 Beta 1")
        self.assertEqual(bundle.desktop_title("1.0.0"), "Sillage")
        self.assertEqual(bundle.numeric_version("1.0.0-beta.1"), "1.0.0")
        for value in ("1.0.0-beta", "1.0.0-beta.0", "1.0.0-beta.01", "1.0.0-beta.1\ninvalid", "1.0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                bundle.desktop_title(value)

    def test_desktop_resources_include_only_the_standard_companion(self):
        with tempfile.TemporaryDirectory() as root:
            target = Path(root) / "Resources"
            bundle.stage_macos(target)
            self.assertEqual((target / "graph.js").read_bytes(),
                             (bundle.ROOT / "qa/closing/graph.js").read_bytes())
            self.assertNotIn(b"window.watchGraph", (target / "index.html").read_bytes())
            self.assertEqual(set(doctor.FILES), set(bundle.SITE_INSPECTOR))
            files = {p.name for p in (target / "BraveSource").iterdir()}
            self.assertEqual(files, set(bundle.SITE_INSPECTOR))
            self.assertEqual({p.name for p in (target / "platforms").iterdir()},
                             {"__init__.py", "macos.py", "macos_browser.py", "macos_events.py", "macos_route.py", "macos_runs.py"})
            for name in bundle.EXECUTABLE:
                self.assertTrue(os.access(target / name, os.X_OK))
            self.assertEqual((target / "VERSION").read_bytes(), (bundle.ROOT / "VERSION").read_bytes())
            for name in ("alert_tools.py", "investigator.py", "local_model.py", "sillage_mcp.py",
                         "alert_snapshots.py", "alert_minute.py", "snapshot_evidence.py",
                         "transfer_owner.py", "transfer_service.py", "transfer_baseline.py",
                         "agent_ipc.py", "agent_tools.py", "agent_views.py", "agent_access.py"):
                self.assertEqual((target / name).read_bytes(), (bundle.SCOPE / name).read_bytes())
            self.assertFalse((target / "Precision").exists())
            with self.assertRaises(FileExistsError):
                bundle.stage_macos(target)

    def test_both_desktop_shells_accept_the_requests_from_runs_and_the_map(self):
        wanted = {found for name in ("runs", "pathmap", "check", "provider", "agent") for found in
                  re.findall(r"request\('(\w+)'", (bundle.ROOT / f"web/{name}.js").read_text(encoding="utf-8"))}
        wanted -= {"copy"}  # Each shell copies text itself.
        self.assertEqual(wanted, {"runs", "run", "removeRun", "map", "check", "provider", "agentAccess"})
        wanted.add("alertSnapshots")
        for path, start in (("scope/Sillage.swift", "let allowed = ["),
                            ("packages/windows/Workbench.cs", "Actions = new HashSet<string> {")):
            text = (bundle.ROOT / path).read_text(encoding="utf-8").split(start, 1)[1]
            self.assertLessEqual(wanted, set(re.findall(r'"(\w+)"', re.split(r"[\]}]", text, maxsplit=1)[0])))

    def test_both_desktop_shells_accept_the_same_answers_about_closing(self):
        page = (bundle.ROOT / "web/main.js").read_text(encoding="utf-8")
        offered = re.search(r"segments\('onClose', \{ (\w+): '[^']+', (\w+): '[^']+' \}", page).groups()
        swift = (bundle.ROOT / "scope/Preferences.swift").read_text(encoding="utf-8")
        windows = (bundle.ROOT / "packages/windows/Workbench.cs").read_text(encoding="utf-8")
        cases = re.search(r"enum OnClose: String \{\s+case (\w+), (\w+)", swift).groups()
        modes = re.search(r'CloseModes = \{ "(\w+)", "(\w+)" \}', windows).groups()
        self.assertEqual(offered, cases)
        self.assertEqual(offered, modes)

    def test_protection_requests_use_the_native_picker_on_both_desktops(self):
        swift = (bundle.ROOT / "scope/Sillage.swift").read_text(encoding="utf-8")
        windows = (bundle.ROOT / "packages/windows/Workbench.cs").read_text(encoding="utf-8")
        allowed = swift.split("let allowed = [", 1)[1].split("]", 1)[0]
        actions = windows.split("Actions = new HashSet<string> {", 1)[1].split("}", 1)[0]
        for name in ("scanStatus", "cancelScan"):
            for table in (allowed, actions):
                self.assertIn(f'"{name}"', table)
        # A file path can only come from the native dialog. The page cannot
        # submit a request directly to the engine, even in a packaged build.
        self.assertNotIn('"pickScan"', allowed)
        self.assertNotIn('"pickScan"', actions)
        # View menu tags are indices into the page list.
        menu = swift.split("let pages = [", 1)[1].split("]", 1)[0]
        page = (bundle.ROOT / "web/main.js").read_text(encoding="utf-8")
        pages = page.split("const pages = {", 1)[1].split("}", 1)[0]
        labels = re.findall(r"\w+: \['([^']+)'", pages)
        self.assertIn("File check", labels)
        self.assertEqual(re.findall(r'"([^"]+)"', menu), labels)

    def test_live_package_runs_without_the_workbench_or_private_history(self):
        with tempfile.TemporaryDirectory() as root:
            first = bundle.windows(Path(root) / "one")
            second = bundle.windows(Path(root) / "two")
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with ZipFile(first) as archive:
                self.assertEqual(set(archive.namelist()), {
                    "LICENSE", "README.md", "sillage.py", "platforms/__init__.py",
                    "platforms/windows/__init__.py", "platforms/windows/tcp.py",
                    "platforms/windows/process.py", "platforms/windows/estats.py",
                    "platforms/windows/monitor.py", "platforms/windows/view.py",
                })
                self.assertEqual(archive.read("sillage.py"), (bundle.SCOPE / "windows_live.py").read_bytes())

    def test_windows_archive_is_repeatable_and_excludes_native_desktop_files(self):
        with tempfile.TemporaryDirectory() as root:
            first = bundle.windows_dev(Path(root) / "one")
            second = bundle.windows_dev(Path(root) / "two")
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with ZipFile(first) as archive:
                names = archive.namelist()
                self.assertEqual(names, sorted(set(names)))
                self.assertIn("scope/platforms/windows/tcp.py", names)
                for module in ("storage", "sandbox", "clamav"):
                    path = f"platforms/windows/{module}.py"
                    self.assertEqual(archive.read("scope/" + path), (bundle.SCOPE / path).read_bytes())
                self.assertIn("scope/platforms/replay.py", names)
                for name in ("alert_snapshots.py", "alert_minute.py", "snapshot_evidence.py", "transfer_owner.py", "transfer_service.py", "transfer_baseline.py"):
                    self.assertIn("scope/" + name, names)
                self.assertNotIn("scope/sillage_mcp.py", names)
                for name in bundle.SHARED:
                    self.assertEqual(archive.read("scope/" + name), (bundle.SCOPE / name).read_bytes())
                for name in bundle.MACOS:
                    self.assertNotIn("scope/" + name, names)
                self.assertFalse(any(name.endswith((".sqlite", ".sock", ".pyc", ".swift", ".pcapng"))
                                     or "Precision/" in name for name in names))
