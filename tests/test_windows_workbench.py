"""The desktop must be ready before the engine opens a database or a trace."""

from contextlib import nullcontext
from io import StringIO
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import windows_workbench as launcher
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import windows


class StartupTests(unittest.TestCase):
    def test_temporary_desktop_waits_for_webview_handles(self):
        for code in (5, 32, 145):
            busy = PermissionError()
            busy.winerror = code
            remove = launcher.shutil.rmtree
            with self.subTest(code=code), patch.object(launcher.time, "sleep") as sleep:
                def delayed(path):
                    if not sleep.called:
                        raise busy
                    remove(path)

                with patch.object(launcher.shutil, "rmtree", side_effect=delayed):
                    with launcher.verification_directory() as root:
                        (root / "loader.dll").touch()
                self.assertFalse(root.exists())
                sleep.assert_called_once_with(.25)

    def test_cleanup_still_fails_on_persistent_or_unexpected_errors(self):
        for code, attempts in ((5, 60), (87, 1)):
            error = OSError()
            error.winerror = code
            with self.subTest(code=code), patch.object(launcher.time, "sleep"):
                with patch.object(launcher.shutil, "rmtree", side_effect=error) as remove:
                    with self.assertRaises(OSError), launcher.verification_directory() as root:
                        self.addCleanup(root.rmdir)
                self.assertEqual(remove.call_count, attempts)

    def test_window_creation_alone_never_starts_collection(self):
        with patch.object(launcher.host, "exclusive_session", return_value=nullcontext()), \
             patch.object(launcher.engine, "main") as engine:
            for line in ("", "stop\n", '{"action":"resume"}\n'):
                launcher.run("fixture", StringIO(line), StringIO())
                engine.assert_not_called()
            replies = StringIO()
            requests = StringIO("start\n{}\n")
            launcher.run("fixture", requests, replies)
            engine.assert_called_once_with(launcher.host, "fixture", reader=requests, writer=replies)
            self.assertEqual(requests.read(), "{}\n")
            self.assertEqual(replies.getvalue(), '{"folder": "fixture"}\n')


class PackagingTests(unittest.TestCase):
    def test_embed_only_staged_files_and_separate_precision_permissions(self):
        def write(path, *_):
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(b"stub")

        def build(command, **kwargs):
            version = (windows.ROOT / "VERSION").read_text(encoding="ascii").strip()
            self.assertIn("-p:AssemblyTitle=" + windows.desktop_title(version), command)
            self.assertIn("-p:Version=" + version, command)
            write(Path(command[command.index("-o") + 1]) / "Sillage.exe")

        def runtime(stage, files, *args):
            files["runtime/python.exe"] = stage / "runtime" / "python.exe"
            write(files["runtime/python.exe"])
            write(stage / "history.sqlite")

        def sdk(stage):
            for name in windows.LIBRARIES.values():
                write(stage / name)

        with tempfile.TemporaryDirectory() as folder, \
                patch.object(windows.browser, "_compile", write), \
                patch.object(windows.sysconfig, "get_platform", return_value="win-amd64"), \
                patch.object(windows, "runtime", runtime), patch.object(windows, "sdk", sdk), \
                patch.object(windows.subprocess, "run", build):
            with ZipFile(windows.build(Path(folder))) as archive:
                names = archive.namelist()
                self.assertEqual(names, sorted(set(names)))
                for name in ("runtime/python.exe", "Sillage.exe", "SiteInspector.exe", "sillage.com",
                             "scope/alert_tools.py", "scope/investigator.py", "scope/local_model.py",
                             "scope/sillage_mcp.py", "scope/agent_ipc.py", "scope/agent_access.py",
                             "scope/agent_views.py", "scope/agent_tools.py",
                             "scope/windows_workbench.py", "scope/platforms/windows/udp_etw.py",
                             "scope/Network-demo.pcapng", "scope/platforms/windows/lab.py",
                             "scope/platforms/windows/sandbox.py", "scope/platforms/windows/worker.py",
                             "scope/platforms/windows/packet.py", "scope/platforms/windows/protocols.py"):
                    self.assertIn(name, names)
                self.assertNotIn("scope/platforms/windows/view.py", names)
                self.assertFalse(any(name.endswith((".sqlite", ".log", ".cs", ".swift")) for name in names))
                self.assertNotIn(b'"debugger"', archive.read("scope/BraveSource/manifest.json"))
                self.assertIn(b'"debugger"', archive.read("Sillage Precision/manifest.json"))
                self.assertEqual(archive.read("scope/index.html"), (windows.SCOPE / "index.html").read_bytes())


if __name__ == "__main__":
    unittest.main()
