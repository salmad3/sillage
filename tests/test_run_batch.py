"""Arguments for Windows batch files, where cmd.exe reads its own syntax."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import run_batch

AWKWARD = ["plain", "", "two words", "a&b", "https://h.example/?a=1&b=2", "50%", "%PATH%", "^caret", "(x)|<y>",
           "!bang!", "semi;colon,comma=equals", "trail\\", "sp ace\\", "\u00e9"]


class BatchTests(unittest.TestCase):
    def test_quoting(self):
        with patch.dict(os.environ, SystemRoot=r"C:\Windows"):
            line = run_batch.command_line(r"C:\Program Files\npm.cmd", ["run", "a&b", 'say "hi"', "50%", ""])
        self.assertTrue(line.endswith(
            r'''cmd.exe" /e:ON /v:OFF /d /s /c ""C:\Program Files\npm.cmd" run "a&b" "say ""hi""" "50%%cd:~,%" """'''))

    def test_what_cannot_be_passed_is_refused(self):
        for path, argument in (("a.cmd", "two\nlines"), ("a.cmd", "nul\0"), ('a".cmd', "x")):
            with self.subTest(argument), self.assertRaises(ValueError):
                run_batch.command_line(path, [argument])

    def test_only_batch_files_need_it(self):
        self.assertEqual([run_batch.is_script(name) for name in ("npm.CMD", "a.bat", "node.exe", "cmd")],
                         [True, True, False, False])

    @unittest.skipUnless(os.name == "nt", "cmd.exe")
    def test_arguments_arrive_as_given(self):
        with tempfile.TemporaryDirectory(prefix="with space ") as folder:
            show = Path(folder) / "show.py"
            show.write_text("import sys; print(ascii(sys.argv[1:]))")
            script = Path(folder) / "show me.cmd"
            script.write_text(f'@"{sys.executable}" -X utf8 -IB "%~dp0show.py" %*\n')
            done = subprocess.run(run_batch.command_line(str(script), AWKWARD), capture_output=True, text=True)
        self.assertEqual(done.stdout.strip(), ascii(AWKWARD), done.stderr)


if __name__ == "__main__":
    unittest.main()
