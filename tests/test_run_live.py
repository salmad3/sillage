"""Record a real process tree through the packaged command line tool.

Set SILLAGE_CLI to the launcher in a built app. Windows needs an administrator.
Records go to a temporary folder and every transfer stays on this computer.
"""

import json
import os
from pathlib import Path
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

LAUNCHER = os.getenv("SILLAGE_CLI", "")
CHILDREN, BYTES = 40, 50_000
# Every client exits at once. Half belong to a middle process that exits first,
# so their parent is gone by the time they connect.
_CLIENT = """
import socket, sys, time
time.sleep(float(sys.argv[2]))
with socket.create_connection(("127.0.0.1", int(sys.argv[1]))) as peer:
    left = int(sys.argv[3])
    while left:
        left -= len(peer.recv(min(left, 65536)))
"""
_COMMAND = """
import subprocess, sys, time
client, port, size, mode = sys.argv[1:]
python = [sys.executable, "-IB"]
if mode == "orphans":
    for _ in range(20):
        subprocess.Popen([*python, client, port, "0.7", size])
    sys.exit()
subprocess.run([*python, __file__, client, port, size, "orphans"])
for _ in range(20):
    subprocess.run([*python, client, port, "0", size])
time.sleep(2)
sys.exit(6)
"""


@unittest.skipUnless(LAUNCHER, "Set SILLAGE_CLI to the packaged launcher")
class LiveRunTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.environment = dict(os.environ, HOME=folder.name, LOCALAPPDATA=folder.name)

    def cli(self, *arguments, status=0):
        done = subprocess.run([LAUNCHER, *arguments], env=self.environment, capture_output=True, timeout=90)
        output, errors = done.stdout.decode(), done.stderr.decode()
        self.assertEqual(done.returncode, status, output + errors)
        return output, errors

    def test_every_descendant_is_recorded_with_its_bytes(self):
        def serve():
            while True:
                try:
                    peer, _ = server.accept()
                except OSError:
                    return
                with peer:
                    peer.sendall(b"b" * BYTES)
                    peer.recv(1)

        script = self.folder / "command.py"
        script.write_text(_COMMAND)
        client = self.folder / "client.py"
        client.write_text(_CLIENT)
        with socket.create_server(("127.0.0.1", 0), backlog=64) as server:
            port = server.getsockname()[1]
            for _ in range(4):
                threading.Thread(target=serve, daemon=True).start()
            _, errors = self.cli("run", "--name", "tree", "--", sys.executable, "-IB", str(script),
                                 str(client), str(port), str(BYTES), "direct", status=6)
        self.assertIn("This computer", errors)
        report = json.loads(self.cli("show", "last", "--json")[0])
        run = report["run"]
        self.assertEqual((run["status"], run["exit"], run["name"]), ("finished", 6, "tree"))
        self.assertFalse(run["coverage"]["lost"])
        rows = [row for row in report["rows"] if row["scope"] == "Loopback"]
        spans = [span for row in rows for span in row["spans"]]
        self.assertEqual(len(spans), CHILDREN)
        self.assertEqual({span[2] for span in spans}, {BYTES})
        # The direct clients have one program above them. The orphans have two.
        self.assertEqual(sorted(text.count("›") for row in rows for text in row["processes"]), [1, 2])
        self.assertEqual(json.loads(self.cli("list", "--json")[0])[0]["id"], run["id"])

    def listen(self, kind=socket.SOCK_STREAM):
        server = socket.socket(socket.AF_INET, kind)
        self.addCleanup(server.close)
        server.bind(("127.0.0.1", 0))
        if kind == socket.SOCK_STREAM:
            server.listen(16)
        return server.getsockname()[1]

    def last(self):
        return json.loads(self.cli("show", "last", "--json")[0])

    def test_arguments_and_crash_status_pass_through(self):
        awkward = ["", "two words", "a&b", "50%", "%PATH%", "^x", "(y)|<z>", 'say "hi"', "trail\\", "--", "-q", "\u00e9"]
        output, _ = self.cli("run", "-q", "--", sys.executable, "-X", "utf8", "-IBc",
                             "import sys; print(ascii(sys.argv[1:]))", *awkward)
        self.assertEqual(output.strip(), ascii(awkward))
        if os.name == "nt":
            crash, status = "import sys; sys.exit(-1073741819)", 0xC0000005
        else:
            crash, status = "import os; os.kill(os.getpid(), 15)", -signal.SIGTERM
        self.cli("run", "-q", "--", sys.executable, "-IBc", crash, status=status)
        self.assertEqual(self.last()["run"]["exit"], status if status > 0 else 143)

    def test_a_program_left_running_is_reported(self):
        code = ("import subprocess, sys; subprocess.Popen([sys.executable, '-IBc', 'import time; time.sleep(20)'], "
                "stdin=-3, stdout=-3, stderr=-3)")
        _, errors = self.cli("run", "--", sys.executable, "-IBc", code)
        self.assertIn("1 program it started kept running", errors)
        self.assertEqual(self.last()["run"]["coverage"]["surviving"], 1)

    @unittest.skipIf(os.name == "nt", "POSIX shell")
    def test_only_the_command_is_recorded_even_if_its_shell_exits_first(self):
        port, other = self.listen(), self.listen()
        client, ready = self.folder / "client.py", self.folder / "ready"
        client.write_text("import socket, sys, time\n"
                          "if sys.argv[2] == 'wait':\n    sys.stdin.readline()\n"
                          "else:\n    print('ready', flush=True)\n    time.sleep(0.1)\n"
                          "socket.create_connection(('127.0.0.1', int(sys.argv[1]))).close()\n")
        connect = shlex.join([sys.executable, "-IB", str(client)])
        ready = shlex.quote(str(ready))
        # The next command in the pipeline shares Sillage's process group and
        # connects during the run. The recorded shell exits once its own client
        # has started, just before that client connects.
        command = (f"echo go\nsleep 0.5\n{connect} {port} now > {ready} &\n"
                   f"until [ -s {ready} ]; do sleep 0.02; done")
        script = f"{shlex.quote(str(LAUNCHER))} run -q -- sh -c \"$0\" | {connect} {other} wait"
        subprocess.run(["bash", "-c", "set -m; " + script, command], env=self.environment, check=True, timeout=30)
        report = self.last()
        self.assertEqual([row["connections"] for row in report["rows"]], [1])
        # macOS runs /bin/sh as bash.
        self.assertIn(report["rows"][0]["processes"][0].split(" › ")[0], ("sh", "bash"))

    def test_a_connection_just_before_the_exit_is_recorded(self):
        connect = [sys.executable, "-IBc", "import os, socket, sys\n"
                   "socket.create_connection(('127.0.0.1', int(sys.argv[1]))).close()\nos._exit(0)"]
        scan = connect if os.name == "nt" else ["/usr/bin/nc", "-z", "127.0.0.1"]
        for command in [connect, scan] * 3:
            self.cli("run", "-q", "--", *command, str(self.listen()))
            report = self.last()
            self.assertEqual([row["connections"] for row in report["rows"]], [1])
            coverage = report["run"]["coverage"]
            self.assertEqual((coverage["unknown"], coverage["lost"]), (0, False))

    @unittest.skipIf(os.name == "nt", "UDP is not recorded on Windows")
    def test_datagrams_without_a_fixed_destination_are_counted(self):
        port = self.listen(socket.SOCK_DGRAM)
        self.cli("run", "-q", "--", sys.executable, "-IBc", "import socket, time; "
                 "peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
                 f"peer.sendto(b'x' * 100, ('127.0.0.1', {port})); time.sleep(0.5)")
        self.assertEqual(self.last()["run"]["coverage"]["unaddressed"], 1)

    @unittest.skipUnless(os.name == "nt", "Windows trace sessions")
    def test_killed_runs_leave_no_trace_session_behind(self):
        for attempt in range(4):
            with self.subTest(attempt):
                self.kill_and_run_again()

    def kill_and_run_again(self):
        def sessions():
            for _ in range(20):
                listed = subprocess.run(["logman", "query", "-ets"], capture_output=True, text=True)
                if not listed.returncode:
                    break
                time.sleep(0.2)  # logman fails if any session ends while it reads the list.
            self.assertEqual(listed.returncode, 0, listed.stdout + listed.stderr)
            return {word for word in listed.stdout.split() if word.startswith("Sillage-TCP-")}

        before = sessions()
        run = subprocess.Popen([LAUNCHER, "run", "-q", "--", sys.executable, "-IBc", "import time; time.sleep(60)"],
                               env=self.environment)
        deadline = time.monotonic() + 20
        while not sessions() - before and time.monotonic() < deadline:
            time.sleep(0.2)
        abandoned = sessions() - before
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(run.pid)], check=True, capture_output=True)
        run.wait(20)
        self.assertEqual(len(abandoned & sessions()), 1)
        self.cli("run", "-q", "--", sys.executable, "-IBc", "pass")
        self.assertEqual(abandoned & sessions(), set())

    def test_nothing_is_recorded_for_a_quiet_command(self):
        output, _ = self.cli("run", "-q", "--", sys.executable, "-IBc", "print('hello')")
        self.assertEqual(output.strip(), "hello")
        report = json.loads(self.cli("show", "last", "--json")[0])
        self.assertEqual((report["rows"], report["run"]["exit"]), ([], 0))


if __name__ == "__main__":
    unittest.main()
