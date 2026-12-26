"""Exercise the MCP transport with a disposable workbench and real local IPC."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

SCOPE = Path(__file__).resolve().parents[1] / "scope"
sys.path.insert(0, str(SCOPE))
import agent_ipc as ipc


class AgentTransportTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="Sillage IPC ")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        # Exceed macOS sockaddr_un.sun_path without hitting Windows MAX_PATH.
        self.base = self.root / ("local evidence" if os.name == "nt" else "private" * 16)
        if os.name == "nt":
            from platforms.windows import storage
            storage.private(self.base)
        else:
            self.base.mkdir(mode=0o700)
        self.seen = []

    def listen(self, handler=None):
        def echo(request):
            self.seen.append(request)
            return {"answer": request}

        server = ipc.Listener(self.base, handler or echo)
        self.addCleanup(server.close)
        self.assertTrue(server.listening)
        return server

    def test_adapter_in_another_process_and_fresh_endpoint_on_restart(self):
        with self.assertRaises(OSError):
            ipc.call(self.base, {})
        self.assertEqual(list(self.base.iterdir()), [])
        listener = self.listen()
        child = """
from pathlib import Path
import sys, json
sys.path.insert(0, sys.argv[1])
import agent_ipc
print(json.dumps(agent_ipc.call(Path(sys.argv[2]), {"key":"in memory only"})))
"""
        process = subprocess.run(
            [sys.executable, "-IB", "-c", child, str(SCOPE), str(self.base)],
            capture_output=True, check=True, timeout=20,
        )
        self.assertEqual(process.stderr, b"")
        self.assertEqual(json.loads(process.stdout), {"answer": {"key": "in memory only"}})
        first = listener.path.read_bytes()
        self.assertRegex(first, rb"^sillage-[0-9a-f]{32}$")
        self.assertEqual(list(self.base.iterdir()), [listener.path])
        listener.close()
        listener.close()
        self.assertFalse(listener.listening)
        self.assertFalse(listener.path.exists())
        with self.assertRaises(OSError):
            ipc.call(self.base, {})
        replacement = self.listen()
        self.assertNotEqual(first, replacement.path.read_bytes())
        self.assertEqual(ipc.call(self.base, {"page": 1}), {"answer": {"page": 1}})

    def test_parallel_sessions_and_response_larger_than_request_limit(self):
        def answer(request):
            return {"body": "x" * 70000, "case": request["case"]}

        self.listen(answer)
        with ThreadPoolExecutor(max_workers=4) as pool:
            replies = list(pool.map(lambda i: ipc.call(self.base, {"case": i}), range(8)))
        self.assertEqual([r["case"] for r in replies], list(range(8)))
        self.assertTrue(all(len(r["body"]) == 70000 for r in replies))

    def test_malformed_input_rejected_before_handler(self):
        listener = self.listen()
        exchange = ipc._windows_call if os.name == "nt" else ipc._unix_call
        for payload in (b'{"a":0,"a":1}', b'{"a":{"x":1,"x":2}}', b'{"n":1e999}',
                        b'{"n":NaN}', b'[]', b'{"bad":"\xff"}', b'{'):
            with self.assertRaises((OSError, EOFError)):
                exchange(listener.server.name, payload)
        with self.assertRaises(OSError):
            ipc.call(self.base, {"tooBig": "x" * 65536})
        self.assertFalse(self.seen)
        self.assertEqual(ipc.call(self.base, {}), {"answer": {}})

    def test_handler_failures_do_not_disclose_details_or_break_subsequent_requests(self):
        def answer(request):
            if request.get("fail"):
                raise ValueError("private details")
            return {"value": "y" * request["length"]}

        self.listen(answer)
        for query in ({"fail": True}, {"length": 131072}):
            with self.assertRaisesRegex(OSError, "^Sillage sharing is unavailable\\.$"):
                ipc.call(self.base, query)
        self.assertEqual(ipc.call(self.base, {"length": 1}), {"value": "y"})

    def test_disabling_while_a_read_is_in_flight_withholds_the_result(self):
        entered, resume = threading.Event(), threading.Event()

        def read(request):
            entered.set()
            resume.wait(5)
            return {"case": "previously approved"}

        listener = self.listen(read)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(ipc.call, self.base, {})
            try:
                self.assertTrue(entered.wait(3))
                listener.close()
            finally:
                resume.set()
            with self.assertRaises(OSError):
                pending.result(timeout=7)

    def test_untrusted_locator_is_never_used_or_removed(self):
        listener = self.listen()
        wrong = b"sillage-" + b"../" + b"x" * 29
        listener.path.write_bytes(wrong)
        with self.assertRaises(OSError):
            ipc.call(self.base, {})
        self.assertFalse(self.seen)
        listener.close()
        self.assertEqual(listener.path.read_bytes(), wrong)
        with self.assertRaises(ValueError):
            self.listen()

    @unittest.skipUnless(os.name == "nt", "Windows account boundary")
    def test_unprotected_folder_or_foreign_pipe_owner(self):
        # A child directory with inherited permissions must not stand in
        # for the protected workbench folder.
        unprotected = self.base / "Inherited"
        unprotected.mkdir()
        with self.assertRaises(ValueError):
            ipc.Listener(unprotected, self.seen.append)
        self.listen()
        with patch.object(ipc, "_verify_pipe", side_effect=ValueError()):
            with self.assertRaises(OSError):
                ipc.call(self.base, {"key": "private"})
        self.assertFalse(self.seen)

    @unittest.skipIf(os.name == "nt", "Unix account boundary")
    def test_private_directory_peer_and_locator(self):
        self.base.chmod(0o755)
        with self.assertRaises(ValueError):
            self.listen()
        self.base.chmod(0o700)
        listener = self.listen()
        with patch.object(ipc, "_peer", side_effect=ValueError()):
            with self.assertRaises(OSError):
                ipc.call(self.base, {"key": "private"})
        target = self.root / "linked"
        listener.path.rename(target)
        listener.path.symlink_to(target)
        with self.assertRaises(OSError):
            ipc.call(self.base, {})
        listener.close()
        self.assertTrue(target.is_file())
        self.assertFalse(self.seen)

    @unittest.skipIf(os.name == "nt", "Unix socket teardown")
    def test_truncated_frame_does_not_delay_a_second_client_or_teardown(self):
        listener = self.listen()
        path = listener.server.path
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stalled:
            stalled.settimeout(2)
            stalled.connect(str(path))
            stalled.sendall(struct.pack("<I", 4000) + b"{")
            self.assertEqual(ipc.call(self.base, {}), {"answer": {}})
            listener.close()
            self.assertEqual(stalled.recv(1), b"")
        self.assertFalse(path.parent.exists())
        self.assertEqual(self.seen, [{}])


if __name__ == "__main__":
    unittest.main()
