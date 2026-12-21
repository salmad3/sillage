"""Exercise live UDP attribution across processes sharing one loopback destination."""

from collections import Counter
from contextlib import ExitStack
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE if (HERE / "platforms").is_dir() else HERE.parent / "scope"))
from platforms.windows import process, udp

_PEER = """
import socket, sys
host, port, scale = sys.argv[1:]
scale = int(scale)
with socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET, socket.SOCK_DGRAM) as peer:
    peer.settimeout(10)
    peer.sendto(b'a' * (37 * scale), (host, int(port)))
    assert len(peer.recv(4096)) == 1200 * scale
    peer.sendto(b'b' * (181 * scale), (host, int(port)))
    sys.stdin.read(1)
"""


@unittest.skipUnless(sys.platform == "win32", "Windows Kernel-Network ETW")
class LiveDatagramTests(unittest.TestCase):
    def test_ipv4(self):
        self.exercise(socket.AF_INET, "127.0.0.1", 4)

    def test_ipv6(self):
        self.exercise(socket.AF_INET6, "::1", 6)

    def exercise(self, family, host, version):
        with ExitStack() as stack:
            server = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
            server.settimeout(10)
            server.bind((host, 0))
            port = server.getsockname()[1]
            source = udp.Datagrams()
            stack.callback(source.close)
            _, warnings, valid = source.sample()
            self.assertTrue(valid, warnings)
            expected, observed, owners = Counter(), Counter(), {}
            server_pid = os.getpid()
            owners[server_pid] = process.lookup(server_pid)
            # Use asymmetric payloads to catch both direction reversal and
            # accidental inclusion of IP/UDP headers. Keep all owners alive.
            for scale in (1, 2):
                peer = stack.enter_context(subprocess.Popen(
                    [sys.executable, "-IB", "-c", _PEER, host, str(port), str(scale)],
                    stdin=subprocess.PIPE,
                ))
                message, endpoint = server.recvfrom(4096)
                self.assertEqual(len(message), 37 * scale)
                server.sendto(b"x" * (1200 * scale), endpoint)
                reply, origin = server.recvfrom(4096)
                self.assertEqual(origin, endpoint)
                self.assertEqual(len(reply), 181 * scale)
                owners[peer.pid] = process.lookup(peer.pid)
                for direction, upload, download in (("rx", 218, 1200), ("tx", 1200, 218)):
                    expected[server_pid, port, endpoint[1], direction] = upload * scale
                    expected[peer.pid, endpoint[1], port, direction] = download * scale
            # ETW delivers batches. Drain multiple intervals without forcing
            # a flush, just as the workbench does.
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                rows, warnings, valid = source.sample()
                self.assertTrue(valid, warnings)
                for row in rows:
                    if port not in (row["lport"], row["rport"]) or row["pid"] not in owners:
                        continue
                    self.assertEqual((row["local"], row["remote"], row["family"]), (host, host, version))
                    owner = owners[row["pid"]]
                    self.assertEqual((row["created"], row["image_id"], row["name"]),
                                     (owner.created, owner.image_id, owner.name))
                    for direction in ("rx", "tx"):
                        observed[owner.pid, row["lport"], row["rport"], direction] += row[direction]
                if observed == expected:
                    break
                time.sleep(0.2)
            self.assertEqual(observed, expected)


if __name__ == "__main__":
    unittest.main()
