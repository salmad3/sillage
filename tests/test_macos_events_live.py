"""Opt in to check the compiled helper against loopback connections of known size.

Set MAC_EVENTS_SMOKE to the helper inside a built app. Samples stay in memory.
"""

import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))

HELPER = os.getenv("MAC_EVENTS_SMOKE", "")
_CLIENT = """
import socket, sys, time
port, sent, received, wait = map(int, sys.argv[1:])
with socket.create_connection(("127.0.0.1", port)) as peer:
    peer.sendall(f"{sent:08}{received:08}".encode().ljust(sent, b"a"))
    while received:
        received -= len(peer.recv(min(received, 65536)))
    time.sleep(wait / 10)
"""


@unittest.skipUnless(HELPER, "Set MAC_EVENTS_SMOKE to the compiled helper")
class LiveHelperTests(unittest.TestCase):
    def test_kernel_snapshot_matches_the_running_owner(self):
        from collector import _Mach, _processes, PS_ENV

        pid = os.getpid()
        listing = subprocess.check_output(
            ["/bin/ps", "-ww", "-p", str(pid), "-o", "pid=,ppid=,pcpu=,rss=,lstart=,comm="],
            env=PS_ENV, timeout=5).decode("utf-8", "replace")
        previous = _processes(listing)
        current = _Mach().owners(previous)[pid]
        self.assertEqual(current["ppid"], os.getppid())
        self.assertEqual(current["started"], previous[pid]["started"])
        self.assertEqual(current["name"], previous[pid]["name"])
        self.assertFalse(current["cpuKnown"])
        self.assertFalse(current["rssKnown"])

    def serve(self, server, count):
        def reply(peer):
            # Clients can connect in any order, so each one names its sizes.
            with peer:
                sizes = peer.recv(16, socket.MSG_WAITALL)
                sent, received = int(sizes[:8]) - 16, int(sizes[8:])
                while sent:
                    sent -= len(peer.recv(min(sent, 65536)))
                peer.sendall(b"b" * received)
                peer.recv(1)

        for _ in range(count):
            peer, _ = server.accept()
            threading.Thread(target=reply, args=(peer,), daemon=True).start()

    def test_every_client_keeps_its_bytes_across_poll_boundaries(self):
        from collector import Collector
        from platforms.macos_events import Connections

        # Sent bytes, received bytes and tenths of a second before closing.
        # Longer connections span one or more polls and must not count twice.
        sizes = [(1000 + i, 90000 + 7 * i, wait) for i, wait in enumerate((0, 1, 5, 12, 25, 40) * 5)]
        events = Connections([HELPER])
        sampler = Collector(events=events)
        self.addCleanup(sampler.close)
        sampler.sample()
        time.sleep(1)
        self.assertTrue(sampler.sample()["sources"]["events"])
        with socket.create_server(("127.0.0.1", 0), backlog=64) as server:
            port = server.getsockname()[1]
            threading.Thread(target=self.serve, args=(server, len(sizes)), daemon=True).start()
            clients = {}
            for size in sizes:
                child = subprocess.Popen([sys.executable, "-IBc", _CLIENT, str(port), *map(str, size)])
                self.addCleanup(child.wait)
                self.addCleanup(child.kill)  # Runs first, so a stuck client cannot hang the test.
                clients[child.pid] = size
                time.sleep(0.05)
            totals = {pid: [0, 0] for pid in clients}
            for _ in range(9):
                time.sleep(1.5)
                sample = sampler.sample()
                self.assertTrue(sample["sources"]["events"])
                for flow in sample["flows"]:
                    if flow["rport"] == port and flow["pid"] in totals:
                        self.assertEqual(flow["ppid"], os.getpid())
                        totals[flow["pid"]][0] += flow["dtx"]
                        totals[flow["pid"]][1] += flow["drx"]
        self.assertEqual({pid: tuple(total) for pid, total in totals.items()},
                         {pid: size[:2] for pid, size in clients.items()})
        sampler.close()
        # The helper must leave when its input closes, without being killed.
        self.assertEqual(events.process.returncode, 0)


if __name__ == "__main__":
    unittest.main()
