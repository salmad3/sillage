"""Check short TCP transfers from exited processes. Requires administrator access."""

import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
from platforms.windows import process

_CLIENT = """
import socket, sys, time
host, port, sent, received, wait = sys.argv[1], *map(int, sys.argv[2:])
with socket.create_connection((host, port)) as peer:
    peer.sendall(f"{sent:08}{received:08}".encode().ljust(sent, b"a"))
    while received:
        received -= len(peer.recv(min(received, 65536)))
    time.sleep(wait / 10)
"""


@unittest.skipUnless(sys.platform == "win32", "Windows connection summaries")
class LiveSummaryTests(unittest.TestCase):
    def test_ipv4(self):
        self.exercise(socket.AF_INET, "127.0.0.1")

    def test_ipv6(self):
        self.exercise(socket.AF_INET6, "::1")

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

    def exercise(self, family, host):
        from platforms.windows.collector import Collector
        from platforms.windows.tcp_events import Connections

        # Sent bytes, received bytes and tenths of a second before closing.
        # The longer connections cross polls and must not be counted twice.
        sizes = [(1000 + i, 90000 + 7 * i, wait) for i, wait in enumerate((0, 1, 5, 25, 40) * 4)]
        events = Connections()
        self.assertIsNotNone(events._session, "Run this test as administrator")
        sampler = Collector(connections=events)
        self.addCleanup(sampler.close)
        sampler.sample()
        time.sleep(1)
        sampler.sample()
        image = process.lookup(os.getpid()).name
        with socket.create_server((host, 0), family=family, backlog=64) as server:
            port = server.getsockname()[1]
            threading.Thread(target=self.serve, args=(server, len(sizes)), daemon=True).start()
            clients = {}
            for size in sizes:
                child = subprocess.Popen([sys.executable, "-IBc", _CLIENT, host, str(port), *map(str, size)])
                self.addCleanup(child.wait)
                self.addCleanup(child.kill)  # Runs first, so a stuck client cannot hang the test.
                clients[child.pid] = size
                time.sleep(0.05)
            totals, covered, names = {pid: [0, 0] for pid in clients}, [], set()
            replies = [0, 0]
            openings = {"accepted": set(), "connected": set()}
            for _ in range(8):
                time.sleep(2)
                sample = sampler.sample()
                covered.append(sample["sources"]["events"])
                for flow in sample["flows"]:
                    if flow["rport"] == port and flow["pid"] in totals:
                        counts, role, peer = totals[flow["pid"]], "connected", flow["lport"]
                        names.add(flow["name"])
                    elif flow["pid"] == os.getpid() and flow["lport"] == port and flow["remote"] == host:
                        counts, role, peer = replies, "accepted", flow["rport"]
                    else:
                        continue
                    counts[0] += flow["dtx"]
                    counts[1] += flow["drx"]
                    # Polls alone have no opening evidence. A close with no
                    # remaining bytes to credit emits no additional flow.
                    if flow.get("closed"):
                        self.assertEqual(flow.get("opening"), role, f"{host} ETW losses: {events._losses}")
                        openings[role].add(peer)
        diagnostics = (f"{host}: {len(openings['accepted'])} accepts, {len(openings['connected'])} connects. "
                       f"ETW events lost, buffers lost, unsupported or invalid records: {events._losses}")
        self.assertTrue(covered[-1], f"No connection summary arrived. {diagnostics}")
        self.assertTrue(openings["accepted"] & openings["connected"],
                        f"No paired opening events. {diagnostics}")
        self.assertEqual({pid: tuple(total) for pid, total in totals.items()},
                         {pid: size[:2] for pid, size in clients.items()})
        self.assertEqual(replies, [sum(size[1] for size in sizes), sum(size[0] for size in sizes)])
        self.assertEqual(names, {image})


if __name__ == "__main__":
    unittest.main()
