"""Exercise Windows traffic attribution on private loopback connections only."""

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from types import SimpleNamespace
import unittest

# CI runs this file beside the extracted monitor, outside the checkout.
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE if (HERE / "platforms").is_dir() else HERE.parent / "scope"))
from platforms.windows.monitor import Monitor


# Every byte sent by the server produces a known, different number of reply
# bytes on each connection. No control packets contribute to the TCP payload.
_PYTHON = """
import select, socket, sys
host, port = sys.argv[1:]
peers = {socket.create_connection((host, int(port)), 15): n for n in (2, 3)}
while peers:
    ready, _, _ = select.select(list(peers), [], [], 15)
    if not ready:
        break
    for peer in ready:
        chunk = peer.recv(65536)
        if not chunk:
            peers.pop(peer)
            peer.close()
        else:
            peer.sendall(b'p' * (len(chunk) * peers[peer]))
"""
_NODE = """
const [host, port] = process.argv.slice(1);
const client = require('node:net').createConnection({host, port: Number(port)});
client.setTimeout(15000, () => client.destroy());
client.on('data', chunk => client.write(Buffer.alloc(chunk.length * 5, 'n')));
"""


def _stop(child):
    if child.poll() is None:
        child.kill()
    child.wait(timeout=5)


@contextmanager
def _clients(family, host):
    with ExitStack() as stack:
        server = stack.enter_context(socket.socket(family))
        server.settimeout(15)
        server.bind((host, 0))
        server.listen(3)
        port = server.getsockname()[1]
        links = []
        names = {os.getpid(): Path(sys.executable).name.casefold()}
        # Accept each client's sockets before starting the next process. Two
        # different executables and two Python instances share one destination.
        for command, factors, token in (
            ([sys.executable, "-IB", "-c", _PYTHON], (2, 3), b"p"),
            (["node", "-e", _NODE], (5,), b"n"),
        ):
            child = subprocess.Popen(
                [*command, host, str(port)], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            stack.callback(_stop, child)
            names[child.pid] = names[os.getpid()] if token == b"p" else "node.exe"
            for factor in factors:
                conn, _ = server.accept()
                stack.enter_context(conn)
                conn.settimeout(10)
                links.append((conn, child.pid, factor, token))
        yield port, links, names


@unittest.skipUnless(sys.platform == "win32", "Windows IP Helper and TCP EStats")
class LiveAttributionTests(unittest.TestCase):
    def test_ipv4(self):
        self.exercise(socket.AF_INET, "127.0.0.1", 4)

    def test_ipv6(self):
        self.exercise(socket.AF_INET6, "::1", 6)

    def check_view(self, report):
        """Render a real, PID-filtered transfer in a hidden window."""
        import tkinter
        from platforms.windows import view

        root = tkinter.Tk()
        root.withdraw()
        frames = iter([report])
        feed = SimpleNamespace(take=lambda: next(frames, None), close=lambda: None)
        window = view._Window(root, feed)
        try:
            root.update()
            table = window.table
            self.assertEqual(len(table.get_children()), 2)
            for item in table.get_children():
                app = window.owners[item]
                self.assertEqual(table.set(item, "Download"), view._rate(app["rx"], report["elapsed"]))
                table.selection_set(item)
                root.update()
                self.assertEqual(len(window.sockets.get_children()), len(app["connections"]))
                shown = {int(window.sockets.set(key, "PID")) for key in window.sockets.get_children()}
                self.assertEqual(shown, set(app["pids"]))
            window.modes["processes"].invoke()
            root.update()
            self.assertEqual(len(table.get_children()), 3)
        finally:
            window.close()

    def exercise(self, family, host, version):
        with _clients(family, host) as (port, links, names):
            monitor = Monitor(pids=set(names))
            identities = {}
            # Prime the counters, transfer distinct amounts twice, then verify
            # an idle interval. Keep all three connections open throughout.
            for sizes in (None, (4001, 16007, 8191), (12011, 0, 2179), (0, 0, 0)):
                measuring = sizes is not None
                expected = {pid: {} for pid in names}
                for i, (conn, pid, factor, token) in enumerate(links):
                    sent = sizes[i] if measuring else None
                    received = sent * factor if measuring else None
                    if sent:
                        conn.sendall(b's' * sent)
                        reply = bytearray()
                        while len(reply) < received:
                            chunk = conn.recv(received - len(reply))
                            if not chunk:
                                self.fail("Client closed before completing the transfer")
                            reply.extend(chunk)
                        self.assertTrue(reply == token * received)
                    source = conn.getpeername()[1]
                    expected[pid][source, port] = sent, received
                    expected[os.getpid()][port, source] = received, sent

                if measuring:
                    time.sleep(0.05)
                report = monitor.sample()
                if measuring:
                    self.assertGreater(report["elapsed"], 0)
                else:
                    self.assertIsNone(report["elapsed"])
                self.assertEqual(len(report["processes"]), len(names))
                self.assertTrue({a["pid"] for a in report["processes"]} == names.keys())
                for app in report["processes"]:
                    pid = app["pid"]
                    self.assertTrue((app["name"] or "").casefold() == names[pid],
                                    "Expected the loopback owner’s executable name")
                    self.assertGreater(app["created"], 0)
                    self.assertEqual(identities.setdefault(pid, app["created"]), app["created"])
                    pairs = expected[pid]
                    self.assertEqual(app["established"], len(pairs))
                    self.assertEqual(len(app["connections"]), len(pairs) + int(pid == os.getpid()))
                    rows = {}
                    for row in app["connections"]:
                        self.assertTrue(row["family"] == version and row["local"] == host)
                        if row["state"] == "LISTEN":
                            self.assertTrue(pid == os.getpid() and row["lport"] == port)
                            self.assertEqual(row["status"], "listener")
                            self.assertEqual((row["rx"], row["tx"]), (None, None))
                            continue
                        self.assertTrue(row["state"] == "ESTABLISHED" and row["remote"] == host)
                        self.assertEqual(row["status"], "measured" if measuring else "baseline")
                        rows[row["lport"], row["rport"]] = row["rx"], row["tx"]
                    self.assertTrue(rows.keys() == pairs.keys())
                    for key, counts in pairs.items():
                        self.assertEqual(rows[key], counts)
                    totals = tuple(map(sum, zip(*pairs.values()))) if measuring else (None, None)
                    self.assertEqual((app["rx"], app["tx"]), totals)
                    self.assertEqual(app["measured"], len(pairs) if measuring else 0)
                groups = report["applications"]
                self.assertEqual(len(groups), 2)
                for group in groups:
                    pids = sorted(pid for pid in names if names[pid] == group["name"].casefold())
                    self.assertEqual(group["pids"], pids)
                    self.assertTrue(group["id"])
                    self.assertTrue(all(c["pid"] in pids for c in group["connections"]))
                    values = [counts for pid in pids for counts in expected[pid].values()]
                    totals = tuple(map(sum, zip(*values))) if measuring else (None, None)
                    self.assertEqual((group["rx"], group["tx"]), totals)
                    self.assertEqual(group["established"], len(values))
                self.assertFalse(report["warnings"])
                if sizes and sizes[0] == 4001:
                    self.check_view(report)


if __name__ == "__main__":
    unittest.main(verbosity=2)
