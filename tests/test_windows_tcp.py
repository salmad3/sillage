"""Synthetic IP Helper tables on all hosts, local loopback sockets on Windows."""

import ctypes
import ipaddress
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
from platforms.windows import tcp


def table(*rows):
    return struct.pack("<I", len(rows)) + b"".join(rows)


def endpoint(address, port, scope=0):
    ip = ipaddress.ip_address(address)
    zone = struct.pack(">I", scope) if ip.version == 6 else b""
    # The port occupies only the first two bytes of its DWORD.
    return ip.packed + zone + struct.pack(">H", port) + b"\xaa\xbb"


class TcpOwnerTests(unittest.TestCase):
    def test_ipv4_filter_and_listener_with_undefined_peer(self):
        addresses = endpoint("192.0.2.7", 51233) + endpoint("198.51.100.8", 443)
        rows = [
            struct.pack("<I", state) + addresses + struct.pack("<I", pid)
            for state, pid in [(5, 42), (2, 0), (77, 42)]
        ]
        data = table(*rows)
        connected, listener, unknown = tcp._decode(data, socket.AF_INET, None)
        self.assertEqual(connected, (42, 4, "192.0.2.7", 51233, "198.51.100.8", 443, "ESTABLISHED"))
        self.assertEqual(listener, (0, 4, "192.0.2.7", 51233, "*", 0, "LISTEN"))
        self.assertEqual(unknown.state, "UNKNOWN")
        self.assertEqual(tcp._decode(data, socket.AF_INET, 0), (listener,))

    def test_ipv6_scopes_and_mapped_addresses(self):
        data = table(
            endpoint("fe80::1", 54321, 3) + endpoint("fe80::2", 22, 5) + struct.pack("<II", 5, 7),
            endpoint("::1", 80) + endpoint("::ffff:192.0.2.1", 60400) + struct.pack("<II", 11, 7),
        )
        scoped, mapped = tcp._decode(data, socket.AF_INET6, 7)
        self.assertEqual(scoped, (7, 6, "fe80::1%3", 54321, "fe80::2%5", 22, "ESTABLISHED"))
        self.assertEqual(mapped, (7, 6, "::1", 80, "192.0.2.1", 60400, "TIME_WAIT"))

    def test_empty_table_is_distinct_from_a_truncated_read(self):
        self.assertEqual(tcp._decode(table(), socket.AF_INET, None), ())
        for data in (b"", table(bytes(23)), b"\xff" * 4):
            with self.assertRaises(ValueError):
                tcp._decode(data, socket.AF_INET, None)
        with self.assertRaises(ValueError):
            tcp.tcp_connections(socket.AF_UNSPEC)

    def test_retry_on_growth_and_honor_returned_length(self):
        requests = []

        def query(buffer, size, ordered, family, kind, reserved):
            self.assertEqual((ordered, family, kind, reserved), (False, socket.AF_INET, 5, 0))
            length = ctypes.cast(size, ctypes.POINTER(ctypes.c_uint32))
            requests.append(length[0])
            if length[0] < 52:
                length[0] = 28 if buffer is None else 52
                return 122
            length[0] = 4
            return 0

        data = tcp._read_table(query, socket.AF_INET)
        self.assertEqual(requests, [0, 28, 52])
        self.assertEqual(tcp._decode(data, socket.AF_INET, None), ())
        self.assertEqual(len(data), 4)

    def test_query_errors_and_allocation_limits(self):
        def grow(buffer, size, *args):
            ctypes.cast(size, ctypes.POINTER(ctypes.c_uint32))[0] += 24
            return 122

        def oversized(buffer, size, *args):
            ctypes.cast(size, ctypes.POINTER(ctypes.c_uint32))[0] = tcp._MAX_TABLE + 1
            return 122

        with self.assertRaisesRegex(OSError, "error 5"):
            tcp._read_table(lambda *args: 5, socket.AF_INET)
        with self.assertRaisesRegex(OSError, "changing size"):
            tcp._read_table(grow, socket.AF_INET)
        with self.assertRaises(ValueError):
            tcp._read_table(oversized, socket.AF_INET)


@unittest.skipUnless(sys.platform == "win32", "Windows IP Helper")
class WindowsLoopbackTests(unittest.TestCase):
    def test_listener_and_both_endpoints_belong_to_this_process(self):
        for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            with self.subTest(family=family), socket.socket(family) as server, socket.socket(family) as client:
                server.settimeout(5)
                client.settimeout(5)
                server.bind((host, 0))
                server.listen()
                client.connect(server.getsockname())
                accepted, _ = server.accept()
                with accepted:
                    rows = tcp.tcp_connections(family, pid=os.getpid())
                # Keep the machine's TCP table out of CI output, even on a failure.
                self.assertTrue(all(row.pid == os.getpid() for row in rows))
                service, outgoing = server.getsockname()[1], client.getsockname()[1]
                endpoints = {(r.lport, r.remote, r.rport, r.state) for r in rows if r.local == host}
                self.assertTrue((service, "*", 0, "LISTEN") in endpoints)
                self.assertTrue((outgoing, host, service, "ESTABLISHED") in endpoints)
                self.assertTrue((service, host, outgoing, "ESTABLISHED") in endpoints)


class RuntimeTests(unittest.TestCase):
    def test_shared_runtime_opens_offline(self):
        import engine
        import routing
        from platforms import replay

        self.assertTrue(routing.metadata()["available"])
        page = Path(engine.__file__).with_name("index.html").read_text(encoding="utf-8")
        self.assertIn("installHotkeys();", page)
        with tempfile.TemporaryDirectory() as folder:
            server = engine.Engine(folder, host=replay)
            try:
                self.assertIsNone(server.collector)
                self.assertFalse(server.browser.listening)
                self.assertEqual(server.handle({"action": "tabTraffic"})["summary"]["rx"], 0)
                self.assertEqual(server.handle({"action": "siteTraffic"})["summary"]["public"]["rx"], 0)
            finally:
                server.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
