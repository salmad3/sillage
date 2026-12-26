"""Read the answers to route probes from raw bytes, and probe this computer.

The byte tests run anywhere. The last test sends real probes to the loopback
address only, so nothing leaves the computer.
"""

import ctypes
import ipaddress
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
from platforms import macos_route as mac
from platforms.windows import route as windows
import tracer

V4, V6 = ipaddress.ip_address("8.8.8.8"), ipaddress.ip_address("2606:4700::1111")
ROUTER4, ROUTER6 = "11.1.0.1", "2001:4860::1"


def ipv4(target, body, options=b""):
    return struct.pack("!BBHHHBBH4s4s", 0x45 + len(options) // 4, 0, 0, 0, 0, 1, 1, 0, b"\0" * 4, target.packed) + options + body


def ipv6(target, body):
    return struct.pack("!IHBB16s16s", 6 << 28, len(body), 58, 1, b"\0" * 16, target.packed) + body


class MacPacketTests(unittest.TestCase):
    def test_receive_errors_are_not_silence(self):
        line = mac.Line(V4)
        line.socket = Mock()
        line.socket.recvfrom.side_effect = OSError("local receive failure")
        with patch.object(mac.select, "select", side_effect=[([line.socket], [], []), ([], [], [])]):
            with self.assertRaises(OSError):
                line.exchange((1,), 1)

    def expired(self, version, ident, sequence, target=None, **more):
        target = target or (V4 if version == 4 else V6)
        inner = (ipv4 if version == 4 else ipv6)(target, mac.message(version, ident, sequence), **more)
        error = struct.pack("!BBHI", 11 if version == 4 else 3, 0, 0, 0) + inner
        return ipv4(V4, error) if version == 4 else error

    def test_a_probe_is_a_plain_ping_without_data(self):
        packet = mac.message(4, 77, 5)
        self.assertEqual((packet[0], struct.unpack("!HH", packet[4:8]), set(packet[8:])), (8, (77, 5), {0}))
        self.assertEqual(mac._checksum(packet), 0)
        self.assertEqual(mac.message(6, 77, 5)[0], 128)

    def test_a_router_that_reports_back(self):
        self.assertEqual(mac.read(4, self.expired(4, 77, 5), ROUTER4, V4, 77), (5, ROUTER4, False, False))
        self.assertEqual(mac.read(4, self.expired(4, 77, 5, options=b"\1" * 8), ROUTER4, V4, 77), (5, ROUTER4, False, False))
        self.assertEqual(mac.read(6, self.expired(6, 77, 5), ROUTER6 + "%en0", V6, 77), (5, ROUTER6, False, False))

    def test_the_destination(self):
        answer = lambda kind: bytes([kind]) + mac.message(4, 77, 6)[1:]
        self.assertEqual(mac.read(4, ipv4(V4, answer(0)), str(V4), V4, 77), (6, str(V4), True, False))
        self.assertEqual(mac.read(6, answer(129), str(V6), V6, 77), (6, str(V6), True, False))

    def test_a_router_that_refuses(self):
        for version, target, router, kind in ((4, V4, ROUTER4, 3), (6, V6, ROUTER6, 1)):
            packet = self.expired(version, 77, 5)
            at = 20 if version == 4 else 0
            packet = packet[:at] + bytes([kind]) + packet[at + 1:]
            self.assertEqual(mac.read(version, packet, router, target, 77), (5, router, False, True))
            self.assertEqual(mac.read(version, packet, str(target), target, 77), (5, str(target), True, False))

    def test_answers_for_other_programs_are_ignored(self):
        other = ipaddress.ip_address("9.9.9.9")
        for data, source in ((self.expired(4, 78, 5), ROUTER4), (self.expired(4, 77, 5, target=other), ROUTER4),
                             (ipv4(V4, b"\0" + mac.message(4, 77, 6)[1:]), "9.9.9.9"), (ipv4(V4, mac.message(4, 77, 5)), str(V4))):
            self.assertIsNone(mac.read(4, data, source, V4, 77))
        self.assertIsNone(mac.read(6, bytes([134]) + b"\0" * 60, ROUTER6, V6, 77))  # A router advertisement

    def test_damaged_packets_are_ignored(self):
        for version, target, source in ((4, V4, ROUTER4), (6, V6, ROUTER6)):
            whole = self.expired(version, 77, 5)
            for size in range(len(whole) - tracer.PROTOCOL_BYTES):
                self.assertIsNone(mac.read(version, whole[:size], source, target, 77), size)


class WindowsReplyTests(unittest.TestCase):
    def test_missing_reply_differentiates_timeout_from_local_failure(self):
        for target in (V4, V6):
            api = Mock()
            api.IcmpCreateFile.return_value = api.Icmp6CreateFile.return_value = 11
            api.IcmpSendEcho.return_value = api.Icmp6SendEcho2.return_value = 0
            with self.subTest(target=target), patch.object(windows, "_api", return_value=api), \
                    patch.object(ctypes, "get_last_error", create=True, side_effect=[11010, 8]):
                self.assertIsNone(windows._probe(target, 1, 1))
                with self.assertRaises(OSError):
                    windows._probe(target, 1, 1)
                self.assertEqual(api.IcmpCloseHandle.call_count, 2)

    def reply(self, version, address, status, ms):
        packed = ipaddress.ip_address(address).packed
        if version == 4:
            return bytes(windows._Reply4(address=(ctypes.c_ubyte * 4)(*packed), status=status, ms=ms)) + b"\0" * 64
        return bytes(windows._Reply6(address=windows._Address6(address=(ctypes.c_ubyte * 16)(*packed)), status=status, ms=ms)) + b"\0" * 64

    def test_structures_match_the_windows_headers(self):
        self.assertEqual([ctypes.sizeof(s) for s in (windows._Address6, windows._Reply6, windows._Socket6, windows._Socket4)], [26, 36, 28, 16])
        self.assertEqual((windows._Reply6.status.offset, windows._Reply4.data.offset), (28, 16))
        if ctypes.sizeof(ctypes.c_void_p) == 8:
            self.assertEqual((ctypes.sizeof(windows._Options), ctypes.sizeof(windows._Reply4)), (16, 40))

    def test_replies(self):
        for version, target, router in ((4, V4, ROUTER4), (6, V6, ROUTER6)):
            with self.subTest(version=version):
                read = lambda *reply: windows.result(version, self.reply(version, *reply), target)
                self.assertEqual(read(router, 11013, 9), (router, 9.0, False, False))
                self.assertEqual(read(str(target), 0, 12), (str(target), 12.0, True, False))
                self.assertEqual(read(str(target), 11005, 12), (str(target), 12.0, True, False))
                self.assertEqual(read(router, 11004, 9), (router, 9.0, False, True))
                self.assertIsNone(read(router, 11010, 0))  # Timed out
                self.assertIsNone(read("0.0.0.0" if version == 4 else "::", 11013, 0))
                self.assertIsNone(windows.result(version, b"\0" * 8, target))


@unittest.skipUnless(sys.platform in ("darwin", "win32"), "Tracing requires macOS or Windows")
class LoopbackTests(unittest.TestCase):
    def test_real_probes_reach_this_computer(self):
        platform = mac if sys.platform == "darwin" else windows
        for address in ("127.0.0.1", "::1"):
            with self.subTest(address=address):
                found = tracer.trace(platform.Line(address), address)
                self.assertTrue(found.reached)
                self.assertEqual([hop.address for hop in found.hops], [address])
                self.assertLess(found.hops[0].ms, 500)
                self.assertIs(platform.tunnelled(address), False)
        self.assertTrue(ipaddress.ip_address(platform.origin()))


if __name__ == "__main__":
    unittest.main()
