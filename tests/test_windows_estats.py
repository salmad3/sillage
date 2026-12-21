"""Synthetic Windows TCP ABI, byte order and counter controls."""

import ctypes as c
import socket
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
from platforms.windows import estats, tcp


def row():
    return tcp.TcpConnection(17, 4, "192.0.2.1", 31241, "198.51.100.1", 443, "ESTABLISHED")


class TableTests(unittest.TestCase):
    def test_module_alignment_and_creation_time(self):
        self.assertEqual((c.sizeof(tcp._Module4), c.sizeof(tcp._Module6)), (160, 192))
        stamp = 133000000000000007
        info = struct.pack("<Q128x", stamp)
        endpoint = lambda addr, port: socket.inet_pton(socket.AF_INET, addr) + struct.pack(">Hxx", port)
        data = (struct.pack("<I4xI", 1, 5) + endpoint("192.0.2.1", 31241)
                + endpoint("198.51.100.1", 443) + struct.pack("<I", 17) + info)
        self.assertEqual(tcp._decode(data, socket.AF_INET, 17, timestamps=True), ((row(), stamp),))
        with self.assertRaises(ValueError):
            tcp._decode(data[:-1], socket.AF_INET, None, timestamps=True)
        self.assertEqual(tcp._decode(bytes(4), socket.AF_INET6, None, timestamps=True), ())

    def test_estats_key_keeps_native_address_family_and_scope(self):
        left = socket.inet_pton(socket.AF_INET6, "fe80::12") + struct.pack(">IHxx", 6, 33000)
        right = socket.inet_pton(socket.AF_INET6, "::ffff:192.0.2.4") + struct.pack(">IHxx", 0, 437)
        data = struct.pack("<I4x", 1) + left + right + struct.pack("<IIQ128x", 5, 19, 222)
        ((conn, stamp),) = tcp._decode(data, socket.AF_INET6, None, timestamps=True)
        self.assertEqual((conn.local, conn.family, stamp), ("fe80::12%6", 6, 222))
        self.assertEqual(bytes(estats._key(conn)), struct.pack("<I", 5) + left + right)
        self.assertEqual(len(bytes(estats._key(row()))), 20)


class StatsTests(unittest.TestCase):
    def setUp(self):
        self.stats = estats.Counters.__new__(estats.Counters)
        self.active = True
        self.enable = Mock(return_value=0)
        self.stats.api = {4: (self.get, self.enable)}

    def get(self, key, kind, rw, version, size, ro, v, n, data, rod_version, length):
        self.assertEqual((kind, version, size, ro, v, n, rod_version, length),
                         (1, 0, 1, None, 0, 0, 0, 96))
        c.cast(rw, c.POINTER(c.c_ubyte))[0] = int(self.active)
        # Unavailable ROD can still contain data. Never use it unless enabled.
        c.memmove(data, struct.pack("<Q8xQ", 2**41 + 14, 2**42 + 15), 24)
        return 0

    def test_preserves_enabled_64_bit_counters_in_both_directions(self):
        self.assertEqual(self.stats.read(row()), estats.Counts(2**42 + 15, 2**41 + 14))
        self.enable.assert_not_called()

    def test_path_reads_bytes_and_smoothed_milliseconds_from_native_offsets(self):
        raw = bytearray(160)
        struct.pack_into("<III", raw, 20, 7, 2**31 + 77, 3)  # packets, bytes, duplicate ACKs
        struct.pack_into("<III", raw, 104, 90, 32, 9)  # last sample, smoothed RTT, variance
        struct.pack_into("<I", raw, 128, 4)  # RTT sample count

        def get(key, kind, rw, version, size, ro, v, n, data, rod_version, length):
            self.assertEqual((kind, version, size, ro, v, n, rod_version, length),
                             (3, 0, 1, None, 0, 0, 0, 160))
            c.cast(rw, c.POINTER(c.c_ubyte))[0] = int(self.active)
            c.memmove(data, bytes(raw), length)
            return 0

        self.stats.api[4] = get, self.enable
        self.assertEqual(self.stats.read_path(row()), estats.PathStats(2**31 + 77, 32))
        struct.pack_into("<I", raw, 108, 0xFFFFFFFF)
        self.assertIsNone(self.stats.read_path(row()).rtt)
        struct.pack_into("<I", raw, 108, 0)
        self.assertEqual(self.stats.read_path(row()).rtt, 0)
        struct.pack_into("<I", raw, 128, 0)
        self.assertIsNone(self.stats.read_path(row()).rtt)
        self.enable.assert_not_called()
        self.active = False
        self.enable.return_value = 5
        with self.assertRaises(OSError):
            self.stats.read_path(row())
        self.assertEqual(self.enable.call_args.args[1], 3)

    def test_enable_once_and_require_confirmation(self):
        self.active = False

        def enable(key, kind, rw, version, size, offset):
            self.assertEqual((kind, c.string_at(rw, 1), version, size, offset), (1, b"\1", 0, 1, 0))
            self.active = True
            return 0

        self.enable.side_effect = enable
        self.assertTrue(self.stats.read(row()).enabled_now)
        self.assertFalse(self.stats.read(row()).enabled_now)
        self.enable.assert_called_once()
        self.active = False
        self.enable.side_effect = None
        with self.assertRaisesRegex(OSError, "inactive"):
            self.stats.read(row())

    def test_denied_or_missing_is_never_zero(self):
        self.active = False
        self.enable.return_value = 5
        with self.assertRaises(OSError) as denied:
            self.stats.read(row())
        self.assertEqual(denied.exception.errno, 5)
        self.stats.api = {4: (lambda *args: 1168, self.enable)}
        with self.assertRaises(OSError):
            self.stats.read(row())
        self.enable.assert_called_once()
