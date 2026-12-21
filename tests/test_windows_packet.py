"""Exercise the offline reader with synthetic captures only."""

import json
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scope"))
from platforms.windows import packet

DEMO = ROOT / "scope" / "Network-demo.pcapng"
HELLO = ROOT / "test-tls" / "hello.pcap"
CLIENT, SERVER = bytes.fromhex("c0000203"), bytes.fromhex("cb007150")


def datagram(port=54000, reverse=False):
    src, dst, a, b = (SERVER, CLIENT, 443, port) if reverse else (CLIENT, SERVER, port, 443)
    return struct.pack("!BBHHHBBH4s4sHHHH", 0x45, 0, 28, 1, 0, 64, 17, 0, src, dst, a, b, 8, 0)


def echo(version, reply=False, identifier=50013):
    src, dst = (SERVER, CLIENT) if reply else (CLIENT, SERVER)
    kind = (0 if reply else 8) if version == 4 else (129 if reply else 128)
    body = struct.pack("!BBHHH", kind, 0, 0, identifier, 7) + b"secret"
    if version == 4:
        return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, 64, 1, 0, src, dst) + body
    prefix = bytes.fromhex("20010db8" + "00" * 8)
    return struct.pack("!IHBB16s16s", 6 << 28, len(body), 58, 64, prefix + src, prefix + dst) + body


def classic(frames, link=101, order="<", nanos=False):
    magic = 0xa1b23c4d if nanos else 0xa1b2c3d4
    header = struct.pack(order + "IHHIIII", magic, 2, 4, 0, 0, 65535, link)
    return header + b"".join(struct.pack(order + "IIII", 10, i * 1000, len(f), len(f)) + f
                             for i, f in enumerate(frames))


def block(kind, body, order="<"):
    size = 12 + len(body)
    return struct.pack(order + "II", kind, size) + body + struct.pack(order + "I", size)


def section(order="<"):
    return block(0x0a0d0d0a, struct.pack(order + "IHHq", 0x1a2b3c4d, 1, 0, -1), order)


def option(code, value, order="<"):
    return struct.pack(order + "HH", code, len(value)) + value + bytes(-len(value) % 4)


def interface(order="<", link=101, options=b""):
    return block(1, struct.pack(order + "HHI", link, 0, 65535) + options, order)


def enhanced(frame, options=b"", stamp=0, order="<", wire=None, index=0):
    body = struct.pack(order + "IIIII", index, 0, stamp, len(frame), wire or len(frame))
    return block(6, body + frame + bytes(-len(frame) % 4) + options, order)


class CaptureTests(unittest.TestCase):
    def test_demo_has_mac_directions_and_ip_byte_counts(self):
        result = packet.analyze(DEMO.read_bytes())
        self.assertEqual((result["packets"], result["bytes"], result["duration"]), (12, 899, .165))
        self.assertFalse(result["warnings"])
        self.assertEqual([(f["proto"], f["app"], f["pid"], f["tx"], f["rx"], f["duration"])
                          for f in result["flows"]], [
            ("UDP", "DemoResolver", 4243, 59, 75, .015),
            ("TCP", "DemoBrowser", 4242, 263, 286, .12),
        ])
        self.assertEqual(result["dns"], [dict(app="DemoResolver", query="hello.example",
                                              answers=["203.0.113.80"], status="NOERROR")])
        self.assertEqual(result["http"], [dict(app="DemoBrowser", host="hello.example",
                                               method="GET", status=200)])
        self.assertNotIn("/check", json.dumps(result, allow_nan=False))

    def test_tls_uses_unknown_owner_and_no_guessed_version(self):
        result = packet.analyze(HELLO.read_bytes())
        self.assertEqual(result["tls"], [dict(host="hello.example", app="Unknown", version="")])
        flow, = result["flows"]
        self.assertEqual((flow["local"], flow["remote"], flow["rport"]), ("192.0.2.3", "203.0.113.80", 443))
        self.assertEqual((flow["pid"], flow["tx"], flow["rx"]), (0, 340, 120))
        self.assertTrue(result["warnings"])

    def test_classic_timestamps_encapsulation_and_direction(self):
        headers = {
            0: b"\x02\0\0\0", 108: b"\0\0\0\x02",
            1: bytes(12) + bytes.fromhex("88a80001810000020800"),
            113: bytes(14) + b"\x08\0", 276: b"\x08" + bytes(19), 101: b"", 228: b"",
        }
        for link, prefix in headers.items():
            for order in ("<", ">"):
                for nanos in (False, True):
                    with self.subTest(link=link, order=order, nanos=nanos):
                        frames = [prefix + datagram(reverse=x) for x in (False, True)]
                        result = packet.analyze(classic(frames, link, order, nanos))
                        flow, = result["flows"]
                        self.assertEqual((flow["tx"], flow["rx"]), (28, 28))
                        self.assertEqual(flow["duration"], .000001 if nanos else .001)

    def test_icmp_echo_matches_zeek_types_and_first_observed_direction(self):
        for version, request, reply, size in ((4, 8, 0, 34), (6, 128, 129, 54)):
            for reversed_order in (False, True):
                frames = [echo(version, reversed_order), echo(version, not reversed_order)]
                result = packet.analyze(classic(frames))
                flow, = result["flows"]
                types = (reply, request) if reversed_order else (request, reply)
                self.assertEqual((flow["proto"], flow["state"], flow["service"]), ("ICMP", "OTH", ""))
                self.assertEqual((flow["lport"], flow["rport"]), types)
                self.assertEqual((flow["tx"], flow["rx"], flow["duration"]), (size, size, .001))
                self.assertNotIn("secret", json.dumps(result))
                self.assertNotIn("50013", json.dumps(result))

    def test_concurrent_echo_identifiers_keep_capture_owners_separate(self):
        capture = section() + interface()
        for pid, name in ((11, b"Ping"), (12, b"Monitor")):
            capture += block(0x80000001, struct.pack("<I", pid) + option(2, name))
        for index in (0, 1):
            ref = option(0x8001, struct.pack("<I", index))
            capture += enhanced(echo(6, identifier=50013 + index), ref)
        for index in (1, 0):
            capture += enhanced(echo(6, True, identifier=50013 + index))
        result = packet.analyze(capture)
        self.assertEqual([(f["pid"], f["rx"]) for f in result["flows"]], [(11, 54), (12, 54)])
        self.assertFalse(result["warnings"])

    def test_other_icmp_messages_bad_codes_and_short_headers_are_skipped(self):
        for version, offset, other in ((4, 20, 3), (6, 40, 135)):
            frame = echo(version)
            control = frame[:offset] + bytes([other]) + frame[offset + 1:]
            invalid = frame[:offset + 1] + bytes([1]) + frame[offset + 2:]
            short = enhanced(frame[:offset + 7], wire=len(frame))
            result = packet.analyze(section() + interface() + enhanced(control) + enhanced(invalid) + short)
            self.assertEqual(result["packets"], 3)
            self.assertFalse(result["flows"])
            self.assertIn("unsupported", result["warnings"][0])

    def test_one_minute_of_inactivity_starts_another_datagram_conversation(self):
        for frame in (echo(4), datagram()):
            capture = (section() + interface() + enhanced(frame) + enhanced(frame, stamp=59_000_000) +
                       enhanced(frame, stamp=119_000_000))
            self.assertEqual([f["duration"] for f in packet.analyze(capture)["flows"]], [59, 0])

    def test_ipv6_extension_headers_fragments_and_truncated_frames(self):
        src = bytes.fromhex("20010db8" + "00" * 12)
        ip = struct.pack("!IHBB16s16s", 6 << 28, 16, 0, 64, src, src[:-1] + b"\x01")
        frame = ip + bytes([17]) + bytes(7) + datagram()[20:]
        fragment = ip[:6] + bytes([44]) + ip[7:] + bytes.fromhex("1100000100000000") + datagram()[20:]
        result = packet.analyze(classic([frame, fragment, frame[:42], b""], 229))
        flow, = result["flows"]
        self.assertEqual((flow["local"], flow["remote"], flow["tx"]), ("2001:db8::", "2001:db8::1", 56))
        self.assertEqual(result["packets"], 4)
        self.assertIn("fragmented", result["warnings"][0])

    def test_section_byte_order_resolution_and_owner_are_local(self):
        first = (section() + interface() + block(0x80000001, struct.pack("<I", 11)
                 + option(2, b"Mail") + option(3, b"/secret")) +
                 enhanced(datagram(), option(0x8001, bytes(4)), stamp=1_000_000))
        second = (section(">") + interface(">", options=option(9, b"\x8a", ">") +
                  option(14, struct.pack(">q", 1), ">")) + enhanced(datagram(), stamp=512, order=">"))
        result = packet.analyze(first + second)
        self.assertEqual(result["duration"], .5)
        self.assertEqual([f["app"] for f in result["flows"]], ["Mail", "Unknown"])
        self.assertNotIn("secret", json.dumps(result))

    def test_overlapping_addresses_on_two_interfaces_do_not_share_a_flow_or_owner(self):
        table = block(0x80000001, struct.pack("<I", 11) + option(2, b"Mail"))
        capture = (section() + interface() + interface() + table +
                   enhanced(datagram(), option(0x8001, bytes(4))) +
                   enhanced(datagram(), index=1) + enhanced(datagram(reverse=True), index=1))
        flows = packet.analyze(capture)["flows"]
        self.assertEqual([(f["pid"], f["tx"], f["rx"]) for f in flows], [(11, 28, 0), (0, 28, 28)])

    def test_duplicate_or_malformed_process_start_time_invalidates_owner(self):
        for times in (option(9, bytes(8)) * 2, option(9, bytes(4))):
            entry = struct.pack("<I", 7) + option(2, b"Mail") + times
            table = block(0xbad, struct.pack("<III", 32622, 3, len(entry)) + entry)
            capture = section() + interface() + table + enhanced(datagram(), option(8, struct.pack("<II", 7, 0)))
            self.assertEqual(packet.analyze(capture)["flows"][0]["pid"], 0)

    def test_conflict_with_reversed_tuple_revokes_previously_seen_owner(self):
        sample = DEMO.read_bytes()
        reference = option(8, struct.pack("<II", 4243, 0))
        changed = sample.replace(reference, option(8, struct.pack("<II", 4242, 0)), 1)
        result = packet.analyze(changed)
        self.assertEqual(result["dns"][0]["app"], "Unknown")
        self.assertEqual(result["flows"][0]["pid"], 0)
        self.assertEqual(result["http"][0]["app"], "DemoBrowser")

    def test_process_paths_control_characters_commands_and_ambiguous_ids_do_not_escape(self):
        for name in (b"Browser", b"<secret>", b"C:\\secret", b"a\x00secret"):
            with self.subTest(name=name):
                entry = (struct.pack("<I", 7) + option(2, name) + option(3, b"secret") +
                         option(4, b"secret") + option(9, struct.pack("<Q", 1000)))
                table = block(0xbad, struct.pack("<III", 32622, 3, len(entry)) + entry)
                ref = option(8, struct.pack("<II", 7, 0))
                capture = (section() + interface() + table + enhanced(datagram(1), ref, stamp=0) +
                           enhanced(datagram(2), ref + ref, stamp=1) + enhanced(datagram(3), ref, stamp=2))
                result = packet.analyze(capture)
                self.assertNotIn("secret", json.dumps(result))
                self.assertEqual([f["pid"] for f in result["flows"]], [0, 0, 7 if name == b"Browser" else 0])

    def test_truncation_keeps_known_ip_bytes_and_skips_partial_dns(self):
        frame = datagram()[:2] + struct.pack("!H", 48) + datagram()[4:22] + struct.pack("!HHH", 53, 28, 0)
        result = packet.analyze(section() + interface() + enhanced(frame, wire=48))
        self.assertFalse(result["dns"])
        self.assertEqual(result["flows"][0]["tx"], 48)
        self.assertIn("shortened", result["warnings"][0])

    def test_simple_packets_omit_timing_and_skip_unrelated_blocks(self):
        capture = (section() + interface() + block(10, b"secret!!") +
                   block(3, struct.pack("<I", 28) + datagram()))
        result = packet.analyze(capture)
        self.assertEqual(result["packets"], 1)
        self.assertNotIn("secret", json.dumps(result))
        self.assertIn("timestamp", result["warnings"][0])

    def test_reused_tcp_tuple_starts_a_new_conversation(self):
        sample = HELLO.read_bytes()
        result = packet.analyze(sample + sample[24:])
        self.assertEqual([f["tx"] for f in result["flows"]], [340, 340])
        self.assertEqual(len(result["tls"]), 2)

    def test_invalid_lengths_mixed_interfaces_and_trailing_garbage(self):
        capture = section() + interface() + enhanced(datagram())
        for bad in (b"", b"secret", section(), section() + enhanced(datagram()), capture + interface(link=1),
                    capture[:-1], capture + b"secret", capture[:-4] + bytes(4),
                    section() + interface(options=struct.pack("<HH", 9, 8)) + enhanced(datagram()),
                    classic([datagram()])[:-1], classic([], 101), classic([datagram()], 999)):
            with self.subTest(length=len(bad)), self.assertRaises(ValueError) as error:
                packet.analyze(bad)
            self.assertNotIn("secret", str(error.exception))

    def test_limits_preserve_existing_conversations(self):
        capture = classic([datagram(), datagram(1), datagram(reverse=True)])
        with patch.object(packet, "MAX_FLOWS", 1):
            result = packet.analyze(capture)
            self.assertEqual(result["packets"], 3)
            self.assertEqual([f["rx"] for f in result["flows"]], [28])
            self.assertIn("first", result["warnings"][0])
        for limit in ("MAX_PACKETS", "MAX_INPUT"):
            with patch.object(packet, limit, 2), self.assertRaises(ValueError):
                packet.analyze(capture)


if __name__ == "__main__":
    unittest.main()
