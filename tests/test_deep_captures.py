"""Check the synthetic captures used on both desktop platforms."""

from pathlib import Path
from struct import unpack_from
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "qa"))
from deep_captures import captures


class FixtureTests(unittest.TestCase):
    def frames(self, capture):
        self.assertEqual(unpack_from("<IHH", capture), (0xa1b2c3d4, 2, 4))
        offset = 24
        while offset < len(capture):
            _, micros, size, original = unpack_from("<4I", capture, offset)
            offset += 16
            frame = capture[offset:offset + size]
            self.assertLess(micros, 1_000_000)
            self.assertEqual(size, original)
            self.assertEqual(len(frame), 14 + unpack_from("!H", frame, 16)[0])
            yield frame
            offset += size
        self.assertEqual(offset, len(capture))

    def test_capture_sizes_include_ethernet_and_exclude_record_headers(self):
        samples = captures()
        self.assertEqual(samples, captures())
        for name, totals in [("protocols.pcap", (58, 3395)), ("reassembly.pcap", (41, 20440))]:
            frames = list(self.frames(samples[name]))
            self.assertEqual((len(frames), sum(map(len, frames))), totals)

    def test_dns_reply_is_fragmented_and_second_request_is_beyond_the_prefix(self):
        packets = [frame[14:] for frame in self.frames(captures()["reassembly.pcap"])]
        dns = [ip for ip in packets if ip[9] == 17]
        self.assertEqual([unpack_from("!H", ip, 6)[0] for ip in dns], [0, 0x2000, 4])
        self.assertEqual(dns[1][4:6], dns[2][4:6])
        uploads = b"".join(ip[40:] for ip in packets if ip[9] == 6 and unpack_from("!H", ip, 22)[0] == 80)
        self.assertGreater(uploads.index(b"GET /after-prefix"), 16 * 1024)
        self.assertEqual(uploads.count(b"example-body"), 1500)


if __name__ == "__main__":
    unittest.main()
