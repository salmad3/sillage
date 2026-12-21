"""Exercise the offline protocol projections with synthetic wire data."""

from ipaddress import ip_address
import json
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
from platforms.windows.protocols import Protocols


def flow(uid="a", proto="tcp", port=80):
    return dict(uid=uid, proto=proto, lport=55000, rport=port, host="", service="", app="Test")


def vector(data, width=2):
    return len(data).to_bytes(width, "big") + data


def dns(kind=1, answers=(), code=None, ident=17, name=b"\x01a\x07example\x00"):
    flags = 0x0100 if code is None else 0x8180 | code
    question = name + struct.pack("!HH", kind, 1)
    return struct.pack("!6H", ident, flags, 1, len(answers), 0, 0) + question + b"".join(answers)


def rr(kind, data, name=b"\xc0\x0c"):
    return name + struct.pack("!HHI", kind, 1, 60) + vector(data)


def tls(body):
    return b"\x16\x03\x03" + vector(body)


def hello(host=b"a.example", server=False):
    fields = b"\x03\x03" + bytes(32) + b"\x00"
    if server:
        fields += b"\x13\x01\x00"
        extensions = b"\x00\x2b" + vector(b"\x03\x04")
    else:
        fields += vector(b"\x13\x01") + b"\x01\x00"
        extensions = b"\x00\x00" + vector(vector(b"\x00" + vector(host)))
        extensions += b"\x00\x2b" + vector(b"\x02\x03\x04")
    return (b"\x02" if server else b"\x01") + vector(fields + vector(extensions), 3)


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.inspector = Protocols()

    def connected(self, target, client=0, server=0):
        self.inspector.observe(target, True, b"", (client - 1) & 0xffffffff, 2)
        self.inspector.observe(target, False, b"", (server - 1) & 0xffffffff, 18)
        return target

    def test_dns_matching_is_per_flow_and_owner_resolved_after_last_packet(self):
        one, two = flow("a", "udp", 53), flow("b", "udp", 53)
        for target in (one, two, one):
            self.inspector.observe(target, True, dns(), None, 0)
        alias = b"\x01b\xc0\x0e"
        answer = dns(answers=(rr(5, alias), rr(1, ip_address("192.0.2.4").packed, alias),
                              rr(16, b"private"), rr(1, bytes(4), b"\x01c\xc0\x0e")), code=0)
        self.inspector.observe(two, False, dns(code=3), None, 0)
        self.inspector.observe(one, False, answer, None, 0)
        two["app"] = "Unknown"
        self.assertEqual(self.inspector.records()["dns"], [
            dict(app="Test", query="a.example", answers=["192.0.2.4"], status="NOERROR"),
            dict(app="Unknown", query="a.example", answers=[], status="NXDOMAIN"),
        ])
        self.assertEqual((one["service"], one["host"]), ("dns", "a.example"))

    def test_dns_stream_handles_multiple_messages_and_rejects_txt_as_addresses(self):
        target = self.connected(flow(port=53), 123, 123)
        requests = vector(dns(28)) + vector(dns(16))
        replies = vector(dns(28, (rr(28, ip_address("2001:db8::5").packed),), 0))
        replies += vector(dns(16, (rr(16, b"192.0.2.1"), rr(1, bytes(4))), 0))
        for outgoing, stream in ((True, requests), (False, replies)):
            self.inspector.observe(target, outgoing, stream[:1], 123, 0)
            self.inspector.observe(target, outgoing, stream[1:], 124, 0)
        self.assertEqual([r["answers"] for r in self.inspector.records()["dns"]], [["2001:db8::5"], []])

    def test_malformed_dns_names_and_truncated_packets_are_never_projected(self):
        target = flow(proto="udp", port=53)
        for name in (b"\xc0\x0c", b"\xc0\x12", b"\xc0\x00", b"\x04oops\xc0\x0c",
                     b"\x05a/b@c\x00", (b"\x3f" + b"a" * 63) * 4 + b"\x00"):
            self.inspector.observe(target, True, dns(name=name), None, 0)
        packet = dns(1, (rr(1, bytes(4)),), 0)
        for size in range(len(packet)):
            self.inspector.observe(target, False, packet[:size], None, 0)
        self.assertFalse(self.inspector.records()["dns"])

    def test_dns_limit_still_allows_a_reply_to_an_earlier_request(self):
        target = flow(proto="udp", port=53)
        for i in range(300):
            self.inspector.observe(target, True, dns(ident=i), None, 0)
        self.inspector.observe(target, False, dns(code=3, ident=0), None, 0)
        rows = self.inspector.records()["dns"]
        self.assertEqual((len(rows), rows[0]["status"]), (250, "NXDOMAIN"))
        self.assertEqual(len(self.inspector.warnings), 1)

    def test_unsuccessful_dns_responses_do_not_supply_addresses(self):
        target = flow(proto="udp", port=53)
        for code in (2, 3):
            reply = dns(1, (rr(1, ip_address("192.0.2.99").packed),), code)
            self.inspector.observe(target, False, reply, None, 0)
        self.assertEqual([(r["status"], r["answers"]) for r in self.inspector.records()["dns"]],
                         [("SERVFAIL", []), ("NXDOMAIN", [])])

    def test_midstream_data_cannot_be_mistaken_for_application_headers(self):
        request = b"GET / HTTP/1.1\r\nHost: private.example\r\n\r\n"
        for port, data in ((80, request), (443, tls(hello())), (53, vector(dns()))):
            self.inspector.observe(flow(str(port), port=port), True, data, 123, 24)
        self.assertEqual(self.inspector.records(), dict(http=[], dns=[], tls=[]))
        target = flow("client")
        self.inspector.observe(target, True, request, 77, 2)
        self.inspector.observe(target, False, b"HTTP/1.1 200 OK\r\n\r\n", 300, 24)
        self.assertEqual(self.inspector.records()["http"][0]["status"], 0)

    def test_tls_offered_version_is_not_treated_as_negotiated(self):
        target = flow(port=443)
        hs = hello()
        data = tls(hs[:2]) + tls(hs[2:])
        self.inspector.observe(target, True, b"", 0xfffffff0, 2)
        self.inspector.observe(target, True, data[16:], 1, 24)
        self.inspector.observe(target, True, data[:23], 0xfffffff1, 24)
        self.inspector.observe(target, True, data, 0xfffffff1, 24)
        self.assertEqual(self.inspector.records()["tls"], [dict(app="Test", host="a.example", version="")])
        self.assertEqual((target["service"], target["host"]), ("ssl", "a.example"))
        self.assertFalse(self.inspector.warnings)

    def test_tls_version_from_server_and_sni_projection(self):
        target = self.connected(flow(port=8443), 11, 73)
        self.inspector.observe(target, True, tls(hello(b"user:secret@a.example/path")), 11, 0)
        self.inspector.observe(target, False, tls(hello(server=True)), 73, 0)
        self.assertEqual(self.inspector.records()["tls"], [dict(app="Test", host="", version="TLSv13")])

    def test_a_server_needs_a_complete_hello_to_identify_tls(self):
        self.inspector.observe(flow("incomplete"), False, b"\x16\x03", 80, 18)
        self.inspector.observe(flow("complete"), False, tls(hello(server=True)), 90, 18)
        self.assertEqual(self.inspector.records()["tls"], [dict(app="Test", host="", version="TLSv13")])

    def test_incomplete_or_ambiguous_stream_never_joins_across_gap(self):
        data = tls(hello())
        for i in range(len(data)):
            self.inspector.observe(flow(str(i)), True, data[:i], 0, 2)
        target = self.connected(flow("overlap"), 100)
        self.inspector.observe(target, True, data, 100, 0)
        self.inspector.observe(target, True, b"X", 121, 0)
        target = self.connected(flow("earlier"), 100)
        self.inspector.observe(target, True, data, 100, 0)
        self.inspector.observe(target, True, b"XX", 99, 0)
        target = self.connected(flow("gap"), 100)
        self.inspector.observe(target, True, data[:10], 100, 0)
        self.inspector.observe(target, True, data[10:], 111, 0)
        self.assertFalse(self.inspector.records()["tls"])
        self.assertTrue(self.inspector.warnings)

    def test_http_keepalive_no_body_or_request_target_in_output(self):
        target = self.connected(flow(), 11, 13)
        body = b"GET / HTTP/1.1\r\nHost: secret.example\r\n\r\n"
        requests = (b"POST /secret HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\nCookie: secret\r\n"
                    b"Content-Length: %d\r\n\r\n" % len(body)) + body
        requests += b"GET / HTTP/1.1\r\nHost: user:secret@a.example\r\n\r\n"
        responses = (b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 3\r\n\r\nabc"
                     b"HTTP/1.1 204 No Content\r\nSet-Cookie: secret\r\n\r\n")
        self.inspector.observe(target, True, requests, 11, 0)
        self.inspector.observe(target, False, responses, 13, 0)
        result = self.inspector.records()
        self.assertEqual(result["http"], [
            dict(app="Test", host="2001:db8::1", method="POST", status=201),
            dict(app="Test", host="", method="GET", status=204),
        ])
        self.assertNotIn("secret", json.dumps([target, result]))

    def test_http_unknown_body_boundaries_and_non_host_fields(self):
        for i, header in enumerate((b"Transfer-Encoding: chunked", b"Content-Length: -1", b"Upgrade: h2c")):
            data = b"GET / HTTP/1.1\r\nHost: a.example:80\r\n" + header + b"\r\n\r\n"
            data += b"GET / HTTP/1.1\r\nHost: secret.example\r\n\r\n"
            self.inspector.observe(flow(str(i)), True, data, 11, 2)
        self.inspector.observe(flow("x"), True, b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 11, 2)
        self.inspector.observe(flow("y"), True, b"GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n", 11, 2)
        self.assertEqual(self.inspector.records()["http"], [
            dict(app="Test", host="a.example", method="GET", status=0)
        ] * 3)


if __name__ == "__main__":
    unittest.main()
