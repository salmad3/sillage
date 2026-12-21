"""Synthetic Ethernet captures for the full Packet Lab reader. No live sockets."""

import json
from struct import pack, unpack


_CLIENT = bytes((192, 0, 2, 10))
_SERVER = bytes((198, 51, 100, 17))
_CLIENT_MAC = bytes.fromhex("020000000001")
_SERVER_MAC = bytes.fromhex("020000000002")


def _checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(unpack(f"!{len(data) // 2}H", data))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return 65535 - total


class _Trace:
    def __init__(self):
        self.frames = []

    def capture(self):
        header = pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        return header + b"".join(
            pack("<IIII", 1700000000, i * 10000, len(frame), len(frame)) + frame
            for i, frame in enumerate(self.frames)
        )

    def _send(self, reverse, protocol, segment, split=0):
        src, dst = (_SERVER, _CLIENT) if reverse else (_CLIENT, _SERVER)
        ethernet = (_CLIENT_MAC + _SERVER_MAC if reverse else _SERVER_MAC + _CLIENT_MAC) + b"\x08\0"
        checksum_at = 16 if protocol == 6 else 6
        checksum = _checksum(src + dst + pack("!BBH", 0, protocol, len(segment)) + segment)
        segment = segment[:checksum_at] + pack("!H", checksum) + segment[checksum_at + 2:]
        # IPv4 fragment offsets count eight-byte blocks of the original datagram.
        ident = len(self.frames) + 1
        pieces = [(0x2000, segment[:split]), (split // 8, segment[split:])] if split else [(0, segment)]
        for offset, payload in pieces:
            ip = pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, offset, 64, protocol, 0, src, dst)
            ip = ip[:10] + pack("!H", _checksum(ip)) + ip[12:]
            self.frames.append(ethernet + ip + payload)

    def dialogue(self, port, turns):
        ports = (50000 + port, port)
        seq = [1000, 7000]

        def send(side, flags, data=b""):
            peer = 1 - side
            ack = seq[peer] if flags & 16 else 0
            header = pack("!HHIIBBHHH", ports[side], ports[peer], seq[side], ack, 80, flags, 32768, 0, 0)
            self._send(side, 6, header + data)
            seq[side] += len(data) + int(bool(flags & 3))

        send(0, 2)   # SYN
        send(1, 18)  # SYN, ACK
        send(0, 16)
        for side, data in turns:
            for at in range(0, len(data), 1400):
                send(side, 24, data[at:at + 1400])
                send(1 - side, 16)
        send(0, 17)  # FIN, ACK
        send(1, 17)
        send(0, 16)

    def fragmented_dns(self):
        question = b"\x06lookup\x07example\0\0\x01\0\x01"
        query = pack("!6H", 51, 0x0100, 1, 0, 0, 0) + question
        reply = pack("!6H", 51, 0x8180, 1, 1, 0, 0) + question
        reply += pack("!HHHIH", 0xc00c, 1, 1, 60, 4) + bytes((203, 0, 113, 28))
        self._send(0, 17, pack("!HHHH", 50053, 53, len(query) + 8, 0) + query)
        self._send(1, 17, pack("!HHHH", 53, 50053, len(reply) + 8, 0) + reply, split=32)


def captures():
    services = _Trace()
    services.dialogue(21, [
        (1, b"220 files.example ready\r\n"), (0, b"SYST\r\n"), (1, b"215 UNIX Type: L8\r\n"),
        (0, b"QUIT\r\n"), (1, b"221 Goodbye\r\n"),
    ])
    # A nonstandard SMTP port distinguishes protocol recognition from port lookup.
    services.dialogue(8025, [
        (1, b"220 mail.example ESMTP\r\n"), (0, b"EHLO client.example\r\n"),
        (1, b"250 mail.example\r\n"), (0, b"QUIT\r\n"), (1, b"221 Bye\r\n"),
    ])
    services.dialogue(110, [
        (1, b"+OK pop.example ready\r\n"), (0, b"CAPA\r\n"), (1, b"+OK capabilities\r\nTOP\r\n.\r\n"),
        (0, b"QUIT\r\n"), (1, b"+OK Bye\r\n"),
    ])
    # Zeek leaves a banner-only exchange unconfirmed.
    services.dialogue(22, [(1, b"SSH-2.0-ServerExample\r\n"), (0, b"SSH-2.0-ClientExample\r\n")])

    reassembly = _Trace()
    reassembly.fragmented_dns()
    body = b"example-body" * 1500
    reassembly.dialogue(80, [
        (0, b"POST /upload-test HTTP/1.1\r\nHost: upload.example\r\nContent-Length: " +
         str(len(body)).encode("ascii") + b"\r\n\r\n" + body),
        (1, b"HTTP/1.1 204 No Content\r\n\r\n"),
        (0, b"GET /after-prefix HTTP/1.1\r\nHost: next.example\r\n\r\n"),
        (1, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
    ])
    return {"protocols.pcap": services.capture(), "reassembly.pcap": reassembly.capture()}


def check_summary(name, result):
    """Verify the projections observed with the Mac reader. UIDs and log order can vary."""
    if name == "protocols.pcap":
        totals = 58, 3395, .57
        services = {
            21: ("TCP", "ftp", 372, 337),
            22: ("TCP", "", 263, 183),
            110: ("TCP", "pop3", 372, 338),
            8025: ("TCP", "smtp", 387, 331),
        }
        dns, http = [], []
    elif name == "reassembly.pcap":
        totals = 41, 20440, .40
        services = {53: ("UDP", "dns", 60, 76), 80: ("TCP", "http", 18925, 785)}
        dns = [dict(app="Unknown", query="lookup.example", answers=["203.0.113.28"], status="NOERROR")]
        http = [dict(app="Unknown", host="upload.example", method="POST", status=204),
                dict(app="Unknown", host="next.example", method="GET", status=200)]
    else:
        raise ValueError("Expected a synthetic capture name.")

    def compare(field, actual, expected):
        if actual != expected:
            raise AssertionError(f"{name} {field} differed from the reference. Expected {expected!r}, got {actual!r}")

    compare("totals", (result["packets"], result["bytes"], result["duration"]), totals)
    compare("count", len(result["flows"]), len(services))
    compare("services", {f["rport"]: (f["proto"], f["service"], f["tx"], f["rx"]) for f in result["flows"]},
            services)
    compare("dns", result["dns"], dns)
    compare("http", result["http"], http)
    compare("tls", result["tls"], [])
    text = json.dumps(result, allow_nan=False)
    for private in ("ServerExample", "ClientExample", "client.example", "/upload-test", "/after-prefix", "example-body"):
        if private in text:
            raise AssertionError("A raw protocol field leaked into the capture summary.")
