"""Send ping messages with a limited reach on macOS. No administrator access needed."""

import ipaddress
import re
import secrets
import select
import socket
import struct
import subprocess
import time

from tracer import PROTOCOL_BYTES, Reply, network, origin  # noqa: F401

_ROUTE = "/sbin/route"
_ECHO = {4: 8, 6: 128}
_ANSWER = {4: 0, 6: 129}
_EXPIRED = {4: 11, 6: 3}
_UNREACHABLE = {4: 3, 6: 1}
_TUNNEL = re.compile(r"(utun|ipsec|ppp|tun|tap)\d+")


def _checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def message(version, ident, sequence):
    """Build one echo request. macOS adds the checksum itself for IPv6."""
    body = b"\0" * PROTOCOL_BYTES
    kind = _ECHO[version]
    plain = struct.pack("!BBHHH", kind, 0, 0, ident, sequence) + body
    return struct.pack("!BBHHH", kind, 0, _checksum(plain) if version == 4 else 0, ident, sequence) + body


def read(version, data, source, target, ident):
    """Return (sequence, sender, reached, refused) for an answer to our probe, or None.

    A socket also receives answers meant for other programs on this computer.
    """
    def echo(raw, kind):
        if len(raw) >= 8 and raw[0] == kind and struct.unpack("!H", raw[4:6])[0] == ident:
            return struct.unpack("!H", raw[6:8])[0]
        return None

    if version == 4:
        data = data[(data[0] & 15) * 4:] if data else b""  # The IP header comes first.
    source = source.partition("%")[0]
    if len(data) < 8:
        return None
    if data[0] == _ANSWER[version]:
        sequence = echo(data, _ANSWER[version])
        return (sequence, source, True, False) if sequence is not None and source == str(target) else None
    if data[0] not in (_EXPIRED[version], _UNREACHABLE[version]):
        return None
    # A router returns the start of the packet that it could not pass on.
    inner = data[8:]
    if len(inner) < (20 if version == 4 else 40):
        return None
    sent_to = inner[16:20] if version == 4 else inner[24:40]
    if sent_to != target.packed:
        return None
    sequence = echo(inner[(inner[0] & 15) * 4 if version == 4 else 40:], _ECHO[version])
    reached = source == str(target)
    return None if sequence is None else (sequence, source, reached, data[0] == _UNREACHABLE[version] and not reached)


class Line:
    """Probes to one address. Use it as a context manager."""

    def __init__(self, target):
        self.target = ipaddress.ip_address(str(target))
        self.version = self.target.version
        self.ident = secrets.randbelow(0xFFFF) + 1
        self.sent = {}  # Sequence number: (distance, time sent)
        self.socket = None

    def __enter__(self):
        family, protocol = ((socket.AF_INET, socket.IPPROTO_ICMP) if self.version == 4
                            else (socket.AF_INET6, socket.IPPROTO_ICMPV6))
        self.socket = socket.socket(family, socket.SOCK_DGRAM, protocol)
        self.socket.setblocking(False)
        return self

    def __exit__(self, *_):
        self.socket.close()

    def _send(self, ttl):
        level, option = ((socket.IPPROTO_IP, socket.IP_TTL) if self.version == 4
                         else (socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS))
        self.socket.setsockopt(level, option, ttl)
        sequence = len(self.sent) + 1
        self.sent = {**self.sent, sequence: (ttl, time.perf_counter())}
        self.socket.sendto(message(self.version, self.ident, sequence), (str(self.target), 0))

    def exchange(self, ttls, wait):
        waiting, replies = set(ttls), {}
        for ttl in ttls:
            self._send(ttl)
        end = time.perf_counter() + wait
        while waiting and (left := end - time.perf_counter()) > 0:
            if not select.select([self.socket], [], [], left)[0]:
                break
            try:
                data, source = self.socket.recvfrom(2048)
            except BlockingIOError:
                continue
            at = time.perf_counter()
            found = read(self.version, data, source[0], self.target, self.ident)
            if not found or found[0] not in self.sent:
                continue
            sequence, sender, reached, refused = found
            ttl, sent = self.sent[sequence]
            replies.setdefault(ttl, Reply(sender, (at - sent) * 1000, reached, refused))
            waiting.discard(ttl)
            if reached or refused:  # Everything further on gets the same answer.
                waiting -= {further for further in waiting if further > ttl}
        return replies


def tunnelled(address):
    """Tell whether the system sends this address into a VPN or another tunnel."""
    family = "-inet6" if ":" in str(address) else "-inet"
    try:
        found = subprocess.run([_ROUTE, "-n", "get", family, str(address)], capture_output=True,
                               text=True, timeout=3, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return False
    interface = re.search(r"^\s*interface:\s*(\S+)", found.stdout, re.M)
    return bool(interface and _TUNNEL.fullmatch(interface[1]))
