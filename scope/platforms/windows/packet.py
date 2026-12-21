"""Bounded offline PCAP and PCAPNG reader. Only projected metadata leaves the worker."""

from ipaddress import ip_address
import struct

if __package__:
    from .protocols import Protocols
else:
    from protocols import Protocols

MAX_INPUT = 50 * 1024 ** 2
MAX_PACKETS = 250_000
MAX_FLOWS = 1_000
UNKNOWN = ("Unknown", 0)
NS = 1_000_000_000
SECTION = b"\x0a\x0d\x0d\x0a"
CLASSIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", NS), b"\xa1\xb2\x3c\x4d": (">", NS),
}


class CaptureError(ValueError):
    """Safe, fixed messages for the application. Never include input data."""


def _require(valid):
    if not valid:
        raise CaptureError("Invalid or incomplete capture. Select a complete PCAP or PCAPNG file.")


def _link(kind, previous=None):
    if kind not in (0, 1, 101, 108, 113, 228, 229, 276):
        raise CaptureError("Unsupported link type. Export Ethernet, loopback, raw IP or Linux cooked packets.")
    if previous is not None and kind != previous:
        raise CaptureError("Mixed link types are unsupported. Export one interface.")
    return kind


def _classic(data, order, resolution):
    _require(len(data) >= 24)
    major, minor, snap, network = struct.unpack_from(order + "HH8xII", data, 4)
    _require((major, minor) == (2, 4) and snap)
    link = _link(network & 0xffff)
    pos = 24
    while pos < len(data):
        _require(pos + 16 <= len(data))
        seconds, fraction, size, wire = struct.unpack_from(order + "IIII", data, pos)
        pos += 16
        _require(fraction < resolution and size <= min(snap, wire, len(data) - pos))
        stamp = seconds * NS + fraction * (NS // resolution)
        yield (0, 0), link, stamp, wire, data[pos:pos + size], None
        pos += size


def _options(data, order):
    pos = 0
    while pos < len(data):
        _require(pos + 4 <= len(data))
        code, size = struct.unpack_from(order + "HH", data, pos)
        pos += 4
        if not code:
            _require(size == 0 and pos == len(data))
            break
        _require(pos + size <= len(data))
        yield code, data[pos:pos + size]
        pos += (size + 3) & ~3


def _process(body, order):
    _require(len(body) >= 4)
    pid, = struct.unpack_from(order + "I", body)
    name = start = None
    for code, value in _options(body[4:], order):
        if code == 2:
            # The other fields may contain paths, command lines and user names.
            if name is not None or not 1 <= len(value) <= 384:
                return UNKNOWN, 0
            name = bytes(value).decode("utf-8", "replace")
        elif code == 9:
            if start is not None or len(value) != 8:
                return UNKNOWN, 0
            start, = struct.unpack(order + "Q", value)
    if (not pid or not name or not name.isprintable() or len(name) > 96
            or any(c in name for c in ',/\\@<>:"|?*\ufffd')):
        return UNKNOWN, 0
    return (name, pid), start or 0


def _owner(options, order, stamp, processes, darwin):
    result = None
    for code, value in _options(options, order):
        if code == 8:
            if len(value) != 8:
                return UNKNOWN
            pid, = struct.unpack_from(order + "I", value)
            candidate, start = processes.get(pid, (UNKNOWN, 0))
            if start > stamp:
                candidate = UNKNOWN
        elif code in (0x8001, 0x8003):
            if len(value) != 4:
                return UNKNOWN
            index, = struct.unpack(order + "I", value)
            candidate = darwin[index] if index < len(darwin) else UNKNOWN
        else:
            continue
        result = candidate if result is None else UNKNOWN
    return result


def _pcapng(data):
    pos = section = 0
    link = end = None
    while pos < len(data):
        _require(pos + 12 <= len(data))
        if data[pos:pos + 4] == SECTION:
            _require(end is None or end == pos)
            section += 1
            order = "<" if data[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces, processes, darwin = [], {}, []
        kind, size = struct.unpack_from(order + "II", data, pos)
        _require(size >= 12 and size % 4 == 0 and pos + size <= len(data))
        body = data[pos + 8:pos + size - 4]
        pos += size
        _require(struct.unpack_from(order + "I", data, pos - 4)[0] == size)
        if kind == 0x0a0d0d0a:
            _require(len(body) >= 16)
            magic, major, length = struct.unpack_from(order + "IH2xq", body)
            _require(magic == 0x1a2b3c4d and major == 1 and -1 <= length <= len(data) - pos)
            end = None if length == -1 else pos + length
        elif kind == 1:
            _require(len(body) >= 8 and len(interfaces) < 4096)
            network, snap = struct.unpack_from(order + "H2xI", body)
            link = _link(network, link)
            resolution, offset = 1_000_000, 0
            for code, value in _options(body[8:], order):
                if code == 9:
                    _require(len(value) == 1)
                    power = value[0]
                    resolution = 2 ** (power & 127) if power & 128 else 10 ** power
                elif code == 14:
                    _require(len(value) == 8)
                    offset = struct.unpack(order + "q", value)[0] * NS
            interfaces.append((snap, resolution, offset))
        elif kind == 0x80000001:
            _require(len(darwin) < 65_536)
            darwin.append(_process(body, order)[0])
        elif kind in (0xbad, 0x40000bad) and len(body) >= 12:
            # Wireshark custom block. Only the PEN uses the section byte order.
            if struct.unpack_from(order + "I", body)[0] != 32622:
                continue
            entry, length = struct.unpack_from("<II", body, 4)
            if entry == 3:
                _require(length <= len(body) - 12 and len(processes) < 65_536)
                owner, start = _process(body[12:12 + length], "<")
                pid, = struct.unpack_from("<I", body, 12)
                processes[pid] = owner, start
        elif kind == 3:
            _require(interfaces and len(body) >= 4)
            wire, = struct.unpack_from(order + "I", body)
            captured = min(interfaces[0][0] or wire, wire)
            _require(len(body) == 4 + ((captured + 3) & ~3))
            yield (section, 0), link, None, wire, body[4:4 + captured], None
        elif kind in (2, 6):
            _require(len(body) >= 20)
            fmt = "H2xIIII" if kind == 2 else "IIIII"
            index, high, low, captured, wire = struct.unpack_from(order + fmt, body)
            _require(index < len(interfaces))
            snap, resolution, offset = interfaces[index]
            _require(captured <= min(snap or wire, wire, len(body) - 20))
            stamp = offset + ((high << 32) + low) * NS // resolution
            options = body[20 + ((captured + 3) & ~3):]
            owner = _owner(options, order, stamp, processes, darwin) if kind == 6 else None
            yield (section, index), link, stamp, wire, body[20:20 + captured], owner
    _require(end is None or end == pos)


def _ip(link, frame):
    # Return offset and expected version so a bad link header cannot turn
    # arbitrary padding or non-IP traffic into a valid-looking IP address.
    if link in (101, 228, 229):
        return 0, {101: frame[0] >> 4, 228: 4, 229: 6}[link]
    if link in (0, 108):
        family = int.from_bytes(frame[:4], "big")
        if link == 0 and family > 255:
            family = int.from_bytes(frame[:4], "little")
        return 4, 4 if family == 2 else 6 if family in (10, 23, 24, 28, 30) else None
    pos, offset = {1: (14, 12), 113: (16, 14), 276: (20, 0)}[link]
    kind, = struct.unpack_from("!H", frame, offset)
    while kind in (0x8100, 0x88a8, 0x9100) and pos <= 32:
        kind, = struct.unpack_from("!H", frame, pos + 2)
        pos += 4
    return pos, {0x0800: 4, 0x86dd: 6}.get(kind)


def _transport(link, frame, wire):
    offset, version = _ip(link, frame)
    ip = frame[offset:]
    if version is None or ip[0] >> 4 != version:
        return
    if version == 4:
        length, fragments, kind, src, dst = struct.unpack_from("!2xH2xH1xB2x4s4s", ip)
        pos = (ip[0] & 15) * 4
        if pos < 20 or fragments & 0x3fff:
            return
    elif version == 6:
        length, kind, src, dst = struct.unpack_from("!4xHB1x16s16s", ip)
        length += 40
        pos = 40
        for _ in range(8):
            if kind == 44:
                if struct.unpack_from("!H", ip, pos + 2)[0]:
                    return
                size = 8
            elif kind == 51:
                size = (ip[pos + 1] + 2) * 4
            elif kind in (0, 43, 60):
                size = (ip[pos + 1] + 1) * 8
            else:
                break
            kind, pos = ip[pos], pos + size
    else:
        return
    if length > wire - offset:
        return
    segment = ip[pos:length]
    if kind == 6:
        sport, dport, seq, words, flags = struct.unpack_from("!HHI4xBB", segment)
        start = (words >> 4) * 4
        if start < 20 or start > len(segment):
            return
        proto = "tcp"
    elif kind == 17:
        sport, dport, size = struct.unpack_from("!HHH", segment)
        if size < 8 or size != length - pos or len(segment) < 8:
            return
        proto, start, seq, flags = "udp", 8, None, 0
    elif (version, kind) in ((4, 1), (6, 58)):
        # Match Zeek's convention of putting echo message types in the
        # port fields. The identifier separates concurrent senders on
        # the same interface but never crosses the projection boundary.
        request, reply = (8, 0) if version == 4 else (128, 129)
        message, code, identifier = struct.unpack_from("!BB2xH2x", segment)
        if code or message not in (request, reply):
            return
        peer = reply if message == request else request
        return "icmp", (src, message, identifier), (dst, peer, identifier), length, b"", None, 0
    else:
        return
    payload = bytes(segment[start:]) if length <= len(ip) else b""
    return proto, (src, sport), (dst, dport), length, payload, seq, flags


class _Conversation:
    def __init__(self, uid, proto, a, b, flags):
        self.initiator, peer = (b, a) if flags & 0x12 == 0x12 else (a, b)
        self.flow = dict(uid=str(uid), app="Unknown", pid=0, proto=proto,
                         local=str(ip_address(self.initiator[0])), lport=self.initiator[1],
                         remote=str(ip_address(peer[0])), rport=peer[1], service="", host="",
                         tx=0, rx=0, state="S0", duration=0.0)
        self.start = self.end = self.syn = self.owner = None
        self.flags = [0, 0]

    def reused(self, stamp, seq, flags, source):
        if seq is None:
            return stamp is not None and self.end is not None and stamp - self.end >= 60 * NS
        return (flags & 0x12 == 2 and
                (seq != self.syn or self.initiator != source or any(f & 5 for f in self.flags)))

    def record(self, source, length, seq, flags, stamp, owner):
        outgoing = source == self.initiator
        self.flow["tx" if outgoing else "rx"] += length
        # Include the closing FIN in the duration, but not a trailing ACK.
        closed = self.flags[0] & self.flags[1] & 1
        if stamp is not None and not closed:
            self.start = stamp if self.start is None else min(self.start, stamp)
            self.end = stamp if self.end is None else max(self.end, stamp)
        if owner is not None:
            self.owner = owner if self.owner is None or self.owner == owner else UNKNOWN
            self.flow["app"], self.flow["pid"] = self.owner
        if flags & 0x12 == 2:
            self.syn = seq
        self.flags[int(not outgoing)] |= flags
        return outgoing

    def project(self):
        flow = self.flow
        flow["proto"] = flow["proto"].upper()
        if self.start is not None:
            flow["duration"] = round((self.end - self.start) / NS, 6)
        sent, reply = self.flags
        if flow["proto"] == "UDP":
            flow["state"] = "SF" if flow["rx"] else "S0"
        elif sent & 4 or reply & 4:
            flow["state"] = "RSTO" if sent & 4 else "RSTR"
        elif sent & reply & 1:
            flow["state"] = "SF"
        elif flow["proto"] == "ICMP" or self.syn is None:
            flow["state"] = "OTH"
        elif flow["rx"]:
            flow["state"] = "S2" if sent & 1 else "S3" if reply & 1 else "S1"
        return flow


def analyze(data):
    if len(data) > MAX_INPUT:
        raise CaptureError("Select a capture of at most 50 MiB.")
    magic = bytes(data[:4])
    _require(magic in CLASSIC or magic == SECTION)
    frames = _pcapng(memoryview(data)) if magic == SECTION else _classic(memoryview(data), *CLASSIC[magic])
    inspector = Protocols()
    current, conversations, warnings = {}, [], []
    first = last = None
    packets = total = skipped = truncated = untimed = 0
    limited = False
    for interface, link, stamp, wire, frame, owner in frames:
        packets += 1
        if packets > MAX_PACKETS:
            raise CaptureError("Select a capture with at most 250,000 packets.")
        total += wire
        truncated += len(frame) < wire
        if stamp is None:
            untimed += 1
        else:
            first = stamp if first is None else min(stamp, first)
            last = stamp if last is None else max(stamp, last)
        try:
            segment = _transport(link, frame, wire)
        except (IndexError, struct.error):
            segment = None
        if not segment:
            skipped += 1
            continue
        proto, a, b, length, payload, seq, flags = segment
        key = (interface, proto, min(a, b), max(a, b))
        conn = current.get(key)
        if conn is None or conn.reused(stamp, seq, flags, a):
            if len(conversations) == MAX_FLOWS:
                current.pop(key, None)
                limited = True
                continue
            conn = _Conversation(len(conversations) + 1, proto, a, b, flags)
            current[key] = conn
            conversations.append(conn)
        outgoing = conn.record(a, length, seq, flags, stamp, owner)
        if proto != "icmp":
            inspector.observe(conn.flow, outgoing, payload, seq, flags)
    if not packets:
        raise CaptureError("Select a capture with at least one packet.")
    records = inspector.records()
    flows = [c.project() for c in conversations]
    if limited:
        warnings.append("Showing the first 1,000 connections.")
    if skipped:
        warnings.append(f"Incomplete, fragmented or unsupported packets excluded from connections: {skipped:,}.")
    if truncated:
        warnings.append(f"Packets shortened by the capture: {truncated:,}. Protocol details may be incomplete.")
    if untimed:
        warnings.append("Some packets have no timestamp. Durations use only timed packets.")
    if any(c.flow["proto"] == "TCP" and c.syn is None for c in conversations):
        warnings.append("Some TCP connections lack an opening SYN. Check the endpoints before relying on direction.")
    if not flows:
        warnings.append("No supported TCP, UDP or ICMP echo traffic was found.")
    elif all(not flow["pid"] for flow in flows):
        warnings.append("No unambiguous process metadata was available. App names are unknown.")
    elif any(not flow["pid"] for flow in flows):
        warnings.append("Some connections have missing or conflicting process metadata.")
    warnings.extend(inspector.warnings)
    duration = round((last - first) / NS, 6) if first is not None else 0.0
    return dict(packets=packets, bytes=total, duration=duration, flows=flows, warnings=warnings, **records)
