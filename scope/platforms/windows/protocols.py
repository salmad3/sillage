"""Bounded, offline DNS, HTTP/1 and TLS metadata for Windows Packet Lab."""

from ipaddress import ip_address
import re

_PREFIX = 16 * 1024
_EVENTS = 250
_RCODE = ("NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED",
          "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE")
_TLS = {0x0300: "SSLv3", 0x0301: "TLSv10", 0x0302: "TLSv11", 0x0303: "TLSv12", 0x0304: "TLSv13"}


class _Reader:
    """Nested length-prefixed fields may never read past their enclosing field."""

    def __init__(self, data):
        self.data = data
        self.pos = 0

    def __bool__(self):
        return self.pos < len(self.data)

    def take(self, size):
        start = self.pos
        self.pos += size
        if self.pos > len(self.data):
            raise ValueError
        return self.data[start:self.pos]

    def number(self, size=2):
        return int.from_bytes(self.take(size), "big")

    def vector(self, size=2):
        return self.take(self.number(size))


def _hostname(raw):
    if re.fullmatch(rb"[a-zA-Z0-9_.-]{1,254}", raw):
        return raw.decode("ascii")
    return ""


def _name(reader, names):
    # A pointer can only reference an already decoded label boundary. This
    # rules out cycles and pointers into unrelated resource record data.
    labels = []
    suffix = b""
    while True:
        start = reader.pos
        size = reader.number(1)
        if not size:
            break
        if size >= 192:
            pointer = (size & 63) * 256 + reader.number(1)
            if pointer not in names:
                raise ValueError
            suffix = names[pointer]
            break
        if size > 63 or len(labels) >= 127:
            raise ValueError
        label = reader.take(size)
        if not re.fullmatch(rb"[a-zA-Z0-9_-]+", label):
            raise ValueError
        labels.append((start, label))
    for offset, label in reversed(labels):
        suffix = label + b"." + suffix if suffix else label
        if len(suffix) > 253:
            raise ValueError
        names[offset] = suffix
    return suffix.lower().decode("ascii")


def _dns(data):
    reader = _Reader(data)
    ident, flags = reader.number(), reader.number()
    if flags & 0x7800 or reader.number() != 1:
        raise ValueError
    count = reader.number()
    reader.take(4)
    names = {}
    query, kind = _name(reader, names), reader.number()
    if not query or reader.number() != 1:
        raise ValueError
    response, code = bool(flags & 0x8000), flags & 15
    status = _RCODE[code] if response and code < len(_RCODE) else ""
    answers = []
    # Only follow the answer chain for an Internet address question. In
    # particular, never stringify TXT data, even if it looks like an IP.
    if response and code == 0 and not flags & 0x0200 and kind in (1, 28):
        aliases = {query}
        for _ in range(min(count, 32)):
            owner = _name(reader, names)
            record, family = reader.number(), reader.number()
            reader.take(4)
            size = reader.number()
            if owner in aliases and family == 1 and record == 5:
                end = reader.pos + size
                aliases.add(_name(reader, names))
                if reader.pos != end:
                    raise ValueError
            else:
                raw = reader.take(size)
                if owner in aliases and family == 1 and record == kind and size == (4 if kind == 1 else 16):
                    answers.append(str(ip_address(raw)))
    return (ident, query, kind), response, dict(query=query, answers=answers, status=status)


def _hello(stream, client):
    """Read one plaintext hello, including a handshake split across TLS records."""
    records = _Reader(stream)
    message = bytearray()
    while records:
        if records.number(1) != 22 or records.number() not in _TLS:
            raise ValueError
        message.extend(records.vector())
        if len(message) >= 4 and len(message) >= 4 + int.from_bytes(message[1:4], "big"):
            break
    handshake = _Reader(bytes(message))
    if handshake.number(1) != (1 if client else 2):
        raise ValueError
    hello = _Reader(handshake.vector(3))
    version = hello.number()
    hello.take(32)
    if version not in _TLS or len(hello.vector(1)) > 32:
        raise ValueError
    if client:
        suites = hello.vector()
        if not suites or len(suites) % 2 or not hello.vector(1):
            raise ValueError
    else:
        hello.take(3)
    host = ""
    extensions = _Reader(hello.vector() if hello else b"")
    seen = set()
    while extensions:
        tag, value = extensions.number(), extensions.vector()
        if tag in seen:
            raise ValueError
        seen.add(tag)
        if client and tag == 0:
            sni = _Reader(value)
            names = _Reader(sni.vector())
            if sni or names.number(1) != 0:
                raise ValueError
            host = _hostname(names.vector())
            if names:
                raise ValueError
        if not client and tag == 43:
            # The TLS 1.3 server selects its version in supported_versions.
            if len(value) != 2 or int.from_bytes(value, "big") < 0x0304:
                raise ValueError
            version = int.from_bytes(value, "big")
    if hello:
        raise ValueError
    return host if client else _TLS.get(version, "")


def _authority(raw):
    if len(raw) > 261:
        return ""
    host = re.sub(rb":[0-9]{1,5}$", b"", raw)
    if re.fullmatch(rb"\[[0-9a-fA-F:.]+\]", host):
        try:
            return str(ip_address(host[1:-1].decode("ascii")))
        except ValueError:
            return ""
    return _hostname(host)


def _headers(data, start):
    end = data.index(b"\r\n\r\n", start)
    first, *lines = data[start:end].split(b"\r\n")
    fields = {}
    for line in lines:
        key, sep, value = line.partition(b":")
        key = key.lower()
        if not sep or not re.fullmatch(rb"[!-9;-~]+", key) or re.search(rb"[\r\n\x00]", value):
            raise ValueError
        if key in (b"host", b"content-length", b"transfer-encoding", b"upgrade"):
            if key in fields:
                raise ValueError
            fields[key] = value.strip(b" \t")
    return first, fields, end + 4


def _next(fields, start, limit, request):
    # Never search a body for the next header. Stop at unknown boundaries.
    if b"transfer-encoding" in fields or b"upgrade" in fields:
        return limit
    length = fields.get(b"content-length", b"0" if request else b"")
    return start + int(length) if re.fullmatch(rb"[0-9]{1,10}", length) else limit


def _http(requests, responses):
    client = server = 0
    while client < len(requests):
        line, fields, start = _headers(requests, client)
        match = re.fullmatch(rb"(GET|POST|HEAD|DELETE|OPTIONS|PUT|PATCH|CONNECT|TRACE) [!-~]+ HTTP/1\.[01]", line)
        if not match:
            return
        method = match[1].decode("ascii")
        status = 0
        while server < len(responses):
            try:
                reply, headers, body = _headers(responses, server)
            except ValueError:
                server = len(responses)
                break
            code = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?", reply)
            if not code:
                server = len(responses)
                break
            number = int(code[1])
            server = body
            if number < 200 and number != 101:
                continue
            status = number
            if method != "HEAD" and number not in (204, 304):
                server = _next(headers, body, len(responses), False)
            break
        yield dict(host=_authority(fields.get(b"host", b"")), method=method, status=status)
        if method == "CONNECT" or status == 101:
            return
        client = _next(fields, start, len(requests), True)


class _Prefix:
    """A SYN anchors each direction. Midstream payloads could be body data."""

    def __init__(self):
        self.base = None
        self.data = bytearray()
        self.present = bytearray()
        self.conflict = False

    def add(self, payload, sequence, flags):
        syn = bool(flags & 2)
        if self.conflict or not (payload or syn):
            return
        sequence = (sequence + syn) & 0xffffffff
        if syn and self.base is None:
            self.base = sequence
        if self.base is None:
            return
        if syn and self.base != sequence:
            self.conflict = True
            return
        start = (sequence - self.base) & 0xffffffff
        # A segment starting before the prefix may still overlap its bytes.
        if start >= 1 << 31:
            payload = payload[(1 << 32) - start:]
            start = 0
        if start >= _PREFIX or not payload:
            return
        payload = payload[:_PREFIX - start]
        end = start + len(payload)
        if self.present.find(b"\1", start, end) >= 0:
            for offset, value in enumerate(payload[:len(self.data) - start], start):
                if self.present[offset] and self.data[offset] != value:
                    self.conflict = True
                    return
        if end > len(self.data):
            fill = bytes(end - len(self.data))
            self.data.extend(fill)
            self.present.extend(fill)
        self.data[start:end] = payload
        self.present[start:end] = b"\1" * len(payload)

    def contiguous(self):
        if self.conflict:
            raise ValueError
        gap = self.present.find(b"\0")
        return bytes(self.data if gap < 0 else self.data[:gap])


class Protocols:
    def __init__(self):
        self.warnings = []
        self._events = {"dns": [], "tls": [], "http": []}
        self._tcp = {}
        self._pending = {}

    def _warn(self, message):
        if message not in self.warnings:
            self.warnings.append(message)

    def _add(self, flow, protocol, row):
        flow["service"] = "ssl" if protocol == "tls" else protocol
        flow["host"] = flow["host"] or row.get("host") or row.get("query", "")
        events = self._events[protocol]
        if len(events) == _EVENTS:
            self._warn(f"Showing the first {_EVENTS} {protocol.upper()} records.")
            return False
        events.append((flow, row))
        return True

    def _question(self, flow, outgoing, data):
        try:
            key, response, row = _dns(data)
        except ValueError:
            return
        key = (flow["uid"], outgoing != response, key)
        if key in self._pending:
            if response:
                self._pending.pop(key).update(row)
        elif self._add(flow, "dns", row) and not response:
            self._pending[key] = row

    def observe(self, flow, outgoing, payload, sequence, flags):
        if flow["proto"].lower() == "udp":
            if 53 in (flow["lport"], flow["rport"]):
                self._question(flow, outgoing, payload)
        elif flow["proto"].lower() == "tcp":
            if flow["uid"] not in self._tcp:
                self._tcp[flow["uid"]] = (flow, _Prefix(), _Prefix())
            _, client, server = self._tcp[flow["uid"]]
            (client if outgoing else server).add(payload, sequence, flags)

    def _inspect(self, flow, client, server):
        if 53 in (flow["lport"], flow["rport"]):
            for outgoing, stream in ((True, client), (False, server)):
                reader = _Reader(stream)
                while reader:
                    self._question(flow, outgoing, reader.vector())
        elif client.startswith(b"\x16\x03") or server.startswith(b"\x16\x03"):
            try:
                host = _hello(client, True)
            except ValueError:
                host = None
            try:
                version = _hello(server, False)
            except ValueError:
                version = None
            if host is not None or version is not None:
                self._add(flow, "tls", dict(host=host or "", version=version or ""))
        else:
            for row in _http(client, server):
                if not self._add(flow, "http", row):
                    break

    def records(self):
        for flow, outgoing, incoming in self._tcp.values():
            if outgoing.conflict or incoming.conflict or 0 in outgoing.present or 0 in incoming.present:
                self._warn("Missing or conflicting TCP segments may limit protocol details.")
            try:
                self._inspect(flow, outgoing.contiguous(), incoming.contiguous())
            except ValueError:
                # A truncated or unsupported protocol leaves the flow intact.
                continue
        self._tcp.clear()
        # Process metadata can become ambiguous on a later packet.
        return {name: [dict(row, app=flow["app"]) for flow, row in entries]
                for name, entries in self._events.items()}
