"""MCP over stdio. The desktop alone opens history and authorizes reads."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import sys
import threading

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agent_ipc
import agent_tools


MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
PREFIX = "io.modelcontextprotocol/"
INFO = {"name": "sillage-workbench", "version": "1.0.0"}
CAPABILITIES = {"tools": {}}
MAX_LINE = 64 * 1024
MAX_RESPONSE = 320 * 1024  # The same result can appear as JSON and as text.
MAX_ACTIVE = 4
UNAVAILABLE = "Open Sillage and enable Agent access before requesting a connection."


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _invalid(value):
    raise ValueError


def _json(value):
    return json.dumps(value, allow_nan=False, ensure_ascii=False, separators=(",", ":"))


def _error(code, message, **details):
    return {"error": dict(code=code, message=message, **details)}


def _result(version, **body):
    if version == MODERN:
        body.update(resultType="complete", _meta={PREFIX + "serverInfo": INFO})
    return {"result": body}


def _failure(version, message):
    return _result(version, content=[dict(type="text", text=message)], isError=True)


def _identifier(value):
    return (type(value) is int and value.bit_length() <= 64 or
            type(value) is str and len(value) <= 256 and value.isprintable())


class Adapter:
    def __init__(self, client, base, writer):
        self.client = client
        self.base = base
        self.writer = writer
        self.token = secrets.token_hex(32)
        self.requested_access = False
        self.legacy = None
        self.ready = False
        self.lock = threading.Lock()
        self.active = {}

    def send(self, identifier, reply):
        # Lock held by the reader or a completing worker. Never print an
        # exception, IPC address, credential or request to either stream.
        envelope = dict(jsonrpc="2.0", id=identifier)
        try:
            data = _json(dict(envelope, **reply)).encode("utf-8")
            if len(data) > MAX_RESPONSE:
                raise ValueError
        except (ValueError, TypeError, RecursionError):
            data = _json(dict(envelope, **_error(-32603, "Invalid server response"))).encode()
        self.writer.write(data + b"\n")
        self.writer.flush()

    def call(self, version, request):
        try:
            answer = agent_ipc.call(self.base, request)
            if not isinstance(answer, dict):
                raise ValueError
            text = _json(answer)
            if request["token"] in text:
                raise ValueError
            if "error" in answer:
                if not isinstance(answer["error"], str):
                    raise ValueError
                return _failure(version, answer["error"])
            result = _result(version, content=[dict(type="text", text=text)], isError=False)
            if version >= "2025-06-18":
                result["result"]["structuredContent"] = answer
            return result
        except (OSError, EOFError, TypeError, ValueError, RecursionError):
            return _failure(version, UNAVAILABLE)

    def complete(self, identifier, version, request):
        result = self.call(version, request)
        with self.lock:
            if self.active.pop(identifier) is not None:
                self.send(identifier, result)

    def tool(self, pool, identifier, version, params):
        name, args = params.get("name"), params.get("arguments", {})
        if (set(params) - {"name", "arguments", "_meta"} or not isinstance(name, str)
                or not any(tool["name"] == name for tool in agent_tools.TOOLS)):
            return _error(-32602, "Unknown tool or unsupported parameters")
        if not isinstance(args, dict) or not agent_tools.valid(name, args):
            return _failure(version, "Invalid tool arguments. Check the input schema.")
        # One slot per worker. Never build a queue of reads to run after
        # a change of permissions. Approval belongs to this process alone.
        # Disconnect must be able to interrupt even a full pool of reads.
        if len(self.active) >= MAX_ACTIVE + int(name == "sillage_disconnect"):
            return _failure(version, "Too many simultaneous requests. Retry after a response.")
        request = dict(token=self.token, client=self.client, tool=name, arguments=args)
        if name == "sillage_disconnect":
            self.token = secrets.token_hex(32)
            self.requested_access = False
            for key, interrupted in self.active.items():
                if interrupted:
                    self.send(key, _failure(interrupted, "Access ended before the read finished."))
                    self.active[key] = None
        elif name == "sillage_access":
            self.requested_access = True
        self.active[identifier] = version
        pool.submit(self.complete, identifier, version, request)

    def request(self, pool, identifier, method, params):
        # The modern protocol carries its version on each request. Older
        # clients negotiate once and then send notifications/initialized.
        invalid = _error(-32602, "Invalid parameters")
        meta = params.get("_meta", {})
        if not isinstance(meta, dict):
            return invalid
        if method == "initialize":
            version = params.get("protocolVersion")
            if (self.legacy or not isinstance(version, str)
                    or not isinstance(params.get("capabilities"), dict)
                    or not isinstance(params.get("clientInfo"), dict)):
                return invalid
            self.legacy = version if version in LEGACY else LEGACY[0]
            return _result(self.legacy, protocolVersion=self.legacy, capabilities=CAPABILITIES,
                           serverInfo=INFO)
        version = meta.get(PREFIX + "protocolVersion")
        if PREFIX + "protocolVersion" in meta:
            if not isinstance(version, str) or len(version) > 32:
                return invalid
            if version != MODERN:
                return _error(-32022, "Unsupported protocol version",
                              data=dict(requested=version, supported=[MODERN]))
            if not isinstance(meta.get(PREFIX + "clientCapabilities"), dict):
                return invalid
        elif self.ready or method == "ping":
            version = self.legacy or LEGACY[0]
        else:
            return invalid
        if method == "server/discover" and version == MODERN:
            return _result(version, supportedVersions=[MODERN], capabilities=CAPABILITIES,
                           ttlMs=0, cacheScope="private")
        if method == "ping":
            return _result(version)
        if method == "tools/list":
            if set(params) - {"_meta"}:
                return invalid
            cache = dict(ttlMs=0, cacheScope="private") if version == MODERN else {}
            return _result(version, tools=agent_tools.TOOLS, **cache)
        if method == "tools/call":
            return self.tool(pool, identifier, version, params)
        return _error(-32601, "Method not found")

    def receive(self, pool, line):
        try:
            msg = json.loads(line.decode("utf-8"), parse_constant=_invalid, object_pairs_hook=_object)
        except (ValueError, RecursionError):
            return self.send(None, _error(-32700, "Parse error"))
        if (not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0"
                or not isinstance(msg.get("method"), str)
                or set(msg) - {"jsonrpc", "id", "method", "params"}):
            return self.send(None, _error(-32600, "Invalid request"))
        method, params = msg["method"], msg.get("params", {})
        if "id" not in msg:
            if not isinstance(params, dict):
                return
            if method == "notifications/initialized" and self.legacy:
                self.ready = True
            elif method == "notifications/cancelled":
                key = params.get("requestId")
                if _identifier(key) and key in self.active:
                    self.active[key] = None
            return
        identifier = msg["id"]
        if not _identifier(identifier) or identifier in self.active:
            return self.send(None, _error(-32600, "Invalid request ID"))
        if not isinstance(params, dict):
            return self.send(identifier, _error(-32602, "Invalid parameters"))
        reply = self.request(pool, identifier, method, params)
        if reply is not None:
            self.send(identifier, reply)

    def run(self, reader):
        try:
            with ThreadPoolExecutor(max_workers=MAX_ACTIVE + 1) as pool:
                while True:
                    line = reader.readline(MAX_LINE + 1)
                    if not line:
                        break
                    with self.lock:
                        if len(line) > MAX_LINE:
                            self.send(None, _error(-32600, "Request too large"))
                            break
                        self.receive(pool, line)
        finally:
            if self.requested_access:
                self.call(LEGACY[0], dict(client=self.client, token=self.token,
                                          tool="sillage_disconnect", arguments={}))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--client", choices=tuple(agent_tools.CLIENTS), required=True)
    parser.add_argument("--base", type=Path, help="Absolute local Sillage folder for an isolated test.")
    args = parser.parse_args()
    base = args.base
    if base is None:
        if sys.platform == "win32":
            base = Path(os.environ.get("LOCALAPPDATA", "")) / "Sillage"
        else:
            base = Path.home() / "Library" / "Application Support" / "MacScope"
    if not base.is_absolute() or str(base).startswith(("//", "\\\\")):
        parser.error("Expected an absolute local Sillage folder")
    Adapter(args.client, base, sys.stdout.buffer).run(sys.stdin.buffer)


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyboardInterrupt):
        sys.exit(1)
