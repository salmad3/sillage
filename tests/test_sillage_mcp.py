"""Exercise the stdio contract without a personal profile or live history."""

from concurrent.futures import ThreadPoolExecutor
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

SCOPE = Path(__file__).resolve().parents[1] / "scope"
sys.path.insert(0, str(SCOPE))
import sillage_mcp as mcp


def message(method, identifier=None, **params):
    body = dict(jsonrpc="2.0", method=method, params=params)
    if identifier is not None:
        body["id"] = identifier
    return json.dumps(body).encode() + b"\n"


def legacy(version="2025-11-25"):
    return (message("initialize", 1, protocolVersion=version, capabilities={},
                    clientInfo=dict(name="synthetic", version="1")) +
            message("notifications/initialized"))


META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}}


def invoke(name, identifier=2, **args):
    return message("tools/call", identifier, _meta=META, name=name, arguments=args)


def responses(data):
    return [json.loads(line) for line in data.splitlines()]


class StdioTests(unittest.TestCase):
    def setUp(self):
        call = patch.object(mcp.agent_ipc, "call", return_value={"state": "pending"})
        self.exchange = call.start()
        self.addCleanup(call.stop)

    def replay(self, wire):
        stream = io.BytesIO()
        mcp.Adapter("codex", Path("synthetic"), stream).run(io.BytesIO(wire))
        return responses(stream.getvalue())

    def test_legacy_negotiation_and_discovery_never_pair(self):
        for version in (*mcp.LEGACY, "unknown"):
            with self.subTest(version=version):
                init, ping, tools = self.replay(
                    legacy(version) + message("ping", "alive") + message("tools/list", 3))
                selected = version if version != "unknown" else "2025-11-25"
                self.assertEqual(init["result"]["protocolVersion"], selected)
                self.assertEqual(init["result"]["capabilities"], {"tools": {}})
                self.assertEqual(ping, {"jsonrpc": "2.0", "id": "alive", "result": {}})
                self.assertEqual(tools["result"]["tools"], mcp.agent_tools.TOOLS)
        self.exchange.assert_not_called()

    def test_current_stateless_requests_and_unsupported_versions(self):
        newer = {**META, "io.modelcontextprotocol/protocolVersion": "2099-01-01"}
        discover, invalid, missing, tools = self.replay(
            message("server/discover", 1, _meta=META) +
            message("tools/list", 2, _meta=newer) +
            message("tools/list", 3) +
            message("tools/list", 4, _meta=META))
        self.assertEqual(discover["result"]["supportedVersions"], ["2026-07-28"])
        self.assertEqual(discover["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], "sillage-workbench")
        self.assertEqual(invalid["error"]["code"], -32022)
        self.assertEqual(invalid["error"]["data"]["supported"], ["2026-07-28"])
        self.assertEqual(missing["error"]["code"], -32602)
        for reply in (discover, tools):
            self.assertEqual(reply["result"]["resultType"], "complete")
            self.assertEqual(reply["result"]["cacheScope"], "private")
            self.assertEqual(reply["result"]["ttlMs"], 0)
        self.assertTrue(all(not t["inputSchema"]["additionalProperties"] for t in tools["result"]["tools"]))
        self.exchange.assert_not_called()

    def test_only_tool_arguments_cross_the_bridge_and_eof_disconnects(self):
        self.exchange.return_value = {"status": "pending", "code": "002966"}
        meta = {**META, "io.modelcontextprotocol/clientInfo": dict(name="claude", version="9"),
                "untrusted": "private"}
        wire = message("tools/call", "pair", _meta=meta, name="sillage_access")
        for _ in range(2):
            result, = self.replay(wire)
            self.assertFalse(result["result"]["isError"])
            self.assertEqual(result["result"]["structuredContent"],
                             json.loads(result["result"]["content"][0]["text"]))
            self.assertNotIn("private", json.dumps(result))
        calls = [call.args[1] for call in self.exchange.call_args_list]
        self.assertEqual([q["tool"] for q in calls], ["sillage_access", "sillage_disconnect"] * 2)
        for request, close in (calls[:2], calls[2:]):
            self.assertRegex(request["token"], r"^[0-9a-f]{64}$")
            self.assertEqual(request, dict(client="codex", token=close["token"],
                                           tool="sillage_access", arguments={}))
        self.assertNotEqual(calls[0]["token"], calls[2]["token"])

    def test_tool_calls_use_an_allowlist_and_closed_schemas(self):
        unmatched = [("identity", {}), ("sillage_access", {"grant": True}),
                     ("sillage_live", {"app": "private"}), ("sillage_history", {"minutes": True}),
                     ("sillage_evidence", {"section": "processes", "offset": -1}),
                     ("sillage_case", {"query": "private"}), ("sillage_evidence", {})]
        for name, args in unmatched:
            result, = self.replay(invoke(name, **args))
            self.assertTrue("error" in result or result["result"]["isError"])
            self.assertNotIn("private", json.dumps(result))
        self.exchange.assert_not_called()
        for name, args in [("sillage_history", {"minutes": 15, "offsetMinutes": 2}),
                           ("sillage_evidence", {"section": "processes", "offset": 0})]:
            result, = self.replay(invoke(name, **args))
            self.assertFalse(result["result"]["isError"])
            self.assertEqual(self.exchange.call_args.args[1]["arguments"], args)

    def test_no_side_effects_from_notifications_or_bad_frames(self):
        bad = [b'\xff\n', b'{"id":"private","id":5}\n', b'[]\n', b'{"jsonrpc":"2.0","id":null}\n',
               message("tools/call", True, _meta=META, name="sillage_live"),
               message("tools/call", 5, name="sillage_live"), message("clear", 6, _meta=META)]
        wire = message("tools/call", _meta=META, name="sillage_access") + b"".join(bad)
        replies = self.replay(wire)
        self.assertEqual(len(replies), len(bad))
        self.assertTrue(all("error" in r for r in replies))
        self.assertEqual(replies[-1]["error"]["code"], -32601)
        self.assertNotIn("private", json.dumps(replies))
        too_big, = self.replay(b" " * (mcp.MAX_LINE + 1) + invoke("sillage_live"))
        self.assertEqual(too_big["error"]["code"], -32600)
        self.exchange.assert_not_called()

    def test_tool_errors_withhold_credentials_and_internal_diagnostics(self):
        for value in [{"error": "Share a case first."}, OSError("private"),
                      {"rows": ["private" * mcp.MAX_LINE]}, {"count": float("nan")},
                      lambda base, query: {"token": query["token"]}]:
            self.exchange.side_effect = value if callable(value) or isinstance(value, Exception) else None
            self.exchange.return_value = value
            result, = self.replay(invoke("sillage_live"))
            self.assertTrue("error" in result or result["result"]["isError"])
            self.assertNotIn("private", json.dumps(result))
            self.assertNotIn("token", json.dumps(result))

    def test_cancelled_and_disconnected_reads_cannot_reply_with_old_data(self):
        entered, finish = threading.Event(), threading.Event()

        def wait(base, req):
            if req["tool"] == "sillage_live":
                entered.set()
                finish.wait(3)
                return {"private": 1}
            return {"state": "closed"}

        self.exchange.side_effect = wait
        for cancel in (True, False):
            entered.clear()
            finish.clear()
            stream = io.BytesIO()
            server = mcp.Adapter("codex", Path("synthetic"), stream)
            with ThreadPoolExecutor(max_workers=2) as pool:
                with server.lock:
                    server.receive(pool, invoke("sillage_live", 1))
                self.assertTrue(entered.wait(2))
                with server.lock:
                    if cancel:
                        server.receive(pool, message("notifications/cancelled", requestId=1))
                    else:
                        server.receive(pool, invoke("sillage_disconnect", 2))
                finish.set()
            self.assertNotIn(b"private", stream.getvalue())
            self.assertEqual(len(responses(stream.getvalue())), 0 if cancel else 2)

    def test_disconnect_preempts_a_full_pool(self):
        resume, closed = threading.Event(), threading.Event()

        def answer(base, request):
            if request["tool"] == "sillage_disconnect":
                closed.set()
                return {"status": "disconnected"}
            resume.wait(5)
            return {"body": "private"}

        self.exchange.side_effect = answer
        stream = io.BytesIO()
        server = mcp.Adapter("codex", Path("synthetic"), stream)
        with ThreadPoolExecutor(max_workers=mcp.MAX_ACTIVE + 1) as pool:
            try:
                with server.lock:
                    for key in range(mcp.MAX_ACTIVE):
                        server.receive(pool, invoke("sillage_live", key))
                    server.receive(pool, invoke("sillage_disconnect", "end"))
                self.assertTrue(closed.wait(2))
            finally:
                resume.set()
        self.assertNotIn(b"private", stream.getvalue())
        replies = {r["id"]: r["result"] for r in responses(stream.getvalue())}
        self.assertEqual(replies["end"]["structuredContent"], {"status": "disconnected"})
        self.assertTrue(all(replies[i]["isError"] for i in range(mcp.MAX_ACTIVE)))

    def test_standalone_stdio_with_local_ipc(self):
        # Use a fresh locator for each subprocess. No model, real engine or
        # user profile is involved in either desktop transport.
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder) / "Sillage Test"
            if sys.platform == "win32":
                from platforms.windows import storage
                storage.private(base)
            else:
                base.mkdir(mode=0o700)
            calls = []

            def handle(req):
                calls.append(req)
                return {"approved": False, "message": "Synthetic — data"}

            listener = mcp.agent_ipc.Listener(base, handle)
            try:
                for client in ("codex", "claude", "claude-desktop"):
                    wire = legacy() + message("tools/call", 2, name="sillage_access", arguments={})
                    process = subprocess.run(
                        [sys.executable, "-IB", str(SCOPE / "sillage_mcp.py"), "--client", client,
                         "--base", str(base)], input=wire, capture_output=True, check=True, timeout=25)
                    self.assertFalse(process.stderr)
                    _, result = responses(process.stdout)
                    self.assertFalse(result["result"]["isError"])
                    self.assertEqual(result["result"]["structuredContent"]["message"], "Synthetic — data")
                    self.assertEqual([r["tool"] for r in calls[-2:]], ["sillage_access", "sillage_disconnect"])
                    self.assertTrue(all(r["client"] == client for r in calls[-2:]))
                    self.assertNotIn(calls[-1]["token"].encode(), process.stdout)
                self.assertEqual(len({r["token"] for r in calls}), 3)
            finally:
                listener.close()


if __name__ == "__main__":
    unittest.main()
