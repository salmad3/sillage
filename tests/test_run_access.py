"""Trace export and agent access to saved runs."""

import io
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scope"), str(ROOT / "tests")]
import run_mcp
import run_trace
from run_samples import START, connection, summary
from test_runs import StoreCase

TRACE, PARENT = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"


class TraceTests(StoreCase):
    def test_parent_follows_the_w3c_format(self):
        read = lambda value: run_trace.parent(dict(TRACEPARENT=value))
        good = f"00-{TRACE}-{PARENT}-01"
        self.assertEqual(read(good), dict(trace=TRACE, parent=PARENT))
        self.assertEqual(read(f"cc-{TRACE}-{PARENT}-01-later"), dict(trace=TRACE, parent=PARENT))
        self.assertIsNone(run_trace.parent({}))
        for bad in ("", good + "-x", good.upper(), f"ff-{TRACE}-{PARENT}-01", f"00-{'0' * 32}-{PARENT}-01",
                    f"00-{TRACE}-{'0' * 16}-01", "x" + good):
            with self.subTest(bad):
                self.assertIsNone(read(bad))

    def spans(self, record, rows):
        data = run_trace.export(self.store.save(record, rows), rows, "9")
        return data["resourceSpans"][0]["scopeSpans"][0]["spans"]

    def test_spans_join_the_callers_trace(self):
        rows = [connection(), connection("2001:4860::1", closed=None, measured=False)]
        root, first, second = self.spans(summary(exit=3, trace=dict(trace=TRACE, parent=PARENT)), rows)
        self.assertEqual({span["traceId"] for span in (root, first, second)}, {TRACE})
        self.assertEqual((root["parentSpanId"], root["status"]), (PARENT, dict(code=2)))
        self.assertEqual({first["parentSpanId"], second["parentSpanId"]}, {root["spanId"]})
        self.assertEqual(len({span["spanId"] for span in (root, first, second)}), 3)
        self.assertEqual(first["startTimeUnixNano"], str(int(START + 1) * 10**9))
        self.assertEqual(second["name"], "TCP [2001:4860::1]:443")
        values = {item["key"]: item["value"] for item in first["attributes"]}
        self.assertEqual(values["network.peer.port"], dict(intValue="443"))
        self.assertEqual(values["sillage.connection.open"], dict(boolValue=False))
        self.assertNotIn("sillage.bytes.sent", {item["key"] for item in second["attributes"]})

    def test_a_run_outside_a_trace_gets_a_stable_one(self):
        first, again = self.spans(summary(), []), self.spans(summary(), [])
        self.assertEqual(first, again)
        self.assertRegex(first[0]["traceId"], "^[0-9a-f]{32}$")
        self.assertNotIn("parentSpanId", first[0])


class AgentTests(StoreCase):
    def ask(self, method, **params):
        line = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params))
        return run_mcp.answer(self.store, line, "9")

    def call(self, tool, **arguments):
        return self.ask("tools/call", name=tool, arguments=arguments)["result"]

    def test_handshake(self):
        self.assertEqual(self.ask("initialize", protocolVersion="2025-06-18")["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(self.ask("initialize", protocolVersion="1999")["result"]["protocolVersion"], run_mcp.VERSIONS[0])
        self.assertEqual(self.ask("ping")["result"], {})
        tools = self.ask("tools/list")["result"]["tools"]
        self.assertTrue(all(tool["annotations"]["readOnlyHint"] for tool in tools))

    def test_reading_and_comparing(self):
        self.store.save(summary(1), [connection()])
        self.store.save(summary(2), [connection(), connection("9.9.9.9")])
        listed = self.call("list_runs", limit=1)
        self.assertEqual([run["id"] for run in listed["structuredContent"]["runs"]], [summary(2)["id"]])
        self.assertEqual(json.loads(listed["content"][0]["text"]), listed["structuredContent"])
        report = self.call("read_run", run="last")["structuredContent"]
        self.assertEqual(report["new"], 1)
        self.assertNotIn("spans", report["rows"][0])
        report = self.call("compare_runs", run="000001", against="last")["structuredContent"]
        self.assertEqual([row["name"] for row in report["absent"]], ["Two"])

    def test_mistakes_are_explained_without_stopping_the_server(self):
        for tool, arguments in (("read_run", {}), ("read_run", dict(run="x", path="/etc")), ("nope", {}),
                                ("list_runs", dict(limit=0)), ("list_runs", dict(limit=True)), ("read_run", dict(run="../key"))):
            with self.subTest(tool=tool, arguments=arguments):
                self.assertTrue(self.call(tool, **arguments)["isError"])
        self.assertEqual(self.ask("resources/list")["error"]["code"], -32601)
        for line, code in (("{", -32700), ("[]", -32600), ('{"id":1}', -32600),
                           ('{"id":1,"method":"ping","params":[1]}', -32602)):
            self.assertEqual(run_mcp.answer(self.store, line, "9")["error"]["code"], code)

    def test_local_matching_and_trace_identifiers_stay_out_of_agent_reports(self):
        for n in (1, 2):
            self.store.save(summary(n, key="private-match", trace=dict(trace=TRACE, parent=PARENT)), [connection()])
        for tool, args in (("list_runs", {}), ("read_run", dict(run="last")),
                           ("compare_runs", dict(run="last", against="000001"))):
            result = self.call(tool, **args)
            self.assertIn("structuredContent", result)
            for value in ("private-match", TRACE, PARENT):
                self.assertNotIn(value, json.dumps(result))
        for tool, args in (("list_runs", []), ("read_run", dict(run=1)), ("read_run", dict(run="last", other=1))):
            self.assertTrue(self.ask("tools/call", name=tool, arguments=args)["result"]["isError"])

    def test_notifications_get_no_reply(self):
        output = io.StringIO()
        run_mcp.serve(self.store, "9", ['{"jsonrpc":"2.0","method":"notifications/initialized"}\n', "\n",
                                        '{"jsonrpc":"2.0","id":4,"method":"ping"}\n'], output)
        self.assertEqual([json.loads(line)["id"] for line in output.getvalue().splitlines()], [4])


if __name__ == "__main__":
    unittest.main()
