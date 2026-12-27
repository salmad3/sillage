"""Authorization, accounting and minimization at the actual desktop boundary."""

import json
from pathlib import Path
import secrets
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, engine, flow, process, replay_engine, sample
import agent_ipc
import agent_tools

APP = "Private research"
IP = "8.8.8.8"


class AgentAccessTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name) / "Sillage"
        if sys.platform == "win32":
            from platforms.windows import storage
            storage.private(self.base)
        else:
            self.base.mkdir(mode=0o700)
        self.t = CLOCK
        clock = patch.object(engine, "now", lambda: self.t)
        clock.start()
        self.addCleanup(clock.stop)
        self.e = replay_engine(self.base)
        self.addCleanup(self.e.stop)
        self.client = "codex"
        self.token = secrets.token_hex(32)

    def fill(self):
        for t in range(CLOCK - 300, CLOCK + 1, 3):
            self.e.ingest(sample(t, [process(APP, started=CLOCK - 360)], [flow(APP, ip=IP)]))
        with self.e.db:
            self.e.alert(CLOCK, "burst", APP, "private note", "private report")
        return self.e.val("SELECT max(id) FROM notes WHERE kind='burst'")

    def desktop(self, op, **args):
        return self.e.handle(dict(action="agentAccess", op=op, **args))

    def call(self, name, **args):
        return agent_ipc.call(self.base, dict(client=self.client, token=self.token,
                                              tool="sillage_" + name, arguments=args))

    def request(self):
        self.desktop("enable")
        answer = self.call("access")
        self.assertEqual(answer["status"], "pending")
        self.assertNotIn("id", answer)
        pending = self.desktop("status")["pending"]
        return next(r["id"] for r in pending if r["code"] == answer["code"])

    def grant(self, *scopes, **changes):
        request = self.request()
        fields = dict(accessId=request, scopes=list(scopes), minutes=5, duration=5, names=False)
        fields.update(changes)
        self.desktop("approve", **fields)
        return request

    def private(self, result):
        data = json.dumps(result)
        for value in (APP, IP, "private note", "private report", self.token, str(CLOCK), '"pid"', '"path"'):
            self.assertNotIn(value, data)

    def test_off_until_enabled_desktop_only_control_and_redacted_audit(self):
        self.assertFalse(self.desktop("status")["enabled"])
        with self.assertRaises(OSError):
            self.call("access")
        request = self.request()
        for name in ("live", "history", "case", "alerts", "compare", "clear", "approve", "agentAccess"):
            self.assertIn("error", self.call(name))
        msg = dict(client=self.client, token=self.token, action="clear", tool="sillage_access", arguments={})
        self.assertIn("error", agent_ipc.call(self.base, msg))
        self.assertTrue(self.e.live)
        self.desktop("deny", accessId=request)
        self.assertNotEqual(self.request(), request)
        with self.assertRaises(ValueError):
            self.desktop("approve", accessId=request, scopes=["live"], minutes=5, names=False, duration=5)
        self.private(self.desktop("status"))
        self.desktop("disable")
        with self.assertRaises(OSError):
            self.call("access")

    def test_scopes_per_session_cannot_widen_or_cross_clients(self):
        self.fill()
        key = self.grant("live")
        before = self.call("live")
        self.private(before)
        alias = before["apps"][0]["app"]
        self.assertEqual(before["connections"][0]["app"], alias)
        self.assertEqual(self.call("live", app=alias)["connectionCount"], 1)
        self.assertEqual(before["connections"][0]["up"], 100)
        for name in ("history", "alerts", "case", "compare"):
            self.assertIn("error", self.call(name))
        self.client = "claude"
        self.assertIn("error", self.call("live"))
        self.client = "codex"
        original = self.token
        self.token = secrets.token_hex(32)
        self.assertIn("error", self.call("live"))
        self.grant("live", names=True)
        app = self.call("live")["apps"][0]
        self.assertEqual(app["appLabel"], APP)
        self.assertNotEqual(app["app"], alias)
        self.desktop("revoke", accessId=key)
        self.assertEqual(self.call("live")["apps"][0], app)
        self.assertEqual(self.call("disconnect")["status"], "disconnected")
        self.token = original
        self.assertIn("error", self.call("live"))

    def test_history_and_alerts_boundaries_and_no_mutations(self):
        self.fill()
        with self.e.db:
            self.e.alert(CLOCK - 301, "cpu", "Outside", "excluded", "excluded")
        self.grant("history", "alerts")
        changes = self.e.db.total_changes
        history = self.call("history", minutes=1, offsetMinutes=2)
        self.private(history)
        window = history["window"]
        self.assertEqual(window["rx"], 3300 * 20)
        self.assertEqual(window["apps"][0]["tx"], 300 * 20)
        self.assertTrue(self.call("compare")["comparable"])
        self.assertEqual(self.call("compare")["change"]["tx"], 0)
        for invalid in (dict(minutes=6), dict(minutes=4, offsetMinutes=2), dict(minutes=False),
                        dict(offsetMinutes=-1), dict(app=APP), dict(query="SELECT *"), dict(minutes=0.1)):
            self.assertIn("error", self.call("history", **invalid))
        alerts = self.call("alerts")
        self.private(alerts)
        self.assertNotIn("cpu", [a["rule"] for a in alerts["alerts"]])
        self.assertIn("burst", [a["rule"] for a in alerts["alerts"]])
        self.assertIn("error", self.call("live"))
        self.assertEqual(self.e.db.total_changes, changes)
        self.private(self.desktop("status")["log"])

    def test_case_is_one_frozen_reply_and_close_revokes(self):
        note = self.fill()
        report = self.e.handle(dict(action="eventDetail", note=note))
        key = report["shareId"]
        self.grant("case", revision=key)
        case = self.call("case")
        self.assertEqual(case["rule"], "burst")
        self.assertIn("Socket counters", case["socketCheck"])
        self.private(case)
        for section in case["sections"]:
            result = self.call("evidence", section=section)
            self.assertEqual(result["total"], case["sections"][section])
            self.private(result)
        self.private(self.call("compare"))
        for name in ("live", "history", "alerts"):
            self.assertIn("error", self.call(name))
        self.assertIn("error", self.call("evidence", section="peers", revision=key))
        self.assertIn("error", self.call("evidence", section="peers", offset=True))
        other = self.e.handle(dict(action="eventDetail", note=note))
        self.assertNotEqual(other["shareId"], key)
        self.desktop("closeCase", revision=other["shareId"])
        self.assertEqual(self.call("case"), case)
        closed = self.desktop("closeCase", revision=key)
        self.assertIn("error", self.call("case"))
        with self.assertRaises(ValueError):
            self.grant("case", revision=key)
        # Review may reopen the same frozen evidence. Require a fresh
        # approval, even when both the client and the report are unchanged.
        self.assertNotEqual(closed["replacement"], key)
        self.grant("case", revision=closed["replacement"])
        self.assertEqual(self.call("case"), case)

    def saved_report(self, mode="details"):
        self.e.handle(dict(action="alertSnapshots", mode=mode))
        for offset in range(0, 61, 3):
            self.t = CLOCK + offset
            flows = [dict(flow(APP), name="Private helper")] if offset == 60 else []
            self.e.ingest(sample(self.t, [process(APP)], flows))
        note = self.e.val("SELECT id FROM notes WHERE kind='first' AND app=?", (APP,))
        report = self.e.handle(dict(action="eventDetail", note=note))
        self.assertEqual(report["saved"]["mode"], mode)
        return report

    def test_snapshot_approval_freezes_one_anonymous_alert(self):
        report = self.saved_report()
        key = report["shareId"]
        # A second transfer lands before the user approves what was displayed.
        self.t += 3
        self.e.ingest(sample(self.t, [process(APP)], [dict(flow(APP, delta=921), name="Private helper")]))
        next_report = self.e.handle(dict(action="eventDetail", note=report["note"]["id"]))
        self.assertEqual(next_report["saved"]["trace"]["later"], 921)
        self.grant("snapshot", revision=key)
        approval = self.call("access")
        self.assertEqual(approval["scopes"], ["snapshot"])
        self.assertFalse(approval["names"])
        case = self.call("case")
        self.assertEqual((case["kind"], case["mode"], case["rule"]), ("snapshot", "details", "first"))
        self.assertEqual(case["trace"]["tx"], 300)
        self.assertIsNone(case["trace"]["later"])
        self.assertEqual(case["sections"]["windows"], 1)
        sections = {k: self.call("evidence", section=k) for k in case["sections"]}
        window, = sections["windows"]["rows"]
        self.assertEqual((window["period"], window["tx"]), ("during", 300))
        peer, = sections["peers"]["rows"]
        sender, = sections["processes"]["rows"]
        self.assertEqual(sender["destination"], peer["destination"])
        self.assertEqual(sender["tx"], case["trace"]["tx"])
        for name in ("live", "history", "alerts", "compare"):
            self.assertIn("error", self.call(name))
        for section in ("requests", "related", "comparison", "transport", "measured"):
            self.assertIn("error", self.call("evidence", section=section))
        self.assertIn("error", self.call("case", revision=next_report["shareId"]))
        self.assertIn("error", self.call("evidence", section="windows", note=report["note"]["id"]))
        self.assertEqual(self.call("case"), case)
        self.desktop("closeCase", revision=next_report["shareId"])
        self.assertEqual(self.call("case"), case)
        log = self.desktop("status")["log"]
        self.assertIn("Snapshot evidence", {row["event"] for row in log})
        result = [approval, case, sections, log]
        self.private(result)
        for hidden in ("Private helper", report["saved"]["trace"]["operator"], key, report["revision"],
                       '"appLabel"', '"rport"', '"at"', '"expires"', str(self.t - 3)):
            self.assertNotIn(hidden, json.dumps(result))
        self.desktop("closeCase", revision=key)
        self.assertIn("error", self.call("case"))
        with self.assertRaises(ValueError):
            self.grant("snapshot", revision=key)

    def test_snapshot_cannot_use_an_alert_without_saved_evidence(self):
        missing = self.e.handle(dict(action="eventDetail", note=self.fill()))
        self.assertNotIn("saved", missing)
        with self.assertRaises(ValueError):
            self.grant("snapshot", revision=missing["shareId"])

    def test_snapshot_has_no_implicit_or_combined_scope(self):
        report = self.saved_report()
        key = report["shareId"]
        grant = dict(accessId=self.request(), scopes=["snapshot"], names=False,
                     duration=5, minutes=5, revision=key)
        for change in (dict(names=True), dict(revision=report["revision"]), dict(revision=None),
                       dict(scopes=["case", "snapshot"]), dict(scopes=["snapshot", "live"]),
                       dict(scopes=["snapshot", "alerts"]), dict(scopes=["snapshot", "history"])):
            with self.assertRaises(ValueError):
                self.desktop("approve", **dict(grant, **change))
        self.desktop("approve", **dict(grant, scopes=["case"]))
        regular = self.call("case")
        self.assertEqual(regular["kind"], "alert")
        self.assertNotIn("trace", regular)
        self.assertEqual(self.call("evidence", section="windows")["total"], 3)
        self.call("disconnect")
        self.grant("history", "alerts", names=True)
        self.assertIn("error", self.call("case"))
        self.assertIn("error", self.call("evidence", section="windows"))
        self.assertNotIn("snapshot", json.dumps(self.call("alerts")))

    def test_snapshot_revocation_grant_limit_and_policy_change(self):
        report = self.saved_report("totals")
        key = report["shareId"]
        request = self.grant("snapshot", revision=key)
        case = self.call("case")
        self.assertEqual(case["sections"], {"windows": 1})
        self.assertIn("error", self.call("evidence", section="peers"))
        self.desktop("revoke", accessId=request)
        self.assertIn("error", self.call("case"))
        self.grant("snapshot", revision=key)
        self.e.agents.sessions[self.token].remaining = 1
        self.assertEqual(self.call("case"), case)
        self.assertIn("error", self.call("case"))
        self.grant("snapshot", revision=key)
        self.e.handle(dict(action="alertSnapshots", clear=True))
        self.assertIn("error", self.call("case"))
        self.assertEqual(self.desktop("status")["grants"], [])
        with self.assertRaises(ValueError):
            self.grant("snapshot", revision=key)

    def test_deleted_snapshot_cannot_be_read_or_approved_again(self):
        report = self.saved_report()
        key = report["shareId"]
        self.grant("snapshot", revision=key)
        with self.e.db:
            self.e.db.execute("DELETE FROM notes WHERE id=?", (report["note"]["id"],))
        self.assertIn("error", self.call("evidence", section="windows"))
        with self.assertRaises(ValueError):
            self.grant("snapshot", revision=key)

    def test_snapshot_expiring_while_reading_never_leaves_the_desktop(self):
        report = self.saved_report()
        self.grant("snapshot", revision=report["shareId"])

        def expire(*_):
            self.t += 301
            return {"result": "must stay private"}

        with patch("agent_views.snapshot", side_effect=expire):
            self.assertEqual(self.call("case"), engine.agent_access.DENIED)
        self.assertEqual(self.desktop("status")["grants"], [])

    def test_no_case_plus_general_access_or_stale_desktop_approval(self):
        key = self.request()
        good = dict(accessId=key, scopes=["live"], minutes=5, duration=5, names=False)
        for change in (dict(names=1), dict(minutes=10), dict(duration=31), dict(scopes=[]),
                       dict(scopes=["case", "alerts"]), dict(scopes=["admin"]), dict(revision="bogus")):
            with self.assertRaises(ValueError):
                self.desktop("approve", **dict(good, **change))
        self.desktop("approve", **good)
        with self.assertRaises(ValueError):
            self.desktop("approve", **dict(good, names=True))

    def test_shared_case_preserves_the_linked_warning_without_the_host(self):
        from test_transport import CHROME, observation
        self.e.browser.enabled = True
        row = observation(signal="ERR_CERT_REVOKED", host="canary.example", app=CHROME)
        with self.e.db:
            engine.transport.observe(self.e, CLOCK, [row])
        note = self.e.val("SELECT id FROM notes WHERE kind='transport'")
        report = self.e.handle(dict(action="eventDetail", note=note))
        self.grant("case", revision=report["shareId"])
        result = self.call("case")
        self.assertIn("revoked", result["browserWarning"])
        self.assertIn("hostname", result["connectionPattern"])
        self.assertNotIn("canary.example", json.dumps(result))
        self.assertNotIn(CHROME, json.dumps(result))
        self.private(result)

    def test_incomplete_browser_evidence_is_not_hidden_by_complete_socket_rows(self):
        report = self.e.handle(dict(action="eventDetail", note=self.fill()))
        report.update(truncated=False, browser=dict(matches=[], truncated=True),
                      transport=dict(rows=[], truncated=True))
        masked = self.e.agents.remember(report)
        self.grant("case", revision=masked["shareId"])
        result = self.call("case")
        self.assertTrue(result["truncated"])
        self.assertTrue(result["requestsTruncated"])
        self.assertTrue(result["transportTruncated"])

    def test_read_limit_expiry_and_idle_shutdown(self):
        self.grant("live")
        for _ in range(60):
            self.assertNotIn("error", self.call("live"))
        self.assertIn("error", self.call("live"))
        self.assertEqual(self.desktop("status")["grants"], [])
        self.grant("live")
        session = self.e.agents.sessions[self.token]
        session.until = 0
        self.assertIn("error", self.call("live"))
        self.e.agents.idle = 0
        self.assertFalse(self.desktop("status")["enabled"])
        self.assertLessEqual(len(self.desktop("status")["log"]), 32)

    def test_expiry_and_settings_changes_do_not_restore_permissions(self):
        for command in (dict(action="retention", seconds=3600), dict(action="pause"), dict(action="clear")):
            self.grant("alerts")
            self.e.handle(command)
            self.assertFalse(self.desktop("status")["enabled"])
            with self.assertRaises(OSError):
                self.call("alerts")
            if not self.e.live:
                with self.assertRaises(ValueError):
                    self.desktop("enable")
                self.e.handle(dict(action="resume"))
            self.desktop("enable")
            self.assertIn("error", self.call("alerts"))

    def test_grant_never_outlives_retained_case(self):
        self.e.handle(dict(action="retention", seconds=3600))
        note = self.fill()
        report = self.e.handle(dict(action="eventDetail", note=note))
        self.grant("case", revision=report["shareId"])
        self.t += 3601
        self.assertIn("error", self.call("case"))

    def test_revocation_does_not_depend_on_history_maintenance(self):
        key = self.grant("live")
        self.e.last_prune = 0
        with patch.object(self.e, "clean", side_effect=OSError("unavailable")):
            self.desktop("revoke", accessId=key)
            self.assertIn("error", self.call("live"))
            self.assertFalse(self.desktop("disable")["enabled"])

    def test_tool_contract_is_closed(self):
        for tool in agent_tools.TOOLS:
            self.assertIs(tool["inputSchema"]["additionalProperties"], False)
            self.assertFalse(agent_tools.valid(tool["name"], {"action": "resume"}))
        self.assertFalse(agent_tools.valid("sillage_live", {"app": APP}))
        self.assertFalse(agent_tools.valid("sillage_evidence", {"section": "private"}))

    def test_full_capacity_does_not_attach_a_rejected_case_to_history(self):
        report = self.e.handle(dict(action="eventDetail", note=self.fill()))
        for i in range(4):
            self.token = secrets.token_hex(32)
            key = self.grant("alerts")
        self.token = secrets.token_hex(32)
        with self.assertRaisesRegex(ValueError, "Revoke"):
            self.grant("case", revision=report["shareId"])
        self.desktop("revoke", accessId=key)
        self.grant("history")
        self.assertIn("previous", self.call("compare"))
        self.assertIn("error", self.call("case"))
        self.assertFalse(self.e.agents.sessions[self.token].revision)

    def test_wall_time_limits_pending_grants_reads_and_idle_after_sleep(self):
        request = self.request()
        self.t += 121
        with self.assertRaisesRegex(ValueError, "no longer active"):
            self.desktop("approve", accessId=request, scopes=["live"], minutes=5, duration=5, names=False)
        self.grant("live")
        self.t += 200
        self.assertEqual(self.call("access")["expiresIn"], 100)
        def delayed(*args):
            self.t += 101
            return {"state": "expired"}
        with patch("agent_views.live", delayed):
            self.assertIn("error", self.call("live"))
        self.t += 3600
        self.assertFalse(self.desktop("status")["enabled"])

    def test_clock_rollback_does_not_slide_lookback_into_older_history(self):
        self.grant("history")
        self.t += 30
        self.assertIn("window", self.call("history"))
        self.t -= 15
        self.assertIn("error", self.call("history"))

    def test_fresh_fractional_sample_and_closed_socket_credit(self):
        app = "Unverified PID 45678"
        self.e.ingest(sample(CLOCK - 3, [], []))
        closed = dict(flow(app), closed=True, state="CLOSED")
        self.e.ingest(sample(CLOCK + 0.85, [], [closed]))
        self.grant("live", names=True)
        data = self.call("live")
        self.assertEqual(data["ageSeconds"], 0)
        self.assertEqual(data["connectionCount"], 0)
        self.assertEqual(data["apps"][0]["up"], 100)
        self.assertNotIn("45678", json.dumps(data))


if __name__ == "__main__":
    unittest.main()
