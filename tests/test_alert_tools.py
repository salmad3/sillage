"""Offline checks for the model disclosure boundary and local follow-ups."""

from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "scope")]
import alert_tools
import alert_findings
import transport
from test_engine import CLOCK, engine, flow, process, replay_engine, sample
from test_transport import CHROME, observation


class AlertTools(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.now = CLOCK
        clock = patch.object(engine, "now", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.engine = replay_engine(folder.name)
        self.addCleanup(self.engine.stop)

    def replay(self, flows, *, app="Example", through=120):
        for offset in range(0, through + 1, 3):
            self.now = CLOCK + offset
            self.engine.ingest(sample(self.now, [process(app)], flows))

    def report(self, kind, app="Example", offset=120):
        with self.engine.db:
            note = self.engine.db.execute(
                "INSERT INTO notes(t,kind,app,title,body,level) VALUES(?,?,?,?,?,?)",
                (CLOCK + offset, kind, app, "Canary title", "Canary body", "Canary level"),
            ).lastrowid
        return self.engine.handle(dict(action="eventDetail", note=note))

    def inspect(self, report):
        original = deepcopy(report)
        writes = self.engine.db.total_changes
        with self.engine.lock:
            checks = alert_tools.tools(self.engine, report)
        self.assertEqual(self.engine.db.total_changes, writes)
        self.assertEqual(report, original)
        self.assertTrue(1 <= len(checks) <= 8)
        for key, check in checks.items():
            self.assertRegex(key, "^[a-z_]+$")
            self.assertEqual(set(check), {"label", "text", "facts", "finding"})
            self.assertTrue(0 <= check["finding"] < len(report["findings"]))
            for field in ("label", "text", "facts"):
                self.assertTrue(0 < len(check[field]) <= 256)
        projected = str(checks) + alert_tools.context(report)
        for private in ("Canary", "8.8.8.8", "1.1.1.1", "example", str(CLOCK), str(report["note"]["t"]), CHROME):
            self.assertNotIn(private.lower(), projected.lower())
        return checks

    def test_actual_intersection_excludes_other_apps_local_sockets_and_adjacent_minutes(self):
        # The leading sender and largest recipient overlap only slightly.
        app = "Canary 'app'"
        self.replay([
            flow(app, pid=99731, delta=15), flow(app, pid=99731, ip="1.1.1.1", delta=105),
            flow(app, pid=99812, delta=100), flow(app, pid=99731, ip="127.0.0.1", delta=900),
            flow("Other", pid=99731, delta=999),
        ], app=app, through=180)
        report = self.report("burst", app)
        checks = self.inspect(report)
        self.assertIn("public IPs only", alert_tools.context(report))
        self.assertIn("Sampling completeness is 100%. Transfer duration is unknown.", alert_tools.context(report))
        self.assertNotIn("99731", str(checks))
        self.assertIn("300 B", checks["socket_link"]["facts"])
        self.assertIn("6.8%", checks["socket_link"]["facts"])
        self.assertIn("the minute after", checks["intervals"]["facts"])
        self.assertIn("seen before", checks["recipients"]["facts"])
        self.assertEqual(report["findings"][checks["socket_link"]["finding"]]["kind"], "process")

        local = self.report("upload", app)
        self.assertIn("all sockets", alert_tools.context(local))
        self.assertIn("17.6 KiB", self.inspect(local)["socket_link"]["facts"])

    def test_follow_up_uses_only_later_valid_polls_and_the_same_recipient(self):
        self.replay([flow(delta=22)])
        self.assertNotIn("follow_up", self.inspect(self.report("burst")))
        for ip, amount in [("8.8.8.8", 13), ("8.8.8.8", 7), ("1.1.1.1", 777)]:
            self.now += 3
            self.engine.ingest(sample(self.now, flows=[flow(ip=ip, delta=amount)]))
        with self.engine.db:
            self.engine.db.execute("DELETE FROM detail_ticks WHERE t=?", (CLOCK + 123,))
        report = self.report("burst")
        checks = self.inspect(report)
        later = checks["follow_up"]
        self.assertEqual(later["finding"], checks["recipients"]["finding"])
        self.assertIn("sent 7 B", later["facts"])
        self.assertIn("received 300 B", later["facts"])
        self.assertIn("cannot establish continuity", later["facts"])
        with self.engine.db:
            self.engine.db.execute("DELETE FROM detail_ticks WHERE t=?", (CLOCK + 126,))
        quiet = self.inspect(self.report("spread"))
        self.assertIn("No transfers", quiet["follow_up"]["facts"])
        with self.engine.db:
            self.engine.db.execute("DELETE FROM detail_ticks WHERE t=?", (CLOCK + 129,))
        self.assertNotIn("follow_up", self.inspect(self.report("burst")))

    def test_independent_leaders_can_have_no_bytes_in_common(self):
        self.replay([
            flow(delta=50, ip="1.1.1.1"), flow(delta=50, ip="9.9.9.9"),
            flow(pid=19, delta=90), flow(pid=20, delta=30),
        ])
        checks = self.inspect(self.report("spread"))
        self.assertIn("No sampled upload", checks["socket_link"]["facts"])
        self.assertIn("lacks enough data", checks["intervals"]["facts"])

    def test_byte_rounding_matches_the_table_without_concealing_small_transfers(self):
        self.replay([flow(delta=0, ip="8.8.8.8")], through=117)
        self.now += 3
        self.engine.ingest(sample(self.now, flows=[flow(delta=2176), flow(ip="1.1.1.1", delta=1)]))
        checks = self.inspect(self.report("spread"))
        fact = checks["recipients"]["facts"]
        self.assertIn("2.13 KiB", fact)
        self.assertIn("over 99.9%", fact)
        self.assertIn("1 newly seen address received 1 B", fact)

    def test_clipped_scans_and_invalid_polls_never_invent_a_link(self):
        self.replay([flow(delta=5)])
        with self.engine.db:
            self.engine.db.execute("DELETE FROM detail_ticks WHERE t=?", (CLOCK + 90,))
        report = self.report("burst")
        self.assertIn("95 B", self.inspect(report)["socket_link"]["facts"])
        with patch.object(alert_tools, "EXTRA_DELTAS", 2):
            self.assertIn("remain unlinked", self.inspect(report)["socket_link"]["facts"])
        with self.engine.db:
            self.engine.db.execute("DELETE FROM detail_ticks WHERE t=?", (CLOCK + 120,))
        missing = self.inspect(self.report("burst"))
        self.assertNotIn("socket_link", missing)
        self.assertIn("insufficient", missing["intervals"]["facts"])
        self.assertNotIn("0 B", missing["intervals"]["facts"])

    def test_no_joint_inference_for_ties_incomplete_lists_or_reused_process_ids(self):
        self.replay([flow(delta=10), flow(delta=10, ip="1.1.1.1")])
        report = self.report("spread")
        self.assertNotIn("socket_link", self.inspect(report))
        self.now += 3
        self.engine.ingest(sample(self.now, flows=[flow(delta=7)]))
        report = self.report("spread", offset=123)
        self.assertIn("socket_link", self.inspect(report))
        for change in (dict(truncated=True), dict(processes=[dict(report["processes"][0], ambiguous=True)])):
            partial = dict(report, **change)
            partial["findings"] = alert_findings.describe(partial)
            self.assertNotIn("socket_link", self.inspect(partial))

    def test_only_the_linked_browser_signal_informs_a_connection_warning(self):
        self.engine.browser.enabled = True
        row = observation(signal="ERR_CERT_REVOKED", host="canary.example", app=CHROME)
        with self.engine.db:
            transport.observe(self.engine, CLOCK, [row])
        note = self.engine.val("SELECT id FROM notes WHERE kind='transport'")
        query = dict(action="eventDetail", note=note)
        checks = self.inspect(self.engine.handle(query))
        self.assertEqual(set(checks), {"transport", "connection_pattern"})
        self.assertIn("revoked", checks["transport"]["facts"])
        self.engine.browser.enabled = False
        missing = self.inspect(self.engine.handle(query))
        self.assertEqual(set(missing), {"transport"})
        self.assertIn("unavailable", missing["transport"]["facts"])

    def test_browser_initiators_do_not_identify_senders(self):
        self.replay([flow(CHROME)], app=CHROME)
        self.assertIn("off", self.inspect(self.report("first", CHROME))["requests"]["facts"])
        self.engine.browser.enabled = True
        for i, source in enumerate(("canary.example", "second.example")):
            with self.engine.db:
                self.engine.db.execute(
                    "INSERT INTO browser_events VALUES(?,?,?,?,?,?,?,?)",
                    (self.now, self.now, "8.8.8.8", 443, "asset.example", "site", source, CHROME),
                )
            checks = self.inspect(self.report("spread", CHROME))
            self.assertIn("do not establish" if i else "cannot identify the sender", checks["requests"]["facts"])

    def test_resource_peaks_listener_and_both_contributors_to_urgent_priority(self):
        self.replay([flow()])
        self.report("burst", offset=60)
        self.now += 3
        self.engine.ingest(sample(self.now, flows=[flow(listen=True)]))
        listener = self.inspect(self.report("listen", offset=123))
        self.assertIn("cannot establish remote reachability", listener["listener"]["facts"])
        self.assertNotIn("intervals", listener)
        for kind in ("cpu", "ram"):
            report = self.report(kind, offset=123)
            self.assertIn("urgent", alert_tools.context(report))
            checks = self.inspect(report)
            self.assertIn("outside the flagged minute", checks["process"]["facts"])
            self.assertIn("63 seconds earlier", checks["related"]["facts"])
            self.assertIn("listening port", checks["other_alert"]["facts"])
            self.assertNotIn("socket_link", checks)
            self.assertNotIn("intervals", checks)

    def test_unknown_identifiers_never_become_prompt_text(self):
        self.replay([flow()])
        self.report("Canary alert")
        report = self.report("Canary <html>")
        report["assessment"]["level"] = "Canary priority"
        report["assessment"]["title"] = "Canary title"
        report["assessment"]["reason"] = "Canary reasoning"
        report["processes"][0]["name"] = "Canary process"
        self.inspect(report)


if __name__ == "__main__":
    unittest.main()
