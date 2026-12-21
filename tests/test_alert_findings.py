"""The investigation links resolve against one immutable event report."""

from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "scope")]
import alert_findings
from test_engine import CLOCK, engine, flow, process, replay_engine, sample


def findings(report):
    return {r["kind"]: r for r in alert_findings.describe(report)}


class AlertFindings(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.t = CLOCK
        clock = patch.object(engine, "now", lambda: self.t)
        clock.start()
        self.addCleanup(clock.stop)
        self.engine = replay_engine(folder.name)
        self.addCleanup(self.engine.stop)

    def report(self, kind, app="Example"):
        e = self.engine
        with e.db:
            note = e.db.execute(
                "INSERT INTO notes(t,kind,app,title,body,level) VALUES(?,?,?,?,?,?)",
                (self.t, kind, app, "Review", "Original observation", "Review"),
            ).lastrowid
        return e.handle(dict(action="eventDetail", note=note, time=self.t, app=app))

    def populate(self, app="Example"):
        for offset in range(0, 121, 3):
            self.t = CLOCK + offset
            flows = [flow(app, delta=100)]
            if offset == 120:
                flows.extend([flow(app, ip="1.1.1.1", delta=4), flow(app, ip="9.9.9.9", delta=3)])
            self.engine.ingest(sample(self.t, processes=[process(app)], flows=flows))

    def test_concentration_and_novelty_are_independent_of_display_order(self):
        self.populate()
        self.report("first")
        report = self.report("spread")
        original = deepcopy(report)
        checks = findings(report)
        self.assertEqual(report, original)
        self.assertTrue(checks["window"]["comparable"])
        recipient = checks["recipient"]
        self.assertEqual((recipient["newCount"], recipient["newTx"]), (2, 7))
        # Spread alerts sort arrivals first. The largest recipient is last.
        self.assertEqual(recipient["index"], 2)
        peer = report[recipient["section"]][recipient["index"]]
        self.assertFalse(peer["new"])
        self.assertEqual(peer["tx"], 2000)
        owner = checks["process"]
        self.assertEqual(report[owner["section"]][owner["index"]]["tx"], 2007)
        paired = self.report("burst")
        link = findings(paired)["related"]
        self.assertEqual(link["index"], 1)
        self.assertEqual(paired["related"][link["index"]]["kind"], "spread")

    def test_incomplete_trigger_ties_and_wildcard_uploads(self):
        self.populate()
        r = self.report("upload")
        for partial in (
            dict(r, truncated=True), dict(r, during=dict(r["during"], coverage=50)),
            dict(r, during=dict(r["during"], endValid=False)),
            dict(r, during=dict(r["during"], tx=9000)),
        ):
            recipient = findings(partial)["recipient"]
            self.assertIsNone(recipient["index"])
            self.assertIsNone(recipient["newCount"])
            self.assertIsNone(recipient["newTx"])
        r["peers"][0]["tx"], r["peers"][1]["tx"] = 1002, 1002
        self.assertIsNone(findings(r)["recipient"]["index"])
        with self.engine.db:
            self.engine.db.execute("DELETE FROM detail_ticks WHERE t=?", (self.t,))
        checks = findings(self.report("burst"))
        self.assertFalse(checks["window"]["comparable"])
        self.assertIsNone(checks["process"]["index"])

    def test_resource_links_survive_missing_sockets_but_not_pid_reuse(self):
        self.populate()
        with self.engine.db:
            self.engine.db.execute("DELETE FROM detail_ticks")
        for kind, metric in (("cpu", "cpu"), ("ram", "rss")):
            checks = findings(self.report(kind))
            self.assertEqual(checks["process"]["metric"], metric)
            self.assertEqual(checks["process"]["index"], 0)
            self.assertFalse(checks["window"]["comparable"])
        self.t += 3
        self.engine.ingest(sample(self.t, processes=[process(started=self.t)]))
        ambiguous = self.report("cpu")
        self.assertTrue(ambiguous["processes"][0]["ambiguous"])
        self.assertIsNone(findings(ambiguous)["process"]["index"])

    def test_listener_is_only_a_candidate_at_the_recorded_poll(self):
        self.populate()
        self.t += 3
        self.engine.ingest(sample(self.t, flows=[flow(listen=True)]))
        r = self.report("listen")
        self.assertEqual(findings(r)["listener"]["index"], 0)
        for change in (dict(confirmed=False), dict(first=CLOCK), dict(local="::ffff:127.0.0.1")):
            r2 = dict(r, listeners=[dict(r["listeners"][0], **change)])
            self.assertIsNone(findings(r2)["listener"]["index"])

    def test_competing_initiators_preclude_a_single_request_link(self):
        app = "Google Chrome"
        self.populate(app)
        self.engine.browser.enabled = True
        for count, host in enumerate(("a.example", "b.example")):
            with self.engine.db:
                self.engine.db.execute(
                    "INSERT INTO browser_events VALUES(?,?,?,?,?,?,?,?)",
                    (self.t, self.t, "8.8.8.8", 443, "asset.example", "site", host, app),
                )
            r = self.report("first", app)
            self.assertEqual(findings(r)["requests"]["index"], None if count else 0)
            r["browser"]["truncated"] = True
            self.assertIsNone(findings(r)["requests"]["index"])

    def test_connection_warning_requires_the_exact_linked_browser_event(self):
        r = self.report("transport", "Google Chrome")
        note = r["note"]
        self.assertEqual(alert_findings.describe(r), [dict(kind="transport", section="transport", index=None)])
        trigger = dict(note=note["id"], noteTime=note["t"], app=note["app"])
        rows = r["transport"]["rows"]
        rows.extend([dict(trigger, noteTime=CLOCK - 1), dict(trigger, note=99), dict(trigger, app="Chromium")])
        self.assertIsNone(findings(r)["transport"]["index"])
        rows.append(trigger)
        self.assertEqual(findings(r)["transport"]["index"], 3)


if __name__ == "__main__":
    unittest.main()
