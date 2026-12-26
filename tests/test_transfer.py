"""End-to-end transfer evidence stays bound to one local alert revision."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, engine, flow, process, replay_engine, sample
import investigator


class TransferTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.now = CLOCK - 180
        clock = patch.object(engine, "now", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.e = replay_engine(folder.name)
        self.addCleanup(self.e.stop)
        self.e.browser.enabled = True

    def detail(self, *, kind="spread", other=1, ip="8.8.8.8"):
        app = "Google Chrome"
        proc = dict(process(app, pid=98433, started=CLOCK - 200), name="Private Helper")
        for t in range(CLOCK - 180, CLOCK + 121, 3):
            self.now = t
            self.e.browser.pending.append((t - 1, ip, 443, "private.example", "site", "origin.example", app))
            self.e.ingest(sample(t, [proc], [
                dict(flow(app, pid=98433, ip=ip, delta=50), name=proc["name"]),
                dict(flow(app, pid=98433, ip="1.1.1.1", delta=other), name=proc["name"]),
            ]))
        with self.e.db:
            note = self.e.db.execute("INSERT INTO notes(t,kind,app) VALUES(?,?,?)", (CLOCK, kind, app)).lastrowid
        with patch("routing.lookup", return_value=dict(asn=1, name="Private Network")):
            return self.e.handle(dict(action="eventDetail", note=note))

    def test_same_peer_selected_across_periods_with_private_labels_only_on_desktop(self):
        r = self.detail()
        transfer = r["transfer"]
        peer = r["peers"][transfer["peer"]]
        self.assertEqual((peer["remote"], peer["tx"], peer["followTx"]), ("8.8.8.8", 1000, 2000))
        owner, = transfer["owner"]["senders"]
        self.assertEqual((owner["name"], owner["duringTx"], owner["followTx"]), ("Private Helper", 1000, 2000))
        self.assertEqual(transfer["service"]["during"]["hosts"], ["private.example"])
        self.assertEqual(transfer["baseline"]["span"]["currentTx"], 3000)
        case = self.e.investigator._find(r["revision"])[0]
        self.assertEqual(case.oldest, transfer["baseline"]["oldest"])
        self.assertFalse(case.valid(case.oldest + self.e.retention + 1, self.e.retention))
        check = case.checks["transfer"]
        self.assertEqual(r["findings"][check["finding"]]["section"], "transfer")
        self.assertIn("2.93 KiB", check["facts"])
        self.assertIn("unconfirmed", check["facts"])
        self.assertIn("Too few", check["facts"])
        self.assertLessEqual(len(check["facts"]), 256)
        shared = self.e.agents.cases[r["shareId"]]
        exported = json.dumps(shared.read("sillage_case", {}, False))
        self.assertNotIn("transfer", shared.sections)
        self.assertNotIn("baseline", exported)
        prompt = investigator._record(case, list(case.checks))
        for secret in ("Private", "private.example", "origin.example", "98433", "8.8.8.8", "Chrome", str(CLOCK)):
            self.assertNotIn(secret, prompt + exported)
        self.assertEqual(investigator._choose(None, case, [k for k in case.checks if k != "transfer"]), "transfer")

    def test_tied_leaders_have_no_trace(self):
        self.assertNotIn("transfer", self.detail(other=50))

    def test_busy_browser_keeps_both_signals_and_a_bounded_set_of_checks(self):
        with self.e.db:
            self.e.db.executemany("INSERT INTO notes(t,kind,app) VALUES(?,?,?)",
                                 [(CLOCK - 9, kind, "Google Chrome") for kind in ("burst", "listen")])
        r = self.detail(kind="upload")
        checks = self.e.investigator.checks(r["revision"])
        self.assertTrue({"transfer", "related", "other_alert", "requests", "socket_link"} <= checks.keys())
        self.assertLessEqual(len(checks), 8)

    def test_comparisons_preserve_the_duration_and_denominator_of_each_window(self):
        import alert_tools
        report = self.detail()
        baseline = report["transfer"]["baseline"]
        baseline.update(status="compared", atOrAbove=5, active=139)
        baseline["span"].update(status="compared", atOrAbove=2, active=38)
        text = alert_tools.tools(self.e, report)["transfer"]["facts"]
        self.assertIn("5 of 139", text)
        self.assertIn("2 of 38", text)
        self.assertIn("180 s", text)
        self.assertLessEqual(len(text), 256)

    def test_local_upload_has_no_public_trace(self):
        self.assertNotIn("transfer", self.detail(kind="upload", ip="127.0.0.1"))

    def test_resource_alert_does_not_attach_incidental_transfer(self):
        self.assertNotIn("transfer", self.detail(kind="cpu"))

    def test_model_cannot_dispute_the_identity_of_the_comparison_address(self):
        self.detail()
        case = self.e.investigator.cases[-1][0]
        model = Mock()
        model.ask.return_value = dict(
            summary="The upload was concentrated at one address.",
            uncertainty="The records cannot establish whether the address was the same in earlier activity.",
            evidence=["transfer"],
        )
        with self.assertRaises(investigator.ModelError):
            investigator._explain(model, case, list(case.checks))
        options = model.ask.call_args.args[2]["uncertainty"]["enum"]
        model.ask.return_value["uncertainty"] = options[0]
        result = investigator._explain(model, case, list(case.checks))
        self.assertEqual(result["uncertainty"], options[0])
