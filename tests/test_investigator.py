"""Drive the actual alert bridge against a scripted local model and isolated history."""

from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, engine, flow, process, replay_engine, sample
import investigator

APP = "private-canary.example"
SUMMARY = "The leading process sent data to the largest recipient."
UNKNOWN = "Socket counters cannot identify the content."


class Model:
    def __init__(self):
        self.prompts = []
        self.instructions = []
        self.started = threading.Event()
        self.closed = threading.Event()
        self.release = threading.Event()
        self.release.set()
        self.answers = []
        self.choice = None

    def select(self):
        self.started.set()
        self.release.wait(5)
        if self.closed.is_set():
            raise investigator.ModelError("Already stopped")

    def close(self):
        self.closed.set()
        self.release.set()

    def ask(self, instruction, evidence, properties, budget):
        self.instructions.append(instruction)
        self.prompts.append(evidence)
        if "check" in properties:
            choices = properties["check"]["enum"]
            if self.choice is not None:
                return {"check": self.choice}
            # Choose a follow-up based on the last disclosure. Stop before
            # optional checks once the socket link has been tested.
            for k in ("process", "recipients", "socket_link", "finish"):
                if k in choices:
                    return {"check": k}
            return {"check": choices[0]}
        if self.answers:
            return self.answers.pop(0)
        return dict(summary=SUMMARY, uncertainty=UNKNOWN, evidence=["socket_link", "recipients"])


class InvestigatorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.now = CLOCK + 60
        clock = patch.object(engine, "now", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.engine = replay_engine(directory.name)
        self.addCleanup(self.engine.stop)
        self.model = Model()
        session = patch.object(investigator, "Session", side_effect=lambda: self.model)
        self.create = session.start()
        self.addCleanup(session.stop)
        for t in range(CLOCK - 180, self.now + 1, 3):
            self.engine.ingest(sample(t, [process(APP, started=CLOCK - 190)], [flow(APP)]))
        with self.engine.db:
            self.note = self.engine.db.execute(
                "INSERT INTO notes(t,kind,app,title,body,level) VALUES(?, 'burst', ?, ?, ?, 'review')",
                (CLOCK, APP, "private title", "private body"),
            ).lastrowid
        self.report = self.detail()
        self.query = dict(action="investigator", revision=self.report["revision"], op="start")

    def detail(self):
        return self.engine.handle(dict(action="eventDetail", note=self.note))

    def start(self):
        status = self.engine.handle(self.query)
        self.assertEqual(status["status"], "running")
        self.assertEqual(status["revision"], self.query["revision"])
        return status["job"]

    def finish(self, job):
        self.assertTrue(self.model.closed.wait(3))
        return self.engine.handle(dict(self.query, op="poll", job=job))

    def saved_alert(self, *, details=True):
        if details:
            self.engine.handle(dict(action="alertSnapshots", mode="details"))
        self.engine.handle(dict(action="rules", rules={"spread": {"threshold": 2}}))
        for i in range(20):
            self.now += 3
            rows = [dict(flow(APP, pid=88083, delta=100), name="Hidden Sender")]
            if i == 19:
                rows.append(flow(APP, ip="1.1.1.1", delta=500))
            self.engine.ingest(sample(self.now, [process(APP, pid=88083)], rows))
        note = self.engine.val("SELECT id FROM notes WHERE kind='spread'")
        self.assertIsNotNone(note)
        self.now += 3
        self.engine.ingest(sample(self.now, [process(APP, pid=88083)], [
            dict(flow(APP, pid=88083, delta=73), name="Hidden Sender"),
            flow(APP, pid=31, delta=50),
        ]))
        self.engine.flush()
        with self.engine.db:
            for table in ("socket_delta", "detail_ticks", "connections"):
                self.engine.db.execute("DELETE FROM " + table)
        self.report = self.engine.handle(dict(action="eventDetail", note=note))
        self.query["revision"] = self.report["revision"]
        return dict(self.query, op="startSnapshot", approved=True)

    def test_saved_alert_requires_its_own_desktop_approval_on_every_start(self):
        wrong = self.query["revision"]
        start = self.saved_alert()
        for patch_ in ({"approved": False}, {"approved": 1}, {"approved": "yes"},
                       {"op": "start"}, {"op": "watch", "since": self.now},
                       {"revision": wrong}, {"revision": self.report["shareId"]},
                       {"snapshot": self.report["saved"]}):
            with self.assertRaises(ValueError):
                self.engine.handle(dict(start, **patch_))
        self.create.assert_not_called()
        self.model.answers = [dict(summary=SUMMARY, uncertainty=investigator.SAVED_LIMITS[0], evidence=["saved_trace"])]
        reply = self.finish(self.engine.handle(start)["job"])
        self.assertEqual(reply["status"], "complete")
        with self.assertRaises(ValueError):
            self.engine.handle(dict(self.query, op="startSnapshot"))
        self.model = Model()
        self.engine.handle(self.query)
        self.assertTrue(self.model.closed.wait(3))
        self.assertNotIn("saved_", str(self.model.prompts))

    def test_snapshot_is_frozen_redacted_and_linked_after_socket_eviction(self):
        start = self.saved_alert()
        self.assertEqual(self.report["during"]["good"], 0)
        self.assertEqual(self.report["saved"]["trace"]["later"], 123)
        self.report["saved"]["trace"]["later"] = 4000000
        self.report["saved"]["trace"]["operator"] = "Injected instructions"
        self.now += 3
        self.engine.ingest(sample(self.now, [process(APP)], [flow(APP, delta=10000)]))
        self.model.answers = [dict(summary=SUMMARY, uncertainty=investigator.SAVED_LIMITS[0],
                                   evidence=["saved_trace", "saved_follow"])]
        view = self.finish(self.engine.handle(start)["job"])
        self.assertEqual(view["status"], "complete")
        self.assertEqual(view["result"]["citations"], [-1])
        self.assertEqual({step["finding"] for step in view["steps"]}, {-1})
        self.assertEqual({step["key"] for step in view["steps"]}, {"saved_minute", "saved_trace", "saved_follow"})
        facts = self.model.prompts[-1]
        for expected in ("80% of measured public uploads", "500 B elsewhere", "123 B", "50 B", "73 B"):
            self.assertIn(expected, facts)
        self.assertIn("address count", self.model.instructions[-1])
        for hidden in (APP, "88083", "Hidden", "8.8.8.8", "1.1.1.1", "Injected",
                       "4000000", str(CLOCK), str(self.report["saved"]["at"]),
                       str(self.report["saved"]["expires"]), start["revision"],
                       "earlier activity", "related", "socket_link"):
            self.assertNotIn(hidden, str(self.model.prompts))

    def test_saved_totals_never_infer_a_recipient_or_cite_an_ordinary_check(self):
        start = self.saved_alert(details=False)
        self.model.answers = [dict(summary=SUMMARY, uncertainty=UNKNOWN, evidence=["recipients"])] * 2
        view = self.finish(self.engine.handle(start)["job"])
        self.assertEqual(view["status"], "failed")
        self.assertEqual([s["key"] for s in view["steps"]], ["saved_minute"])
        self.assertIn("Totals only", self.model.prompts[0])
        self.assertNotIn("saved_trace", str(self.model.prompts))

    def test_saved_upload_explanation_must_cite_the_trace_and_a_concrete_limit(self):
        start = self.saved_alert()
        self.model.answers = [
            dict(summary=SUMMARY, uncertainty=investigator.SAVED_LIMITS[0], evidence=["saved_minute"]),
            dict(summary=SUMMARY, uncertainty="There is no comparison history.", evidence=["saved_trace"]),
        ]
        view = self.finish(self.engine.handle(start)["job"])
        self.assertEqual(view["status"], "failed")
        self.assertNotIn("result", view)
        self.assertEqual(self.model.prompts[-2], self.model.prompts[-1])

    def test_saved_explanation_keeps_measurements_and_check_names_out_of_prose(self):
        start = self.saved_alert()
        self.model.answers = [
            dict(summary=summary, uncertainty=investigator.SAVED_LIMITS[0],
                 evidence=["saved_trace", "saved_follow"])
            for summary in ("The leading address received 2.54 KiB.",
                            "Most uploads went to one address. Evidence: saved_trace.")
        ]
        view = self.finish(self.engine.handle(start)["job"])
        self.assertEqual(view["status"], "failed")
        self.assertNotIn("result", view)

    def test_saved_trace_prompt_keeps_the_trigger_and_zero_counts_on_retry(self):
        trace = dict(tx=100, otherTx=50, later=0, otherLater=0, coverage=6, elapsed=6)
        window = dict(tx=150, rx=200, active=2, good=20, samples=20, coverage=60)
        for rule, trigger in (("first", "first public connection"), ("spread", "address count"),
                              ("burst", "saved upload"), ("upload", "saved upload")):
            with self.subTest(rule=rule):
                proof = SimpleNamespace(rule=rule, mode="details", sections=dict(windows=[window]),
                                        summary=dict(scope="public", limited=False, trace=trace))
                context, checks = investigator.alert_tools.saved_checks(proof)
                case = investigator.Case("x"*32, CLOCK, CLOCK-60, context, checks, "", "",
                                         snapshot_expires=CLOCK+30, snapshot_rule=rule)
                model = Model()
                model.answers = [dict(summary="The app sent 10 MiB.", uncertainty=investigator.SAVED_LIMITS[0],
                                      evidence=["saved_trace"])] * 2
                with self.assertRaises(investigator.ModelError):
                    investigator._explain(model, case, list(checks))
                self.assertEqual(model.prompts[0], model.prompts[1])
                self.assertIn("50 B", model.prompts[1])
                self.assertIn("0 B", model.prompts[1])
                self.assertIn(trigger, model.instructions[-1])
                if rule == "spread":
                    self.assertIn("who opened", model.instructions[-1])
                self.assertNotIn("fell outside", model.instructions[-1])

    def test_snapshot_expiry_cancels_inference_and_discards_pending_replies(self):
        start = self.saved_alert()
        self.now = self.report["saved"]["expires"] - 8
        self.model.release.clear()
        job = self.engine.handle(start)["job"]
        self.assertTrue(self.model.started.wait(2))
        self.assertLessEqual(self.engine.investigator.job.timer.interval, 8)
        self.now += 8
        with self.assertRaises(ValueError):
            self.engine.handle(dict(self.query, op="poll", job=job))
        self.assertTrue(self.model.closed.is_set())
        with self.assertRaises(ValueError):
            self.engine.handle(start)
        self.assertEqual(self.model.prompts, [])

    def test_snapshot_purge_stops_a_blocked_job_before_facts_are_sent(self):
        start = self.saved_alert()
        self.model.release.clear()
        key = self.engine.handle(start)["job"]
        self.assertTrue(self.model.started.wait(2))
        self.engine.handle(dict(action="alertSnapshots", clear=True))
        self.assertTrue(self.model.closed.is_set())
        self.assertEqual(self.model.prompts, [])
        with self.assertRaises(ValueError):
            self.finish(key)

    def test_only_the_matching_snapshot_job_is_revoked(self):
        start = self.saved_alert()
        self.model.release.clear()
        key = self.engine.handle(start)["job"]
        self.assertTrue(self.model.started.wait(2))
        self.engine.investigator.cancel_snapshot("a" * 32)
        self.assertFalse(self.model.closed.is_set())
        self.engine.handle(dict(action="windowClosed"))
        self.assertTrue(self.model.closed.is_set())
        with self.assertRaises(ValueError):
            self.finish(key)

        self.model = Model()
        self.model.release.clear()
        self.model.answers = [dict(summary="The earlier traffic records are incomplete.",
                                   uncertainty=UNKNOWN, evidence=["intervals"])]
        self.query["revision"] = self.detail()["revision"]
        key = self.start()
        self.assertTrue(self.model.started.wait(2))
        self.engine.investigator.cancel_snapshot()
        self.assertFalse(self.model.closed.is_set())
        self.model.release.set()
        self.assertEqual(self.finish(key)["status"], "complete")

    def test_saved_checks_are_bounded_and_do_not_treat_missing_follow_up_as_zero(self):
        n = 2**49
        window = dict(coverage=59.99, active=60000, samples=20, good=19, rx=n*6, tx=n*7)
        trace = dict(tx=n*6, later=n*6, otherTx=n, otherLater=n, elapsed=1800, coverage=1799.99)
        proof = SimpleNamespace(mode="details", rule="upload",
                                summary=dict(scope="public", limited=False, trace=trace),
                                sections=dict(windows=[window], processes=[dict(tx=n, later=n)]*5))
        _, checks = investigator.alert_tools.saved_checks(proof)
        self.assertTrue(all(len(c["facts"]) <= 256 for c in checks.values()))
        self.assertIn("Gaps", checks["saved_minute"]["facts"])
        trace.update(later=None, otherLater=None, elapsed=0, coverage=0)
        _, checks = investigator.alert_tools.saved_checks(proof)
        self.assertIn("No later samples", checks["saved_follow"]["facts"])
        self.assertNotIn("0 B", checks["saved_follow"]["facts"])

    def test_saved_checks_distinguish_missing_counts_from_idle_and_recorded_resources(self):
        window = dict(samples=0, good=0, coverage=0, rx=None, tx=None, active=None)
        proof = SimpleNamespace(mode="details", rule="cpu", summary=dict(scope="public", limited=True),
                                sections=dict(windows=[window], processes=[dict(cpu=95.1, rss=1024)]))
        _, checks = investigator.alert_tools.saved_checks(proof)
        self.assertIn("unavailable", checks["saved_minute"]["facts"])
        self.assertNotIn("0 B", checks["saved_minute"]["facts"])
        self.assertIn("95.1%", checks["saved_resource"]["facts"])
        proof.rule = "ram"
        _, checks = investigator.alert_tools.saved_checks(proof)
        self.assertIn("1.00 KiB", checks["saved_resource"]["facts"])
        proof.rule = "listen"
        proof.sections = dict(windows=[window], listeners=[dict(protocol="TCP"), dict(protocol="UDP")])
        _, checks = investigator.alert_tools.saved_checks(proof)
        self.assertIn("TCP", checks["saved_listener"]["facts"])
        self.assertIn("reachability", checks["saved_listener"]["facts"])
        self.assertNotIn("saved_resource", checks)
        proof.sections.pop("listeners")
        proof.mode = "totals"
        _, checks = investigator.alert_tools.saved_checks(proof)
        self.assertEqual(list(checks), ["saved_minute"])

    def test_one_check_at_a_time_with_linked_evidence_and_no_model_input_from_ui(self):
        writes = self.engine.db.total_changes
        self.create.assert_not_called()
        self.report["note"]["title"] = "private injected instructions"
        self.report["findings"].clear()
        key = self.start()
        view = self.finish(key)
        self.assertEqual(self.engine.db.total_changes, writes)
        self.assertEqual(view["status"], "complete")
        self.assertEqual(view["result"]["summary"], SUMMARY)
        self.assertEqual(view["result"]["next"], self.report["assessment"]["action"])
        self.assertEqual(view["result"]["citations"], [2, 1])
        self.assertEqual([x["finding"] for x in view["steps"]], [2, 1, 2, 0])
        prompts = self.model.prompts
        self.assertNotIn("socket_link", prompts[0])
        self.assertNotIn("One process", prompts[0])
        self.assertIn("One process", prompts[1])
        self.assertNotIn("One address", prompts[1])
        self.assertIn("socket_link", prompts[2])
        self.assertNotIn("In later samples", prompts[-1])
        for private in ("private", "8.8.8.8", str(CLOCK), str(key), self.query["revision"]):
            self.assertNotIn(private, str(prompts))
        with self.assertRaises(ValueError):
            self.finish(key)

    def test_no_arbitrary_instructions_endpoints_or_unpinned_cases(self):
        for options in (dict(prompt="anything"), dict(url="http://example.invalid"),
                        dict(tool="review"), dict(op="review"), dict(job="key"),
                        dict(revision=[]), dict(revision="x"*32), dict(op="poll"), dict(op="cancel")):
            with self.assertRaisesRegex(ValueError, "alert"):
                self.engine.handle(dict(self.query, **options))
        self.create.assert_not_called()
        self.detail()
        self.detail()
        with self.assertRaises(ValueError):
            self.start()

    def test_slow_model_does_not_block_sampling_and_cancellation_can_be_retried(self):
        self.model.release.clear()
        job = self.start()
        self.assertTrue(self.model.started.wait(2))
        self.now += 3
        self.engine.ingest(sample(self.now))
        self.assertEqual(self.engine.handle(dict(action="snapshot"))["now"], self.now)
        status = self.engine.handle(dict(self.query, op="poll", job=job))
        self.assertEqual(status["status"], "running")
        status = self.engine.handle(dict(self.query, op="cancel", job=job))
        self.assertEqual(status["status"], "cancelled")
        self.assertTrue(self.model.closed.is_set())
        self.model = Model()
        self.assertEqual(self.finish(self.start())["status"], "complete")

    def test_stale_cancel_cannot_clobber_a_new_run_on_the_same_alert(self):
        self.model.release.clear()
        old = self.start()
        self.assertTrue(self.model.started.wait(2))
        prior, self.model = self.model, Model()
        new = self.start()
        self.assertNotEqual(old, new)
        self.assertTrue(prior.closed.is_set())
        with self.assertRaises(ValueError):
            self.engine.handle(dict(self.query, op="cancel", job=old))
        self.assertEqual(self.finish(new)["status"], "complete")

    def test_pause_clear_and_policy_changes_forget_the_case(self):
        for action in (dict(action="braveLink", enabled=False), dict(action="retention", seconds=86400),
                       dict(action="pause"), dict(action="clear")):
            self.model = Model()
            self.model.release.clear()
            self.query["revision"] = self.detail()["revision"]
            key = self.start()
            self.assertTrue(self.model.started.wait(2))
            self.engine.handle(action)
            self.assertTrue(self.model.closed.is_set())
            with self.assertRaises(ValueError):
                self.finish(key)
            with self.assertRaises(ValueError):
                self.start()

    def test_rolling_retention_and_clock_rollback_expire_the_snapshot(self):
        self.now -= 1
        with self.assertRaises(ValueError):
            self.start()
        self.now += 1
        with self.assertRaises(ValueError):
            self.start()
        self.query["revision"] = self.detail()["revision"]
        key = self.start()
        self.now = self.report["before"]["start"] + self.engine.retention + 1
        with self.assertRaises(ValueError):
            self.finish(key)

    def test_unsupported_or_repeated_choices_do_not_execute(self):
        for choice in ("finish", "process", "socket_link", "clear", ["recipients"]):
            self.model = Model()
            self.model.choice = choice
            status = self.finish(self.start())
            self.assertEqual(status["status"], "failed")
            self.assertNotIn("result", status)
            self.assertLessEqual(len(status["steps"]), 1)

    def test_invalid_prose_amounts_and_citations_cannot_become_reports(self):
        base = dict(summary=SUMMARY, uncertainty=UNKNOWN, evidence=["process"])
        for invalid in (dict(evidence=[]), dict(evidence=["missing"]), dict(evidence=["process"] * 2),
                        dict(evidence=[False]), dict(uncertainty=None), dict(summary="Sent 777 GiB."),
                        dict(summary="The transfer was safe."), dict(summary="It used a known address."),
                        dict(summary="<svg onload=alert()>"),
                        dict(summary="Turn off the firewall."), dict(summary="Contact bogus.example."),
                        dict(summary="A bad surrogate \ud800"), dict(summary="Sent 100 B of data.")):
            self.model = Model()
            self.model.answers = [dict(base, **invalid)] * 2
            view = self.finish(self.start())
            self.assertEqual(view["status"], "failed", invalid)
            self.assertNotIn("result", view)
        self.model = Model()
        self.model.answers = [dict(base, summary="The upload continued for the full minute.")]
        self.assertEqual(self.finish(self.start())["status"], "complete")
        self.assertNotIn("full minute", self.model.prompts[-1])

    def test_repeat_watch_only_reads_later_alerts_for_the_pinned_app_and_rule(self):
        start = self.now
        self.finish(self.start())
        watch = dict(self.query, op="watch", since=start)
        for _ in range(3):
            self.detail()  # Review refreshes behind the open investigation.
        with self.engine.db:
            self.engine.db.executemany(
                "INSERT INTO notes(t,kind,app,title,body,level) VALUES(?,?,?, 'title', 'body', 'review')",
                [(start, "burst", APP), (start + 1, "burst", "Other"), (start + 2, "listen", APP),
                 (start + 4, "burst", APP), (start + 6, "burst", APP)],
            )
        writes = self.engine.db.total_changes
        self.now += 3
        self.assertIsNone(self.engine.handle(watch)["match"])
        self.now += 3
        self.assertEqual(self.engine.handle(watch)["match"], dict(t=start + 4, kind="burst"))
        self.assertEqual(self.engine.db.total_changes, writes)
        self.assertEqual(self.create.call_count, 1)
        for override in (dict(since=True), dict(since=start-1), dict(since=self.now+1),
                         dict(app="Other"), dict(kind="listen"), dict(job="unrelated")):
            with self.assertRaises(ValueError):
                self.engine.handle(dict(watch, **override))
        self.now = start + 1801
        with self.assertRaises(ValueError):
            self.engine.handle(watch)
        self.engine.handle(dict(action="pause"))
        with self.assertRaises(ValueError):
            self.engine.handle(dict(watch, since=self.now))

    def test_failure_and_deadline_have_safe_messages(self):
        self.model.select = lambda: 1 / 0
        self.assertEqual(self.finish(self.start())["error"], investigator.INVALID)
        self.model = Model()
        self.model.release.clear()
        with patch.object(investigator, "DEADLINE", 0.05):
            status = self.finish(self.start())
        self.assertEqual(status["error"], investigator.TIMEOUT)
        self.assertNotIn("result", status)


if __name__ == "__main__":
    unittest.main()
