"""Drive the actual alert bridge against a scripted local model and isolated history."""

from pathlib import Path
import sys
import tempfile
import threading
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
