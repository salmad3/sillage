"""Exercise the real sampler, note lifecycle and desktop-only evidence boundary."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, engine, flow, process, replay_engine, sample


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = folder.name
        self.t = CLOCK
        clock = patch.object(engine, "now", lambda: self.t)
        clock.start()
        self.addCleanup(clock.stop)
        self.e = replay_engine(self.home)
        self.addCleanup(lambda: self.e.stop())
        self.act("rules", rules={"spread": {"threshold": 2}})

    def act(self, action, **kwargs):
        return self.e.handle(dict(action=action, **kwargs))

    def policy(self, **kwargs):
        return self.act("alertSnapshots", **kwargs)["alertSnapshots"]

    def status(self):
        return self.act("snapshot")["alertSnapshots"]

    def put(self, offset, *flows, good=True):
        self.t = CLOCK + offset
        s = sample(self.t, [dict(process(), name="Upload Worker")], list(flows))
        s["sources"] = {"networkRates": good}
        self.e.ingest(s)

    def fire(self):
        for offset in range(0, 61, 3):
            self.put(offset, dict(flow(delta=700 if offset == 60 else 100), name="Upload Worker"),
                     flow(ip="1.1.1.1", delta=20))
        self.note = self.e.val("SELECT id FROM notes WHERE kind='spread'")
        self.assertIsNotNone(self.note)
        return self.note

    def case(self):
        return self.act("eventDetail", note=self.note, app="Example", time=CLOCK + 60)

    def test_default_saves_the_completed_poll_and_only_numeric_evidence(self):
        self.fire()
        self.assertEqual(self.status()["mode"], "totals")
        r = self.case()
        saved = r["saved"]
        self.assertEqual(saved["tx"], 3000)
        for field in ("coverage", "samples", "good", "active", "rx", "tx", "publicRx", "publicTx"):
            self.assertEqual(saved[field], r["during"][field], field)
        self.assertFalse(saved["peers"] or saved["processes"] or saved["listeners"] or saved["trace"])
        self.assertEqual(saved["at"], CLOCK + 60)
        self.assertEqual(saved["revision"], self.status()["revision"])
        disk = str(self.e.val("SELECT payload FROM alert_snapshots"))
        for secret in ("8.8.8.8", "192.0.2.100", "Upload Worker", "Example", "pid", "remote"):
            self.assertNotIn(secret, disk)
        self.assertLess(len(disk), 512)
        self.assertEqual(self.policy(mode="details")["count"], 1)
        self.assertEqual(self.case()["saved"]["mode"], "totals")

    def test_saved_recipient_is_fixed_even_after_connection_eviction_and_restart(self):
        self.policy(mode="details")
        self.fire()
        self.put(63, dict(flow(delta=103), name="Upload Worker"),
                 flow(pid=31, delta=50), flow(ip="1.1.1.1", delta=4096),
                 flow(app="Another", delta=50000))
        live = self.case()
        self.assertEqual(live["transfer"]["owner"]["followTx"], 153)
        self.put(66, flow(delta=400), good=False)
        with patch.object(engine, "MAX_CONNECTIONS", 1):
            self.e.clean(self.t)
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM connections"), 1)
        self.e.stop()
        self.e = replay_engine(self.home)
        r = self.case()
        self.assertNotIn("transfer", r)
        self.assertEqual(r["during"]["good"], 0)
        saved = r["saved"]
        self.assertEqual(saved["mode"], "details")
        trace = saved["trace"]
        self.assertEqual((trace["remote"], trace["tx"], trace["later"]), ("8.8.8.8", 2600, 153))
        self.assertTrue(trace["operator"])
        self.assertEqual(trace["coverage"], 3)
        sender, = trace["senders"]
        self.assertEqual((sender["name"], sender["pid"], sender["later"]), ("Upload Worker", 17, 103))
        self.assertEqual(trace["otherLater"], 50)
        self.assertNotIn("present", sender)
        self.assertEqual(r["note"]["reviewed"], 0)
        self.assertNotIn("saved", self.act("snapshot")["signals"][0])
        with self.assertRaises(ValueError):
            self.act("eventDetail", note=self.note, app="Another", time=CLOCK + 60)

    def test_do_not_handoff_the_snapshot_to_ai_or_mcp(self):
        self.policy(mode="details")
        self.fire()
        self.e.flush()
        with self.e.db:
            for table in ("tasks", "socket_delta", "detail_ticks", "connections"):
                self.e.db.execute("DELETE FROM " + table)
        with patch.object(self.e.agents, "remember", wraps=self.e.agents.remember) as agent, \
             patch.object(self.e.investigator, "remember", wraps=self.e.investigator.remember) as ai:
            r = self.case()
        self.assertIn("Upload Worker", json.dumps(r["saved"]))
        self.assertNotIn("saved", agent.call_args.args[0])
        self.assertNotIn("saved", ai.call_args.args[1])
        shared = self.e.agents.cases[r["shareId"]]
        self.assertEqual(shared.sections["peers"], [])
        self.assertNotIn("transfer", self.e.investigator.checks(r["revision"]))

    def test_delete_and_disable_cannot_backfill_an_existing_alert(self):
        self.policy(mode="details")
        self.fire()
        before = self.status()
        self.assertGreater(self.policy(mode="totals")["revision"], before["revision"])
        self.assertNotIn("saved", self.case())
        self.policy(mode="details")
        self.put(63, flow(delta=6789))
        self.assertNotIn("saved", self.case())
        self.assertTrue(self.case()["peers"])
        self.assertEqual(self.policy(mode="off")["count"], 0)
        self.e.stop()
        self.e = replay_engine(self.home)
        self.assertEqual(self.status()["mode"], "off")

    def test_clear_only_snapshots_leaves_alerts_and_ongoing_monitoring(self):
        self.policy(mode="details")
        self.fire()
        self.assertEqual(self.policy(clear=True)["count"], 0)
        self.assertTrue(self.e.live)
        self.assertNotIn("saved", self.case())
        self.assertIn("transfer", self.case())
        self.assertEqual(self.status()["mode"], "details")

    def test_clear_history_erases_snapshots_and_keeps_preference(self):
        self.policy(mode="details")
        self.fire()
        self.assertEqual(self.status()["count"], 1)
        self.act("clear")
        self.assertEqual(self.e.val("SELECT count(*) FROM alert_snapshots"), 0)
        self.assertEqual(self.status()["mode"], "details")
        self.assertFalse(self.e.live)

    def test_eviction_at_the_oldest_boundary_even_before_next_cleanup(self):
        self.fire()
        self.act("retention", seconds=3600)
        expiry = self.case()["saved"]["expires"]
        self.assertEqual(expiry, CLOCK + 3600)
        self.t = expiry
        self.assertIn("saved", self.case())
        self.t += 1
        self.assertNotIn("saved", self.case())
        self.assertEqual(self.status()["count"], 0)
        self.act("retention", seconds=86400)
        self.assertNotIn("saved", self.case())
        self.assertEqual(self.e.val("SELECT count(*) FROM alert_snapshots"), 0)

    def test_increasing_retention_does_not_extend_a_saved_deadline(self):
        self.act("retention", seconds=3600)
        self.fire()
        self.act("retention", seconds=86400)
        self.assertEqual(self.case()["saved"]["expires"], CLOCK + 3600)
        self.t = CLOCK + 3601
        self.e.stop()
        self.e = replay_engine(self.home)
        self.assertNotIn("saved", self.case())
        self.assertEqual(self.status()["count"], 0)

    def test_review_keeps_evidence_but_reused_note_id_does_not(self):
        self.fire()
        self.act("review", note=self.note)
        self.assertEqual(self.case()["saved"]["tx"], 3000)
        with self.e.db:
            self.e.db.execute("DELETE FROM notes WHERE id=?", (self.note,))
            self.e.db.execute("INSERT INTO notes(id,t,kind,app) VALUES(?,?,?,?)",
                              (self.note, self.t, "spread", "Example"))
        self.assertNotIn("saved", self.case())

    def test_cap_drops_oldest_snapshots_without_deleting_alerts(self):
        with patch.object(engine.alert_snapshots, "LIMIT", 2):
            for i in range(5):
                self.put(3 * i, flow(app="App" + str(i)))
            self.assertEqual(self.e.val("SELECT count(*) FROM alert_snapshots"), 2)
            self.assertEqual(self.e.val("SELECT min(at) FROM alert_snapshots"), CLOCK + 9)
            self.assertGreater(self.e.val("SELECT count(*) FROM notes"), 2)

    def test_follow_up_cannot_run_beyond_thirty_minutes_or_count_duplicate_polls(self):
        self.policy(mode="details")
        self.fire()
        self.put(63, flow(delta=45))
        self.put(63, flow(delta=457))
        self.put(1860, flow(delta=99))
        self.put(1863, flow(delta=99))
        trace = self.case()["saved"]["trace"]
        self.assertEqual(trace["later"], 45)
        self.assertEqual(trace["coverage"], 3)

    def test_no_preconsent_labels_or_backfill_after_turning_on(self):
        self.policy(mode="off")
        for i in range(0, 58, 3):
            self.put(i, flow(ip="8.8.8.8"))
        self.policy(mode="details")
        self.put(60, flow(ip="1.1.1.1"))
        self.note = self.e.val("SELECT id FROM notes WHERE kind='spread'")
        saved = self.case()["saved"]
        self.assertNotIn("8.8.8.8", json.dumps(saved))
        self.assertEqual(saved["good"], 1)
        self.assertIsNone(saved["trace"])

    def test_off_means_no_extra_recording(self):
        self.policy(mode="off")
        self.fire()
        self.assertEqual(self.status()["count"], 0)
        self.assertNotIn("saved", self.case())

    def test_malformed_policy_or_payload_cannot_expand_visibility(self):
        for fields in ({}, {"mode": 1}, {"mode": "all"}, {"clear": 1}, {"clear": False},
                       {"clear": True, "mode": "totals"}, {"mode": "off", "where": "other"}):
            with self.assertRaises(ValueError):
                self.policy(**fields)
        self.fire()
        with self.e.db:
            self.e.db.execute("UPDATE alert_snapshots SET payload=?", ('{"private":"secret"}',))
        self.assertNotIn("saved", self.case())
        self.assertTrue(self.status()["skipped"])

    def test_snapshot_failure_does_not_lose_the_alert(self):
        with patch.object(engine.alert_snapshots.alert_minute, "capture", side_effect=ValueError("sensitive")):
            self.fire()
        self.assertEqual(self.case()["note"]["kind"], "spread")
        self.assertTrue(self.status()["skipped"])
        self.assertNotIn("sensitive", json.dumps(self.status()))

    def test_policy_revision_changes_even_if_deadline_is_shortened_then_extended(self):
        self.fire()
        original = self.status()["revision"]
        self.act("retention", seconds=3600)
        self.act("retention", seconds=86400)
        self.assertGreater(self.status()["revision"], original)

    def test_clock_rollback_never_returns_later_counts(self):
        self.policy(mode="details")
        self.fire()
        self.put(66, flow(delta=2000))
        self.t -= 3
        self.assertNotIn("saved", self.case())
        self.t += 3
        self.assertEqual(self.case()["saved"]["trace"]["later"], 2000)

    def test_corrupted_settings_fail_closed_after_restart(self):
        self.policy(mode="details")
        self.fire()
        with self.e.db:
            self.e.db.execute("UPDATE prefs SET val=NULL WHERE key='alertSnapshots'")
        self.e.stop()
        self.e = replay_engine(self.home)
        self.assertEqual(self.status()["mode"], "off")
        self.assertEqual(self.status()["count"], 0)

    def test_duplicate_leader_or_bad_totals_cannot_survive_the_read_boundary(self):
        self.policy(mode="details")
        self.fire()
        row = json.loads(self.e.val("SELECT payload FROM alert_snapshots"))
        row["peers"][1]["tx"] = row["trace"]["tx"]
        row["publicTx"] = row["tx"] = 2 * row["trace"]["tx"]
        with self.e.db:
            self.e.db.execute("UPDATE alert_snapshots SET payload=?", (json.dumps(row),))
        self.assertNotIn("saved", self.case())

    def test_ingest_rollback_also_drops_the_snapshot(self):
        original = self.e.snapshots.record
        def interrupted(*args):
            original(*args)
            if self.t == CLOCK + 60:
                self.assertEqual(self.e.val("SELECT COUNT(*) FROM alert_snapshots"), 1)
                raise RuntimeError("cancel")
        with patch.object(self.e.snapshots, "record", side_effect=interrupted):
            with self.assertRaisesRegex(RuntimeError, "cancel"):
                self.fire()
        self.assertEqual(self.status()["count"], 0)
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM notes"), 0)

    def test_opt_in_drops_the_poll_which_straddled_consent(self):
        self.put(0, flow(ip="8.8.8.8"))
        self.t = CLOCK + 1
        self.policy(mode="details")
        self.put(3, flow(ip="8.8.8.8"))
        for offset in range(6, 61, 3):
            self.put(offset, flow(ip="1.1.1.1"))
        self.note = self.e.val("SELECT id FROM notes WHERE kind='spread'")
        snapshot = self.case()["saved"]
        self.assertEqual(snapshot["good"], 19)
        self.assertNotIn("8.8.8.8", json.dumps(snapshot))

    def test_browser_signal_never_copies_hosts_or_creates_a_snapshot(self):
        self.policy(mode="details")
        self.e.browser.enabled = True
        self.put(0)
        self.e.browser.signals.append(dict(t=CLOCK + 3, signal="ERR_CERT_REVOKED",
                                           host="private.example", port=443, kind="site",
                                           source="origin.example", app="Google Chrome"))
        self.put(3, flow("Google Chrome"))
        self.assertEqual(self.e.val("SELECT count(*) FROM notes WHERE kind='transport'"), 1)
        self.assertEqual(self.status()["count"], 1)  # Only the first public connection.
        self.assertEqual(self.e.val("SELECT kind FROM alert_snapshots s JOIN notes n ON n.id=s.note"), "first")
        raw = self.e.val("SELECT payload FROM alert_snapshots")
        self.assertNotIn(".example", raw)
        self.assertNotIn("ERR_CERT", raw)

    def test_invalid_consent_timestamp_after_restart_fails_closed(self):
        self.policy(mode="details")
        self.fire()
        with self.e.db:
            self.e.db.execute("DELETE FROM prefs WHERE key='snapshotSince'")
        self.e.stop()
        self.e = replay_engine(self.home)
        self.assertEqual(self.status()["mode"], "off")
        self.assertNotIn("saved", self.case())
