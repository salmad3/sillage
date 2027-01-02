"""Sillage engine checks. All synthetic unless MAC_ENGINE_SMOKE=1."""

import copy
import io
import json
import os
import sqlite3
import sys
import tempfile
import time
import threading
import unittest
import zlib
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import engine
import run_samples
from platforms import replay

CLOCK = 1800000000


def replay_engine(folder):
    return engine.Engine(folder, host=replay)


def process(app="Example", pid=17, started=CLOCK - 10, cpu=1.0, rss=1024):
    return dict(app=app, name=app, pid=pid, ppid=1, started=started, cpu=cpu, rss=rss)


def flow(
    app="Example",
    pid=17,
    ip="8.8.8.8",
    port=443,
    delta=300,
    listen=False,
    local="192.0.2.100",
):
    return dict(
        app=app,
        name=app,
        pid=pid,
        started=CLOCK - 10,
        proto="TCP",
        local=local,
        lport=port if listen else 23004,
        remote="*" if listen else ip,
        rport=0 if listen else port,
        family=4,
        interface="en0",
        state="LISTEN" if listen else "ESTABLISHED",
        rx=2000,
        tx=6000,
        drx=300,
        dtx=delta,
        rtt=20.1,
        retrans=0,
    )


def sample(t, processes=None, flows=None, warnings=None):
    links = [
        dict(name=name, kind=k, up=True, drx=down, dtx=up, rx=200000, tx=100000)
        for name, k, down, up in [
            ("en0", "physical", 3000, 1500),
            ("en4", "physical", 300, 150),
            ("lo0", "loopback", 4500, 4500),
            ("utun1", "tunnel", 3000, 1500),
        ]
    ]
    return dict(
        ts=float(t),
        elapsed=3.0,
        interfaces=links,
        processes=copy.deepcopy(processes if processes is not None else [process()]),
        flows=copy.deepcopy(flows if flows is not None else [flow()]),
        warnings=warnings or [],
        system=dict(cpu=18.0, usedRam=1024, ram=4096, cores=8),
    )


class EngineTest(unittest.TestCase):
    def setUp(self):
        self.t = CLOCK
        self.tmp = tempfile.TemporaryDirectory(prefix="scope-synthetic-")
        self.addCleanup(self.tmp.cleanup)
        self.clock = patch.object(engine, "now", lambda: self.t)
        self.clock.start()
        self.addCleanup(self.clock.stop)
        self.e = replay_engine(self.tmp.name)
        self.addCleanup(lambda: self.e.stop())

    def put(self, offset, **kwargs):
        self.t = CLOCK + offset
        s = sample(self.t, **kwargs)
        self.e.ingest(s)
        return s

    def act(self, action, **kwargs):
        return self.e.handle(dict(action=action, **kwargs))

    def history(self, view="connections", **kwargs):
        return self.act("history", view=view, **kwargs)

    def test_the_map_shows_recent_traffic_and_traces_only_when_asked(self):
        self.put(0, processes=[process()], flows=[flow()])
        self.put(3, processes=[process()], flows=[flow(delta=7000)])
        shown = self.act("map")
        self.assertEqual([(k["app"], k["tx"], k["open"]) for k in shown["links"]], [("Example", 7000, 1)])
        (company,) = shown["companies"]
        self.assertEqual((company["route"], shown["waiting"], shown["provider"]), (None, 1, None))
        self.assertIsNone(shown["connections"])
        chosen = self.act("map", app="Example", company=company["key"])["connections"]
        self.assertEqual((chosen["total"], chosen["rows"][0]["remote"], chosen["rows"][0]["tx"]), (1, company["address"], 7000))
        self.assertEqual(self.act("map", app="Other")["connections"], dict(rows=[], total=0))
        self.assertEqual(shown["job"], dict(running=False, done=0, total=0, failed=0))
        with self.assertRaisesRegex(ValueError, "Tracing is unavailable"):
            self.act("map", trace="new")
        with self.assertRaisesRegex(ValueError, "Unknown time range"):
            self.act("map", span=60)
        self.t += 400
        self.assertEqual(self.act("map")["links"], [])

    def test_a_device_beside_this_computer_is_not_on_the_map(self):
        self.put(0, processes=[process()], flows=[flow()])
        self.put(3, processes=[process()], flows=[flow(delta=7000)])
        self.assertEqual(len(self.act("map")["links"]), 1)
        with patch.object(engine.pathmap.tracer, "beside", return_value=True):
            self.assertEqual(self.act("map")["links"], [])

    def test_pausing_stops_a_trace(self):
        with patch.object(self.e.survey, "cancel") as cancel:
            self.act("pause")
        cancel.assert_called()

    def test_clearing_history_also_clears_the_routes(self):
        with patch.object(self.e.survey, "clear") as clear:
            self.act("clear")
        clear.assert_called()

    def test_the_slowness_check_starts_only_when_asked(self):
        with self.assertRaisesRegex(ValueError, "Use the internet"):
            self.act("check", start=True)
        self.put(0, processes=[process()], flows=[flow()])
        self.put(3, processes=[process()], flows=[flow(delta=7000)])
        with patch.object(self.e.check, "start") as start:
            (company,) = self.act("check", choices=True)["choices"]
            self.assertEqual((self.act("check")["phase"], self.act("check")["choices"]), ("", None))
            start.assert_not_called()
            self.act("check", start=True, company=company["key"])
            (targets, chosen, best, at), _ = start.call_args
            self.assertEqual(([end.key for end in targets], chosen, at), ([company["key"]], company["key"], self.t))
            self.assertEqual(best, dict(down=None, up=None))
            with self.assertRaisesRegex(ValueError, "No recent traffic"):
                self.act("check", start=True, company="elsewhere")

    def test_pausing_stops_the_check_and_clearing_forgets_it(self):
        self.put(0, processes=[process()], flows=[flow()])
        self.put(3, processes=[process()], flows=[flow(delta=7000)])
        with patch.object(self.e.check, "cancel") as cancel, patch.object(self.e.check, "clear") as clear:
            self.act("pause")
            cancel.assert_called()
            with self.assertRaisesRegex(ValueError, "Resume monitoring"):
                self.act("check", start=True)
            self.act("clear")
            clear.assert_called()

    def test_the_provider_history_is_off_until_the_user_turns_it_on(self):
        shown = self.act("provider")
        self.assertEqual((shown["enabled"], shown["kept"], shown["status"], shown["spells"]), (False, True, dict(phase="off"), []))
        with self.assertRaisesRegex(ValueError, "Tracing is unavailable"):
            self.act("provider", enabled=True)
        self.assertFalse(self.act("provider")["enabled"])
        with patch.object(replay, "routes", object), patch.object(self.e.provider.watch, "start") as start:
            self.assertTrue(self.act("provider", enabled=True)["enabled"])
            start.assert_called_once_with(0)
            for action in (dict(action="pause"), dict(action="retention", seconds=86400)):
                with patch.object(self.e.provider.watch, "stop") as stop:
                    self.e.handle(action)
                    stop.assert_called()
            start.reset_mock()
            self.act("resume")  # History is too short now.
            start.assert_not_called()
            self.act("retention", seconds=engine.WEEK)
            start.assert_called_once()
        with self.assertRaisesRegex(ValueError, "on or off"):
            self.act("provider", enabled="yes")

    def test_the_choice_and_the_record_survive_a_restart_but_not_clearing(self):
        with patch.object(replay, "routes", object), patch.object(engine.provider.watch.Watch, "start") as start:
            self.act("provider", enabled=True)
            stop = threading.Event()
            self.e.provider._save(stop, "stretch", self.t - 100, self.t, None)
            stop.set()
            self.e.provider._save(stop, "stretch", self.t - 900, self.t - 800, None)
            self.e.stop()
            start.reset_mock()
            self.e = replay_engine(self.tmp.name)
            start.assert_called_once()
            shown = self.act("provider")
            self.assertEqual((shown["enabled"], shown["stretches"]), (True, [[self.t - 100, self.t]]))
            self.act("clear")
            shown = self.act("provider")
            self.assertEqual((shown["enabled"], shown["stretches"]), (True, []))

    def test_a_recorder_that_hangs_is_not_shown_as_watching(self):
        self.e.provider.watch._state = dict(phase="watching", at=self.t - 60)
        self.assertEqual(self.act("provider")["status"]["phase"], "watching")
        self.t += 120
        self.assertEqual(self.act("provider")["status"], dict(phase="settling"))

    def test_short_retention_stops_provider_even_if_storage_fails(self):
        with patch.object(replay, "routes", object), patch.object(self.e.provider.watch, "start"):
            self.act("provider", enabled=True)
            with patch.object(self.e.provider.watch, "stop") as stop, patch.object(
                    self.e, "flush", side_effect=sqlite3.OperationalError("disk full")):
                with self.assertRaises(sqlite3.OperationalError):
                    self.act("retention", seconds=86400)
                stop.assert_called()
            self.e.provider._save(threading.Event(), "stretch", self.t - 10, self.t, None)
            self.assertEqual(self.e.val("SELECT COUNT(*) FROM net_stretches"), 0)
            with self.assertRaises(ValueError):
                self.act("provider", enabled=True)
            self.act("provider", enabled=False)
            self.assertFalse(self.act("snapshot")["providerEnabled"])

    def test_the_provider_history_asks_companies_that_apps_used(self):
        self.put(0, processes=[process()], flows=[flow()])
        self.put(3, processes=[process()], flows=[flow(delta=7000)])
        (end,), peak = self.e.provider._choose()
        self.assertEqual((end.address, peak), ("8.8.8.8", dict(down=None, up=None)))

    @patch.object(engine.changes, "FULL", 3)
    def test_changes_are_learned_kept_and_cleared(self):
        day = 86400
        for ago in (4, 3, 2, 1):
            for second in (0, 3):
                self.put(second - ago * day, processes=[process(started=CLOCK - 5 * day)])
        self.put(0, processes=[process(started=CLOCK - 5 * day)], flows=[flow(), flow(ip="1.1.1.1")])
        self.put(3, processes=[process(started=CLOCK - 5 * day)], flows=[flow(), flow(ip="1.1.1.1", delta=7000)])
        report = self.act("changes")
        self.assertTrue(report["kept"])
        (found,) = report["changed"]
        self.assertEqual((found["app"], [p["name"] for p in found["places"]]), ("Example", ["Cloudflare"]))
        self.assertEqual(found["places"][0]["tx"], 7000)
        self.assertEqual([row["app"] for row in self.act("changes", day=report["day"] - 1)["usual"]], ["Example"])
        self.put(6, processes=[dict(process(started=CLOCK - 5 * day), system=True)])
        self.assertEqual([row["places"] for row in self.act("changes")["system"]], [["Cloudflare"]])
        # The record outlives the detailed history but not a shorter setting.
        self.t = CLOCK + 9 * day
        self.act("snapshot")
        self.assertEqual(sum(bool(row["watched"]) for row in self.act("changes")["days"]), 5)
        self.act("retention", seconds=day)
        self.put(9 * day + 3)
        self.assertEqual((self.act("changes")["since"], self.act("changes")["kept"]), (None, False))
        self.act("retention", seconds=7 * day)
        self.put(9 * day + 6)
        self.assertEqual(self.act("changes")["since"], self.act("changes")["today"])
        self.act("clear")
        self.assertEqual([self.e.val("SELECT COUNT(*) FROM " + table) for table in engine.habits.TABLES], [0] * len(engine.habits.TABLES))

    def test_changes_start_from_the_saved_history(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        first = replay_engine(folder.name)
        for second in (0, 3):
            self.t = CLOCK + second
            first.ingest(sample(self.t))
        with first.db:
            engine.habits.erase(first.db)
        first.stop()
        again = replay_engine(folder.name)
        self.addCleanup(again.stop)
        self.assertEqual(again.rows("SELECT app,name,rx FROM habits"), [dict(app="Example", name="Google LLC", rx=0)])

    def test_slow_version_lookup_cannot_delay_the_next_commit(self):
        started, release, committed = threading.Event(), threading.Event(), threading.Event()
        lookups = []

        def read(row):
            lookups.append(row["pid"])
            started.set()
            release.wait(10)
            return "example.app", "1.2"

        def write():
            self.e._write_poll(0, sample(CLOCK, [process(), process(pid=18)]), None, False)
            self.e._write_poll(0, sample(CLOCK + 3, [process(pid=19)], [flow(pid=19)]), None, False)
            committed.set()

        self.t += 3
        self.e.versions = engine.versions.Reader(read)
        writer = threading.Thread(target=write)
        writer.start()
        try:
            self.assertTrue(started.wait(3))
            self.assertTrue(committed.wait(2), "version lookup blocked the history writer")
            self.assertEqual(self.e.val("SELECT MAX(t) FROM readings"), CLOCK + 3)
            self.assertEqual(lookups, [17])
            # Returning to long retention must not revive the pending result.
            self.act("retention", seconds=86400)
            self.act("retention", seconds=604800)
        finally:
            release.set()
            writer.join(3)
        self.e._version_worker.join(3)
        self.assertFalse(self.e._version_worker.is_alive())
        self.assertEqual(lookups, [17], "continued reading files after retention changed")
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM habit_versions"), 0)

    def test_a_version_is_noted_outside_the_lock(self):
        def read(row):
            taken = threading.Thread(target=lambda: free.append(self.e.lock.acquire(timeout=1) and not self.e.lock.release()))
            taken.start()
            taken.join()
            return "example.app", "1.2"

        free = []
        self.e.versions = engine.versions.Reader(read)
        self.put(0)
        self.e.note_versions(self.e.epoch)
        self.e._version_worker.join(3)
        self.assertEqual(self.e.rows("SELECT * FROM habit_versions"),
                         [dict(app="Example", product="example.app", version="1.2", first=CLOCK - 10, last=CLOCK - 10)])
        self.assertEqual(free, [True])
        with patch.object(self.e.versions, "pending", side_effect=AssertionError):
            self.e.note_versions(self.e.epoch - 1)
        # A running app is noted again after its record is erased.
        with patch.object(engine.versions, "Reader", lambda _, make=engine.versions.Reader: make(read)):
            for action in (dict(action="clear"), dict(action="retention", seconds=86400)):
                with self.subTest(**action):
                    self.act(**action)
                    self.act("retention", seconds=604800)
                    self.act("resume")
                    self.put(3)
                    self.e.note_versions(self.e.epoch)
                    self.e._version_worker.join(3)
                    self.assertEqual(self.e.val("SELECT COUNT(*) FROM habit_versions"), 1)

    def test_a_version_read_before_history_was_cleared_is_dropped(self):
        for action in (dict(action="clear"), dict(action="retention", seconds=86400)):
            with self.subTest(**action):
                self.act("retention", seconds=604800)
                self.act("resume")
                self.e.versions = engine.versions.Reader(lambda row: self.act(**action) and ("example.app", "1.2"))
                self.put(0)
                self.e.note_versions(self.e.epoch)
                self.e._version_worker.join(3)
                self.assertEqual(self.e.val("SELECT COUNT(*) FROM habit_versions"), 0)

    def test_a_partial_sample_adds_nothing_to_the_daily_record(self):
        for source in ("network", "processes"):
            with self.subTest(source=source):
                item = sample(self.t)
                item["sources"] = {**dict(network=True, processes=True, interfaces=True), source: False}
                self.e.ingest(item)
                self.assertEqual(self.e.val("SELECT COUNT(*) FROM habits"), 0)

    def test_saved_runs_can_be_listed_read_and_cleared(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)  # Runs after the database closes.
        e = replay_engine(folder.name)
        self.addCleanup(e.db.close)
        for index in (1, 2):
            e.runs.save(run_samples.summary(index), [run_samples.connection()])
        listed = e.handle(dict(action="runs"))
        self.assertEqual(len(listed["runs"]), 2)
        newest, oldest = (run["id"] for run in listed["runs"])
        self.assertEqual(e.handle(dict(action="run", run=newest))["rows"][0]["seen"], 1)
        self.assertEqual(len(e.handle(dict(action="run", run=newest, against=oldest))["earlier"]), 1)
        with self.assertRaises(ValueError):
            e.handle(dict(action="run", run="../history"))
        self.assertEqual(len(e.handle(dict(action="removeRun", run=oldest))["runs"]), 1)
        e.handle(dict(action="clear"))
        self.assertEqual(e.handle(dict(action="runs"))["runs"], [])

    def test_app_time_totals_and_burst(self):
        for second in range(0, 181, 3):
            self.put(second, flows=[flow(delta=300)])
        for second in range(183, 195, 3):
            self.put(second, flows=[flow(delta=6 * 1024**2)])
        totals = self.history("totals", app="Example")
        self.assertEqual(totals["total"], 1)
        self.assertEqual(totals["rows"][0]["tx"], 60 * 300 + 4 * 6 * 1024**2)
        self.assertEqual(
            self.history("totals", span=60)["rows"][0]["tx"], 300 + 4 * 6 * 1024**2
        )
        self.assertEqual(self.history("signals")["rows"][0]["kind"], "burst")
        self.act("clear")
        self.assertEqual(self.history("totals")["total"], 0)
        self.assertFalse(self.e.baselines)

    def test_public_baseline_ignores_local_bursts(self):
        for second in range(0, 225, 3):
            self.put(
                second,
                flows=[
                    flow(ip="127.0.0.1", delta=300 if second < 180 else 6 * 1024**2)
                ],
            )
        self.assertEqual(self.history("signals")["total"], 0)

    def test_duplicate_second_keeps_consistent_totals(self):
        self.put(0)
        self.put(3)
        self.put(3, flows=[flow(delta=600000)])
        self.assertEqual(self.history("totals")["rows"][0]["tx"], 300)
        self.assertEqual(self.history()["rows"][0]["tx"], 300)
        self.assertEqual(self.act("investigate", app="Example")["totals"]["tx"], 300)
        self.act("pause")
        self.act("resume")
        self.put(3)
        self.assertEqual(self.act("investigate", app="Example")["totals"]["tx"], 300)

    def test_source_loss_and_recovery_not_reported_as_idle(self):
        self.put(0)
        self.put(3)
        self.t = CLOCK + 6
        partial = sample(self.t, flows=[flow(delta=999999999)])
        partial["sources"] = dict(network=False, processes=True, interfaces=True)
        self.e.ingest(partial)
        self.assertFalse(partial["sources"]["networkRates"])
        self.assertEqual(partial["flows"][0]["dtx"], 0)
        self.assertTrue(partial["sources"]["physicalRates"])
        recovered = self.put(9)
        self.assertFalse(recovered["sources"]["networkRates"])
        self.assertEqual(recovered["flows"][0]["dtx"], 0)
        self.t = CLOCK + 12
        without_links = sample(self.t)
        without_links["interfaces"] = []
        self.e.ingest(without_links)
        self.assertTrue(without_links["sources"]["networkRates"])
        self.assertFalse(without_links["sources"]["physicalRates"])
        restored_links = self.put(15)
        self.assertFalse(restored_links["sources"]["physicalRates"])
        self.assertTrue(self.put(18)["sources"]["physicalRates"])
        trend = self.act("snapshot")["series"]
        self.assertEqual([b["coverage"] for b in trend], [3, 3, 3, 3, 0, 0, 3])
        self.assertEqual([b["detailedCoverage"] for b in trend], [3, 3, 0, 0, 3, 3, 3])
        self.assertIsNone(trend[-2]["up"])
        self.assertEqual(self.history("totals")["rows"][0]["tx"], 1200)
        self.assertEqual(self.history()["rows"][0]["tx"], 1200)
        self.assertEqual(self.act("investigate", app="Example")["totals"]["tx"], 1200)
        self.act("clear")
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM interface_gaps"), 0)

    def test_short_poll_dropout_breaks_sustained_observation(self):
        high = [flow(delta=18 * 1024**2)]
        self.put(0)
        self.put(3, flows=high)
        self.put(9, flows=high)
        self.put(12, flows=high)
        self.assertEqual(self.history("signals")["total"], 0)
        self.put(15, flows=high)
        self.assertEqual(self.history("signals")["rows"][0]["kind"], "upload")

    def test_spread_requires_fresh_contact_and_not_just_idle_sockets(self):
        self.act("rules", rules={"spread": {"threshold": 2}})
        idle = [dict(flow(ip=ip), dtx=0, drx=0) for ip in ("8.8.8.8", "9.9.9.9")]
        for t in range(0, 67, 3):
            self.put(t, flows=idle)
        self.assertEqual(self.history("signals")["total"], 0)
        self.put(69, flows=[dict(f, state="TIME_WAIT") for f in idle])
        self.assertEqual(self.history("signals")["total"], 0)
        self.put(72, flows=[dict(f, drx=5) for f in idle])
        self.assertEqual(self.history("signals")["rows"][0]["kind"], "spread")

    def test_spread_counts_peers_without_claiming_the_app_initiated_connections(self):
        self.act("rules", rules={"spread": {"threshold": 2}})
        for t in range(0, 60, 3):
            self.put(t, flows=[])
        self.put(60, flows=[dict(flow(ip=ip), state="CLOSED", closed=True, opening=kind)
                            for ip, kind in (("8.8.8.8", "accepted"), ("9.9.9.9", "connected"))])
        note, = [r for r in self.history("signals")["rows"] if r["kind"] == "spread"]
        self.assertEqual(note["title"], "Many public addresses")
        self.assertIn("2 distinct public IPs observed", note["body"])

    def test_pending_handshake_alone_is_not_a_first_connection(self):
        self.put(0, flows=[])
        pending = dict(flow(), state="SYN_SENT", drx=0, dtx=0)
        self.put(3, flows=[pending])
        self.assertEqual(self.history("signals")["total"], 0)
        self.put(6, flows=[dict(pending, state="ESTABLISHED")])
        self.assertEqual(self.history("signals")["rows"][0]["kind"], "first")

    def test_first_then_burst_needs_independent_signal_to_be_urgent(self):
        self.put(0, flows=[])
        for t in range(3, 183, 3):
            self.put(t, flows=[flow(delta=3 * 256 * 1024)])
        # 1 MiB/s meets the absolute floor, but not 8x baseline.
        for t in range(183, 195, 3):
            self.put(t, flows=[flow(delta=3 * 1024**2)])
        self.assertEqual(self.act("triage")["counts"]["info"], 1)
        for t in range(195, 207, 3):
            self.put(t, flows=[flow(delta=9 * 1024**2)])
        (group,) = self.act("triage")["groups"]
        self.assertEqual(group["kinds"], ["first", "burst"])
        self.assertEqual(group["level"], "review")
        self.assertEqual(group["last"] - group["first"], 201)
        self.put(207, flows=[flow(), flow(listen=True, local="*", port=6200)])
        (group,) = self.act("triage")["groups"]
        self.assertEqual(group["kinds"], ["first", "burst", "listen"])
        self.assertEqual(group["level"], "urgent")

    def test_failed_background_prune_retries(self):
        self.e.last_prune = CLOCK - 60
        with patch.object(self.e, "clean", side_effect=sqlite3.OperationalError("busy")):
            self.e._background_cleanup()
        self.assertIn("Retrying", self.e.error)
        self.assertEqual(self.e.last_prune, CLOCK - 60)
        self.e._background_cleanup()
        self.assertEqual(self.e.last_prune, CLOCK)

    def test_clock_rollback_hides_future_samples_signals_and_deltas(self):
        self.put(0, flows=[])
        self.put(6)
        self.assertEqual(self.history("signals")["total"], 1)
        self.t = CLOCK + 3
        self.assertTrue(all(r["t"] <= self.t for r in self.act("snapshot")["series"]))
        self.assertEqual(self.history()["total"], 0)
        self.assertEqual(self.history("signals")["total"], 0)
        self.assertEqual(self.act("snapshot")["new"], 0)
        resumed = self.put(3)
        self.assertFalse(resumed["sources"]["physicalRates"])
        self.assertFalse(resumed["sources"]["networkRates"])
        self.assertEqual(resumed["elapsed"], 0)
        self.assertEqual(self.act("snapshot")["series"][-1]["coverage"], 0)

    def test_failed_write_cannot_leak_bytes_through_later_flush(self):
        self.put(0)
        self.e.db.execute(
            """CREATE TEMP TRIGGER reject BEFORE INSERT ON socket_delta
               BEGIN SELECT RAISE(ABORT, 'simulated storage failure'); END"""
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.put(3, flows=[flow(delta=3000)])
        self.e.db.execute("DROP TRIGGER reject")
        self.assertEqual(self.history()["rows"][0]["tx"], 0)
        self.assertEqual(self.history("totals")["total"], 0)
        self.assertEqual(self.put(6)["flows"][0]["seenTx"], 0)
        self.assertEqual(self.put(9)["flows"][0]["seenTx"], 300)
        self.assertEqual(self.act("investigate", app="Example")["totals"]["tx"], 300)

    def test_classification(self):
        for addr, kind in [
            ("*", "Any"),
            ("::", "Any"),
            ("127.0.0.1", "Loopback"),
            ("::ffff:127.0.0.1", "Loopback"),
            ("fe80::1%en0", "Link-local"),
            ("10.0.0.5", "Private"),
            ("224.0.0.251", "Multicast"),
            ("8.8.8.8", "Internet"),
            ("not-a-host", "Unknown"),
        ]:
            self.assertEqual(engine.classify(addr), kind)

    def test_aggregation_rates_and_lifecycle(self):
        first = self.put(0)
        self.assertEqual(
            (first["down"], first["up"], first["flows"][0]["seenTx"]), (0, 0, 0)
        )
        next_sample = self.put(
            3, processes=[process(), process(pid=18, cpu=23.0, rss=512)]
        )
        self.assertEqual((next_sample["down"], next_sample["up"]), (1100, 550))
        self.assertEqual(next_sample["flows"][0]["seenTx"], 300)
        self.assertEqual(next_sample["peers"], 1)
        (app,) = self.act("snapshot")["apps"]
        self.assertEqual(
            (app["cpu"], app["rss"], app["processes"], app["up"]), (24.0, 1536, 2, 100)
        )
        self.put(6, processes=[process(cpu=50.0, rss=3000)], flows=[flow(delta=600)])
        self.put(9, processes=[], flows=[])
        (conn,) = self.history()["rows"]
        self.assertEqual(
            (conn["first"], conn["last"], conn["rx"], conn["tx"]),
            (CLOCK, CLOCK + 6, 600, 900),
        )
        (proc,) = self.history("processes", search="17")["rows"]
        self.assertEqual(
            (proc["first"], proc["last"], proc["rss"], proc["cpu"]),
            (CLOCK, CLOCK + 6, 3000, 50.0),
        )
        self.put(12, processes=[process(started=CLOCK + 10)])
        self.assertEqual(self.history()["total"], 2)
        self.assertEqual(self.history("processes")["total"], 3)
        self.assertEqual(self.history(app="Other")["total"], 0)
        self.assertEqual(self.history(search="8.8.8.8")["total"], 2)
        self.assertEqual(self.history(search="' OR 1=1 --")["total"], 0)
        self.assertEqual(self.history("processes", search="eXaMpLe")["total"], 3)
        self.assertEqual(sum(x["rx"] for x in self.act("snapshot")["series"]), 4 * 3300)
        self.assertEqual(sum(x["tx"] for x in self.act("snapshot")["series"]), 4 * 1650)

    def test_new_network_signals_and_review(self):
        baseline = [flow(listen=True, port=8050, local="*")]
        self.put(0, flows=baseline)
        self.assertEqual(self.history("signals")["total"], 0)
        self.put(3, flows=baseline + [flow(listen=True, port=7100, local="127.0.0.1")])
        self.assertEqual(self.history("signals")["total"], 0)
        self.put(6, flows=baseline + [flow(listen=True, port=9000, local="*"), flow()])
        notes = self.history("signals")["rows"]
        self.assertEqual({n["kind"] for n in notes}, {"first", "listen"})
        self.assertEqual(self.act("snapshot")["new"], 2)
        listen = next(row for row in notes if row["kind"] == "listen")
        self.assertIn("9000", listen["body"])
        self.act("review", note=listen["id"])
        self.assertEqual(self.history("signals", onlyNew=True)["total"], 1)
        self.act("review", note=listen["id"], value=False)
        self.assertEqual(self.act("snapshot")["new"], 2)
        self.put(9, flows=[])
        self.put(12, flows=baseline + [flow()])
        self.assertEqual(self.history("signals")["total"], 2)

    def test_sustained_signals_and_cooldown(self):
        process_high = process(cpu=96.0, rss=3 * 1024**3)

        def traffic(t):
            return self.put(
                t,
                processes=[process_high],
                flows=[flow(ip="8.8.8." + str(i)) for i in range(1, 42)]
                + [flow(ip="9.9.9.9", delta=18 * 1024**2)],
            )

        for t in range(0, 9, 3):
            traffic(t)
        self.assertEqual(self.history("signals")["total"], 0)
        traffic(9)
        self.assertEqual(self.history("signals")["rows"][0]["kind"], "upload")
        for t in range(12, 46, 3):
            traffic(t)
        self.assertEqual(
            {n["kind"] for n in self.history("signals")["rows"]}, {"cpu", "upload"}
        )
        for t in range(48, 100, 3):
            traffic(t)
        rows = self.history("signals")["rows"]
        self.assertEqual({n["kind"] for n in rows}, {"cpu", "upload", "ram", "spread"})
        self.assertEqual(len(rows), 4)

    def test_gaps_do_not_count_as_sustained_activity(self):
        for offset in [
            0,
            3,
            6,
            9,
            12,
            15,
            18,
            21,
            24,
            27,
            30,
            33,
            36,
            60,
            63,
            66,
            69,
            72,
        ]:
            s = self.put(offset, processes=[process(cpu=87.0)])
            if offset == 60:
                self.assertEqual(s["up"], 0)
        self.assertEqual(self.history("signals")["total"], 0)
        self.assertEqual(self.history()["total"], 2)
        self.assertEqual(self.history("processes")["total"], 2)

    def test_retention_persistence_and_clear(self):
        self.put(0, flows=[])
        self.put(3)
        self.put(6, flows=[], processes=[])
        self.put(
            4000,
            flows=[flow(app="Recent", pid=99)],
            processes=[process(app="Recent", pid=99)],
        )
        self.assertEqual(self.history(span=engine.WEEK)["total"], 2)
        self.assertEqual(self.history(span=60)["total"], 1)
        self.assertEqual(self.history("signals", span=engine.WEEK)["total"], 1)
        for secs in [0, -1, 60, engine.WEEK + 1]:
            with self.assertRaises(ValueError):
                self.act("retention", seconds=secs)
        self.act("retention", seconds=3600)
        self.assertEqual(self.history(span=engine.WEEK)["total"], 1)
        self.assertEqual(self.history("signals", span=engine.WEEK)["total"], 0)
        self.assertEqual(self.history("processes", span=engine.WEEK)["total"], 1)
        self.assertEqual(self.act("snapshot")["first"], self.t)
        self.e.stop()
        self.e = replay_engine(self.tmp.name)
        self.assertEqual(self.e.retention, 3600)
        self.assertEqual(self.history()["total"], 1)
        self.act("pause")
        self.assertFalse(self.e.live)
        self.assertTrue(self.act("resume")["live"])
        self.put(4003)
        clean = self.act("clear")
        self.assertFalse(clean["live"])
        self.assertIsNone(clean["sample"])
        self.assertFalse(clean["signals"])
        self.assertFalse(clean["series"])
        for table in ("tasks", "readings", "connections", "notes"):
            self.assertEqual(self.e.val("SELECT COUNT(*) FROM " + table), 0)

    def test_seven_day_expiry(self):
        self.put(0, flows=[])
        self.put(3)
        self.put(6, flows=[], processes=[])
        self.put(engine.WEEK + 12, flows=[], processes=[])
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM readings"), 1)
        for table in ("tasks", "connections", "notes"):
            self.assertEqual(self.e.val("SELECT COUNT(*) FROM " + table), 0)

    def test_history_paging(self):
        self.put(0, flows=[flow(ip="8.8.8." + str(i)) for i in range(1, 181)])
        page1 = self.history()
        page2 = self.history(offset=150)
        self.assertEqual(
            (page1["total"], len(page1["rows"]), len(page2["rows"])), (180, 150, 30)
        )
        self.assertEqual(len({r["id"] for r in page1["rows"] + page2["rows"]}), 180)

    def test_listener_failure_recovery(self):
        baseline = [flow(listen=True, port=8080, local="*")]
        self.put(0, flows=baseline)
        self.put(
            3,
            flows=[],
            warnings=[
                "Socket sample unavailable. Per-app network counters are incomplete."
            ],
        )
        self.put(6, flows=baseline)
        self.assertEqual(self.history("signals")["total"], 0)
        self.assertEqual(self.history()["total"], 1)
        unavailable = sample(CLOCK + 9, flows=[])
        unavailable["sources"] = {"network": False, "processes": True}
        self.e.ingest(unavailable)
        self.put(12, flows=baseline)
        self.assertEqual(self.history("signals")["total"], 0)
        self.put(15, flows=baseline + [flow(listen=True, port=8081, local="*")])
        self.assertEqual(self.history("signals")["total"], 1)

    def test_history_flush_and_interface_up_flag(self):
        first = self.put(0)
        self.assertIs(first["interfaces"][0]["isUp"], True)
        self.assertEqual(first["interfaces"][0]["up"], 0)
        engine.aggregate(first)
        self.assertIs(first["interfaces"][0]["isUp"], True)
        second = self.put(3, processes=[process(cpu=23, rss=5500)])
        self.assertIs(second["interfaces"][0]["isUp"], True)
        self.assertEqual(second["interfaces"][0]["up"], 500)
        (c,) = self.history()["rows"]
        (p,) = self.history("processes")["rows"]
        self.assertEqual(
            (c["last"], c["tx"], p["last"], p["cpu"], p["rss"]),
            (self.t, 300, self.t, 23, 5500),
        )

    def test_retention_spanning_records(self):
        self.put(0, processes=[process(cpu=90, rss=9999)])
        self.put(3, processes=[process(cpu=15, rss=999)])
        # Force the rollover without waiting an hour and without crossing
        # the normal 15-second flush interval.
        self.e.retention = 4
        self.put(6, processes=[process(cpu=10, rss=1500)])
        (p,) = self.e.rows("SELECT * FROM tasks")
        (c,) = self.e.rows("SELECT * FROM connections")
        self.assertEqual((p["first"], p["cpu"], p["rss"]), (self.t, 10, 1500))
        self.assertEqual((c["first"], c["rx"], c["tx"]), (self.t, 300, 300))
        self.put(9, processes=[process(cpu=35, rss=3300)])
        self.assertEqual(self.history()["rows"][0]["tx"], 600)
        self.assertEqual(self.history("processes")["rows"][0]["cpu"], 35)

    def test_shorter_retention_during_pause(self):
        self.put(0, processes=[process(cpu=90, rss=9999)])
        self.put(3, processes=[process(cpu=15, rss=999)])
        self.act("pause")
        self.t = CLOCK + 3602
        self.act("retention", seconds=3600)
        s = self.act("snapshot")
        self.assertTrue(s["sample"])
        self.assertEqual(s["sample"]["flows"][0]["since"], CLOCK + 3)
        self.assertEqual(s["sample"]["flows"][0]["seenTx"], 0)
        (p,) = self.history("processes")["rows"]
        self.assertEqual((p["first"], p["cpu"], p["rss"]), (CLOCK + 3, 15, 999))
        self.t += 2
        expired = self.act("snapshot")
        self.assertFalse(expired["live"])
        self.assertIsNone(expired["sample"])
        self.assertEqual(expired["apps"], [])
        self.assertEqual(self.history()["total"], 0)
        self.assertEqual(self.history("processes")["total"], 0)

    def test_pause_stops_collection_before_fallible_history_work(self):
        self.put(0)
        self.e.collector = object()
        epoch = self.e.epoch
        self.e.last_prune = CLOCK - 60
        self.e.browser.requests.append({"t": CLOCK})
        with patch.object(self.e, "clean", side_effect=sqlite3.OperationalError("busy")):
            with self.assertRaises(sqlite3.OperationalError):
                self.act("pause")
        self.assertFalse(self.e.live)
        self.assertIsNone(self.e.collector)
        self.assertGreater(self.e.epoch, epoch)
        self.assertFalse(self.e.browser.requests)
        self.assertFalse(self.act("snapshot")["live"])

    def test_pause_reports_flush_failure_and_resume_starts_fresh(self):
        self.put(0)
        self.put(3)
        with patch.object(self.e, "write_flows", side_effect=sqlite3.OperationalError("busy")):
            paused = self.act("pause")
        self.assertFalse(paused["live"])
        self.assertIn("could not save", paused["error"])
        self.assertTrue(self.act("resume")["live"])
        self.assertFalse(self.e.error)
        self.assertEqual(self.put(6)["up"], 0)

    def test_clear_does_not_depend_on_scheduled_pruning(self):
        self.put(0)
        self.e.last_prune = CLOCK - 60
        with patch.object(self.e, "clean", side_effect=sqlite3.OperationalError("busy")):
            self.assertFalse(self.act("clear")["live"])
        self.assertEqual(self.e.val("SELECT count(*) FROM readings"), 0)

    def test_clear_reports_committed_deletion_if_compaction_fails(self):
        self.put(0)
        # VACUUM needs a separate temporary database after DELETE commits.
        def deny_compaction(action, *_):
            return sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_ATTACH else sqlite3.SQLITE_OK

        self.e.db.set_authorizer(deny_compaction)
        try:
            cleared = self.act("clear")
        finally:
            self.e.db.set_authorizer(lambda *_: sqlite3.SQLITE_OK)
        self.assertFalse(cleared["live"])
        self.assertIsNone(cleared["sample"])
        self.assertEqual(self.e.val("SELECT count(*) FROM readings"), 0)
        self.assertIn("reclaim", cleared["error"])

    def test_resume_resets_rates_and_clear_drops_collector(self):
        class FakeCollector:
            pass

        self.e.collector = initial = FakeCollector()
        self.e._collector_factory = FakeCollector
        self.put(0)
        self.put(3)
        self.act("pause")
        self.assertIsNone(self.e.collector)
        self.act("resume")
        self.assertIsNot(initial, self.e.collector)
        fresh = self.put(6)
        self.assertEqual(
            (
                fresh["up"],
                fresh["down"],
                fresh["flows"][0]["seenRx"],
                fresh["interfaces"][0]["up"],
            ),
            (0, 0, 0, 0),
        )
        self.assertIs(fresh["interfaces"][0]["isUp"], True)
        self.assertEqual(self.put(9)["up"], 550)
        self.act("clear")
        self.assertIsNone(self.e.collector)
        self.assertIsNone(self.e.current)
        self.assertFalse(self.e.opened)
        self.assertEqual(self.history()["total"], 0)
        self.act("resume")
        self.assertIsInstance(self.e.collector, FakeCollector)

    def test_graph_and_saved_sample_round_after_summing_physical_interfaces(self):
        self.put(0)
        for offset, elapsed, rx, tx, expected in [
            (3, 3, 119654, 43775, (39885, 14592)),
            (6, 3, 28585, 3071, (9528, 1024)),
            (8, 2, 5, 7, (2, 4)),
            (9, 0.05, 1, 2, (10, 20)),
        ]:
            with self.subTest(elapsed=elapsed, rx=rx, tx=tx):
                self.t = CLOCK + offset
                reading = sample(self.t)
                reading.update(elapsed=elapsed, sources=dict(physicalRates=True))
                reading["interfaces"][0].update(drx=rx - 1, dtx=tx - 1)
                reading["interfaces"][1].update(drx=1, dtx=1)
                live = engine.graph_point(reading)
                self.e.ingest(reading)
                saved = self.act("snapshot")["sample"]
                self.assertEqual((live["rx"], live["tx"], live["coverage"]), (rx, tx, elapsed))
                self.assertEqual((saved["down"], saved["up"]), expected)
                self.assertEqual((live["down"], live["up"]), expected)

    def test_graph_distinguishes_counter_loss_from_measured_zero(self):
        reading = sample(CLOCK, flows=[flow(), flow(listen=True), dict(flow(), closed=True)])
        sources = reading["sources"] = dict(physicalRates=False, networkRates=False)
        self.assertEqual(engine.graph_point(reading), dict(
            t=CLOCK, coverage=0, rx=0, tx=0, down=None, up=None, cpu=18, peers=None))
        for interface in reading["interfaces"]:
            if interface["kind"] == "physical":
                interface.update(drx=0, dtx=0)
        sources.update(physicalRates=True, networkRates=True)
        self.assertEqual(engine.graph_point(reading), dict(
            t=CLOCK, coverage=3, rx=0, tx=0, down=0, up=0, cpu=18, peers=1))
        sources["gap"] = True
        self.assertEqual(engine.graph_point(reading)["coverage"], 0)

    def test_hidden_graph_waits_for_the_collector_without_blocking_history_or_pause(self):
        # This point expires during the wait and must stay out of the reply.
        self.e._graph.append(engine.graph_point(sample(CLOCK - self.e.retention)))
        self.e._graph.append(engine.graph_point(sample(CLOCK)))
        wait = self.e._polls.wait
        waiting = threading.Event()

        def observed_wait(timeout):
            waiting.set()
            return wait(timeout)

        def request(after, publish):
            results = []
            waiting.clear()
            worker = threading.Thread(target=lambda: results.append(self.act("liveGraph", epoch=0, after=after)))
            with self.e.lock, patch.object(self.e._polls, "wait", observed_wait):
                worker.start()
                try:
                    self.assertTrue(waiting.wait(1), "graph returned the same poll before the next reading")
                    publish()
                    worker.join(1)
                    self.assertFalse(worker.is_alive(), "graph did not wake")
                finally:
                    if worker.is_alive():
                        self.e._stop_sampling()
                        worker.join(1)
            return [point["t"] for point in results[0]["points"]]

        def next_poll():
            with self.e._polls:
                self.t += 3
                self.e._graph.append(engine.graph_point(sample(self.t)))
                self.e._polls.notify_all()

        self.assertEqual(request(CLOCK, next_poll), [CLOCK, CLOCK + 3])
        self.assertEqual(request(CLOCK + 3, self.e._hold_polls), [])
        self.e._release_polls()

    def test_graph_only_waits_on_the_current_recording_and_point(self):
        self.e._graph.append(engine.graph_point(sample(CLOCK)))
        with patch.object(self.e._polls, "wait", side_effect=AssertionError("unexpected wait")):
            for params in ({}, dict(epoch=1, after=CLOCK), dict(epoch=0, after=CLOCK - 3),
                           dict(epoch=0, after=CLOCK + 3), dict(epoch=0, after=str(CLOCK))):
                self.assertEqual(self.act("liveGraph", **params)["points"][-1]["t"], CLOCK)
        # A stopped collector cannot hold the graph worker indefinitely.
        with patch.object(engine, "PERIOD", 0):
            self.assertEqual(self.act("liveGraph", epoch=0, after=CLOCK)["points"][-1]["t"], CLOCK)

    def test_connection_burst_keeps_rollback_journal_small_on_populated_history(self):
        # Old versions assigned independent random primary keys. Seed an evenly
        # populated legacy index, then measure the existing pages SQLite has to
        # protect before the commit. Wall time depends on the runner's disk.
        db = self.e.db
        n = 32768
        keys = [(f"{i:04x}000000000000", CLOCK - 3, CLOCK - 3) for i in range(0, 65536, 2)]
        with db:
            for table in ("connections", "tasks"):
                db.executemany(f"INSERT INTO {table}(id,first,last) VALUES(?,?,?)", keys)
        self.put(0, flows=[], processes=[])
        self.t += 3
        poll = sample(self.t, flows=[flow(port=2000 + i) for i in range(256)],
                      processes=[process(pid=2000 + i) for i in range(64)])
        page = self.e.val("PRAGMA page_size")
        journal = self.e.history_path.with_suffix(".sqlite-journal")
        sizes = []
        boundary = self.e._write_boundary

        def observe(sql):
            if sql == "COMMIT":
                sizes.append(journal.stat().st_size)
            boundary(sql)

        with patch.object(self.e, "_write_boundary", observe):
            self.e._save_polls([(poll, False)])
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM connections"), n + 256)
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM tasks"), n + 64)
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM socket_delta"), 256)
        self.assertEqual(self.e.val("SELECT SUM(tx) FROM connections"), 256 * 300)
        self.assertEqual(len(sizes), 1)
        self.assertLess(sizes[0], 64 * page)

    def _scattered_history(self):
        # Old releases used independent UUID prefixes. Insert in a different
        # order from the primary key so evicting one second fans out on disk.
        with self.e.db as db:
            for i, table in enumerate(("connections", "tasks")):
                db.executemany(f"INSERT INTO {table}(id,first,last,pid) VALUES(?,?,?,?)", (
                    (f"{(n * 2654435761 + i) & 0xffffffff:08x}00004000",
                     CLOCK - 400 + n // 128, CLOCK - 400 + n // 128, n)
                    for n in range(32768)))
            db.execute("INSERT INTO socket_delta SELECT last,id,pid,10 FROM connections")
            db.execute("INSERT INTO socket_delta SELECT last+1,id,pid,20 FROM connections")
            db.execute("INSERT INTO socket_delta VALUES(?, 'abcd123400000001', 1, 1)", (CLOCK,))

    def test_short_scattered_tail_does_not_rewrite_grouped_history(self):
        e = self.e
        with e.db:
            e.db.executemany("INSERT INTO tasks(id,last) VALUES(?,?)", (
                (f"{n:012x}4000" if n < 256 else f"abcd12340000{n:04x}", CLOCK)
                for n in range(8192)))
        changes = e.db.total_changes
        engine._cluster_history_keys(e.db)
        self.assertEqual(e.db.total_changes, changes)

    def test_failed_upgrade_keeps_keys_and_links_in_the_same_transaction(self):
        self._scattered_history()
        e = self.e
        e.db.execute("""CREATE TEMP TRIGGER interrupt BEFORE UPDATE OF id ON tasks
                        BEGIN SELECT RAISE(ABORT, 'interrupted'); END""")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "interrupted"):
            engine._cluster_history_keys(e.db)
        self.assertFalse(e.db.in_transaction)
        self.assertEqual(e.val("SELECT id FROM connections WHERE pid=0"), "0000000000004000")
        self.assertEqual(e.val("SELECT count(*) FROM socket_delta WHERE session='0000000000004000'"), 2)
        self.assertEqual(e.val("SELECT count(*) FROM sqlite_temp_master WHERE name='rekey'"), 0)

    def test_busy_or_full_upgrade_still_recovers_pending_readings(self):
        for message in ("database is locked", "database or disk is full"):
            with self.subTest(message=message), tempfile.TemporaryDirectory() as folder:
                e = replay_engine(folder)
                record = CLOCK, engine.poll_codec.pack(sample(CLOCK)), False
                e._journal.stage([record], (), CLOCK, engine.MAX_PENDING_POLLS, engine.MAX_PENDING_BYTES)
                e.stop()
                with patch.object(engine, "_cluster_history_keys", side_effect=sqlite3.OperationalError(message)):
                    e = replay_engine(folder)
                try:
                    self.assertEqual(e.val("SELECT t FROM readings"), CLOCK)
                    self.assertIn("deferred", e.error)
                finally:
                    e.stop()

    def test_upgrade_bounds_rollback_pages_when_evicting_scattered_keys(self):
        self._scattered_history()
        self.e.stop()
        with patch.object(engine.secrets, "token_hex", side_effect=["abcd1234", "abcd1235", "abcd1236"]):
            self.e = replay_engine(self.tmp.name)
        e = self.e
        self.assertEqual(e.val("""SELECT count(*) FROM socket_delta d JOIN connections c
            ON c.id=d.session WHERE c.pid=d.rx AND d.t-c.last=d.tx/10-1"""), 65536)
        self.assertEqual(e.val("""SELECT session FROM socket_delta d LEFT JOIN connections c
                                  ON d.session=c.id WHERE c.id IS NULL"""), "abcd123400000001")
        self.assertEqual(e.val("PRAGMA integrity_check"), "ok")
        changes = e.db.total_changes
        engine._cluster_history_keys(e.db)
        self.assertEqual(e.db.total_changes, changes)
        journal = e.history_path.with_suffix(".sqlite-journal")
        with e.db:
            for table in ("tasks", "connections"):
                self.assertTrue(e._trim_excess(table, "last", 32768 - 256))
                self.assertEqual(e.history_size(table), 32768 - 256)
                self.assertEqual(e.val(f"SELECT min(pid) FROM {table}"), 256)
            self.assertLess(journal.stat().st_size, 64 * e.val("PRAGMA page_size"))

    def test_cleanup_does_not_recount_large_tables_between_polls(self):
        self.put(0)
        self.put(3)
        statements = []
        self.e.db.set_trace_callback(statements.append)
        try:
            self.e.clean(self.t)
            self.put(6)
            self.e.clean(self.t)
        finally:
            self.e.db.set_trace_callback(None)
        counts = [" ".join(sql.lower().split()) for sql in statements if "count(" in sql.lower()]
        for table in ("connections", "tasks", "readings", "activity", "socket_delta",
                      "browser_events", "tab_requests"):
            self.assertNotIn("select count(*) from " + table, counts)

    def test_transactional_history_sizes_survive_failure_clear_and_restart(self):
        def check_sizes():
            for table in ("connections", "tasks", "activity", "readings", "socket_delta",
                          "browser_events", "tab_requests"):
                self.assertEqual(self.e.history_size(table),
                                 self.e.val("SELECT COUNT(*) FROM " + table), table)

        self.put(0)
        self.put(3)
        self.e.flush()
        check_sizes()
        db = self.e.db
        with self.assertRaisesRegex(RuntimeError, "rollback"), db:
            db.execute("DELETE FROM connections")
            db.execute("INSERT INTO socket_delta VALUES(?,?,1,1)", (self.t, "new"))
            check_sizes()
            raise RuntimeError("rollback")
        check_sizes()
        self.e.stop()
        self.e = replay_engine(self.tmp.name)
        check_sizes()
        self.assertEqual(self.e.history_size("socket_delta"), 1)
        self.act("clear")
        check_sizes()
        self.act("resume")
        self.put(6)
        check_sizes()

    def test_bulk_clear_restores_counters_even_when_deletion_fails(self):
        db = self.e.db
        self.put(0)
        with db:
            db.executemany("INSERT INTO socket_delta VALUES(?,?,1,1)",
                           [(self.t, str(i)) for i in range(500)])
        db.execute("""CREATE TEMP TRIGGER refuse_clear BEFORE DELETE ON socket_delta
                      BEGIN SELECT RAISE(ABORT, 'blocked'); END""")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "blocked"):
            self.act("clear")
        db.execute("DROP TRIGGER refuse_clear")
        self.assertEqual(self.e.history_size("readings"), 1)
        self.assertEqual(self.e.history_size("socket_delta"), 500)
        with db:
            db.execute("DELETE FROM socket_delta WHERE session='0'")
        self.assertEqual(self.e.history_size("socket_delta"), 499)
        before = db.total_changes
        self.act("clear")
        self.assertEqual(self.e.history_size("socket_delta"), 0)
        # Clearing all rows must not issue another update per row.
        self.assertLess(db.total_changes - before, 550)

    def test_new_history_keys_skip_occupied_ranges_on_restart(self):
        with self.e.db:
            self.e.db.execute("INSERT INTO tasks(id,first,last) VALUES('010203040506ffff',?,?)", (CLOCK, CLOCK))
            self.e.db.execute("INSERT INTO connections(id,first,last) VALUES('deadbeef12340000',?,?)", (CLOCK, CLOCK))
        with patch.object(engine.secrets, "token_hex", side_effect=["010203040506", "deadbeef1234", "aabbccddeeff"]):
            self.put(0)
        for table in ("connections", "tasks"):
            self.assertEqual(self.e.val("SELECT COUNT(*) FROM " + table), 2)
            self.assertEqual(self.e.val("SELECT COUNT(*) FROM " + table + " WHERE id LIKE 'aabbccddeeff____'"), 1)

    def test_live_catch_up_writes_transfers_once_and_leaves_idle_rows_on_schedule(self):
        def idle(port):
            return dict(flow(port=port), drx=0, dtx=0)

        self.put(0, flows=[idle(80), idle(81)])
        self.t += 6
        batch = [sample(CLOCK + 3, flows=[flow(port=80), idle(81)]),
                 sample(CLOCK + 6, flows=[idle(80), idle(81)])]
        self.e._save_polls([(poll, False) for poll in batch])
        self.assertEqual(self.e.val("SELECT tx FROM connections WHERE rport=80"), 300)
        self.assertEqual(self.e.val("SELECT last FROM connections WHERE rport=81"), CLOCK)
        self.assertEqual(self.e.val("SELECT last FROM tasks"), CLOCK)
        self.e.flush()
        self.assertEqual(self.e.val("SELECT MIN(last) FROM connections"), self.t)
        self.assertEqual(self.e.val("SELECT last FROM tasks"), self.t)

    def test_live_batches_evict_old_sessions_without_waiting_for_minute_cleanup(self):
        self.put(0)
        with patch.object(engine, "MAX_CONNECTIONS", 2):
            for i in range(1, 5):
                self.t = CLOCK + i * 3
                self.e._save_polls([(sample(self.t, flows=[flow(port=1000 + i)]), False)])
                self.assertEqual(self.e.history_size("connections"), 2)
                self.assertEqual(self.e.val("SELECT COUNT(*) FROM socket_delta d LEFT JOIN "
                                           "connections c ON c.id=d.session WHERE c.id IS NULL"), 0)
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM readings"), 5)
        self.assertEqual(self.e.val("SELECT MIN(t) FROM detail_ticks"), self.t)
        self.assertEqual(self.e.last_prune, CLOCK)

    def queue_backlog(self, count, *, stage_last=False, **fields):
        self.put(0, **fields)
        self.t += count * 3
        total = 0
        for i in range(1, count + 1):
            tick = sample(CLOCK + i * 3, **fields)
            packed = zlib.compress(json.dumps(tick).encode(), 1)
            total += len(packed)
            self.e._pending.append(0, tick, None, packed, stage=stage_last and i == count)
        return total

    def test_catch_up_shares_rollback_pages_across_a_staged_backlog(self):
        # A 127-second lock leaves 42 full polls waiting. Count actual journal
        # pages, so the test also detects repeated writes on a fast drive.
        tasks = [process(pid=i + 100) for i in range(900)]
        sockets = [flow(port=i + 1000) for i in range(240)]
        self.queue_backlog(42, processes=tasks, flows=sockets)
        page = self.e.val("PRAGMA page_size")
        pages = self.e.val("PRAGMA page_count")
        journal = self.e.history_path.with_suffix(".sqlite-journal")
        sizes = []
        boundary = self.e._write_boundary

        def observe(sql):
            if sql == "BEGIN IMMEDIATE":
                # A slow first write must not turn the backlog into one
                # transaction (and one new rollback journal) per reading.
                clock.monotonic.return_value += 4
            if sql == "COMMIT":
                sizes.append(journal.stat().st_size)
            boundary(sql)

        with patch.object(self.e, "_write_boundary", observe), patch.object(engine, "time") as clock:
            clock.monotonic.return_value = 0
            while self.e._pending:
                self.e._write_poll(*self.e._pending.popleft())
                self.assertEqual(self.e.error, "")
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM readings"), 43)
        for table in ("connections", "activity", "socket_delta"):
            self.assertEqual(self.e.val("SELECT SUM(tx) FROM " + table), 42 * 240 * 300)
        self.assertEqual(self.e.val("SELECT MIN(last) FROM tasks"), CLOCK + 120)
        self.assertTrue(sizes)
        self.assertLess(sum(sizes), pages * page * 2)

    def test_slow_ingest_commits_without_taking_the_rest_of_the_queue(self):
        self.queue_backlog(4)
        ingest = self.e.ingest

        def slow(poll):
            ingest(poll)
            clock.monotonic.return_value += engine.PERIOD

        with patch.object(engine, "time") as clock, patch.object(self.e, "ingest", slow):
            clock.monotonic.return_value = 0
            self.e._write_poll(*self.e._pending.popleft())
        self.assertEqual(self.e._acknowledged, {CLOCK + 3})
        self.assertEqual(self.e.val("SELECT MAX(t) FROM readings"), CLOCK + 3)
        self.assertEqual(len(self.e._pending), 3)
        self.e._write_poll(*self.e._pending.popleft())
        self.assertEqual(self.e.val("SELECT SUM(tx) FROM connections"), 1200)

    def test_extended_commit_preserves_the_recovery_window_and_rolls_back(self):
        self.queue_backlog(12)
        pending = self.e._pending
        records = [(t, engine.poll_codec.pack(sample(t)), False) for t in range(CLOCK + 3, self.t + 1, 3)]
        self.e._journal.stage(records, (), CLOCK, engine.MAX_PENDING_POLLS, engine.MAX_PENDING_BYTES)
        boundary = self.e._write_boundary
        queued = []

        def fail(sql):
            if sql == "COMMIT":
                queued.append(len(pending))
                raise sqlite3.OperationalError("disk full")
            boundary(sql)

        with patch.object(self.e, "_write_boundary", fail):
            self.e._write_poll(*pending.popleft())
        self.assertEqual(queued, [4])
        self.assertIn("interrupted", self.e.error)
        self.assertEqual(self.e.val("SELECT MAX(t) FROM readings"), CLOCK)
        self.assertFalse(self.e._acknowledged)
        waiting = [json.loads(zlib.decompress(pending.popleft()[1]))["ts"] for _ in range(len(pending))]
        self.assertEqual(waiting, [CLOCK + 3 * i for i in range(9, 13)])
        self.e.stop()
        self.e = replay_engine(self.tmp.name)
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM readings"), 13)
        for table in ("connections", "activity", "socket_delta"):
            self.assertEqual(self.e.val("SELECT SUM(tx) FROM " + table), 12 * 300)

    def test_catch_up_stops_extending_once_the_time_budget_is_spent(self):
        self.queue_backlog(12)
        ingest = self.e.ingest

        def costly(poll):
            ingest(poll)
            if poll["ts"] == CLOCK + 24:
                clock.monotonic.return_value += engine.PERIOD

        with patch.object(engine, "time") as clock, patch.object(self.e, "ingest", costly):
            clock.monotonic.return_value = 0
            self.e._write_poll(*self.e._pending.popleft())
        self.assertEqual(self.e.val("SELECT MAX(t) FROM readings"), CLOCK + 24)
        self.assertEqual(len(self.e._pending), 4)

    def test_catch_up_caps_the_transaction_even_if_more_polls_are_ready(self):
        self.queue_backlog(50)
        self.e._write_poll(*self.e._pending.popleft())
        self.assertEqual(self.e.val("SELECT MAX(t) FROM readings"), CLOCK + 48 * 3)
        self.assertEqual(len(self.e._pending), 2)

    def test_pause_during_extended_commit_discards_waiting_polls(self):
        self.queue_backlog(12)
        ingest = self.e.ingest

        def pause(poll):
            ingest(poll)
            if poll["ts"] == CLOCK + 27:
                self.e._hold_polls()

        try:
            with patch.object(self.e, "ingest", pause):
                self.e._write_poll(*self.e._pending.popleft())
            self.assertFalse(self.e._pending)
            self.assertEqual(self.e.val("SELECT MAX(t) FROM readings"), CLOCK + 27)
        finally:
            self.e._release_polls()

    def test_catch_up_never_takes_an_unstaged_or_over_budget_reading(self):
        total = self.queue_backlog(10, stage_last=True)
        pending = self.e._pending
        with patch.object(engine, "MAX_CATCH_UP_BYTES", total // 2):
            self.e._write_poll(*pending.popleft())
        self.assertEqual(self.e.val("SELECT MAX(t) FROM readings"), CLOCK + 24)
        self.e._write_poll(*pending.popleft())
        self.assertEqual(self.e.val("SELECT MAX(t) FROM readings"), CLOCK + 27)
        self.assertEqual(len(pending), 1)
        self.assertFalse(pending.ready())

    def test_late_queue_overflow_does_not_discard_a_new_poll_at_commit(self):
        self.queue_backlog(12)
        pending = self.e._pending
        boundary = self.e._write_boundary

        def arrive(sql):
            if sql == "COMMIT":
                with patch.object(engine, "MAX_PENDING_POLLS", 4):
                    pending.append(0, sample(CLOCK + 39), None)
            boundary(sql)

        with patch.object(self.e, "_write_boundary", arrive):
            self.e._write_poll(*pending.popleft())
        self.assertEqual(self.e.val("SELECT MAX(t) FROM readings"), CLOCK + 36)
        self.assertEqual(len(pending), 1)
        self.e._write_poll(*pending.popleft())
        self.assertEqual(self.e.val("SELECT SUM(tx) FROM connections"), 13 * 300)

    def test_oversized_arrival_only_marks_a_gap_for_unwritten_polls(self):
        for waiting in (0, 1):
            pending = engine.PollQueue()
            for _ in range(2 + waiting):
                pending.append(0, {}, None, b"a")
            for _ in range(2):
                self.assertEqual(pending.following(0, 10), b"a")
            with patch.object(engine, "MAX_PENDING_BYTES", 4):
                pending.append(0, {"new": True}, None, b"large")
            pending.finish(True)
            self.assertEqual(pending.popleft(), (0, {"new": True}, None, bool(waiting)))

    def test_catch_up_batches_commits_and_runs_retention_once(self):
        self.put(0)
        self.t += 183
        statements = []
        self.e.db.set_trace_callback(lambda sql: statements.append(sql.split()[0]))
        for i in range(1, 62):
            self.e._pending.append(0, sample(CLOCK + i * 3, flows=[flow(delta=i)]), None)
        with patch.object(self.e, "clean", wraps=self.e.clean) as clean, \
                patch.object(self.e, "note_versions") as versions:
            while self.e._pending:
                self.e._write_poll(*self.e._pending.popleft())
        self.e.db.set_trace_callback(None)
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM readings"), 62)
        self.assertEqual(self.e.val("SELECT SUM(tx) FROM activity"), sum(range(1, 62)))
        self.assertEqual(self.e.val("SELECT SUM(tx) FROM socket_delta"), sum(range(1, 62)))
        self.assertLessEqual(statements.count("COMMIT"), 10)
        clean.assert_called_once_with(self.t)
        versions.assert_called_once_with(0)

    def test_failed_catch_up_rolls_back_the_whole_batch(self):
        self.put(0)
        self.t += 9
        self.e.db.execute(f"""CREATE TRIGGER refuse_poll BEFORE INSERT ON readings
            WHEN NEW.t={self.t} BEGIN SELECT RAISE(ABORT, 'disk failure'); END""")
        for offset in (3, 6, 9):
            self.e._pending.append(0, sample(CLOCK + offset), None)
        self.e._write_poll(*self.e._pending.popleft())
        self.assertIn("interrupted", self.e.error)
        self.e.flush()
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM readings"), 1)
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM activity"), 0)
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM socket_delta"), 0)
        self.assertEqual(self.e.val("SELECT SUM(tx) FROM connections"), 0)

    def test_blocked_writer_keeps_every_poll_and_delta_beyond_96_seconds(self):
        writing, release = threading.Event(), threading.Event()
        complete, drain, saved = threading.Event(), threading.Event(), threading.Event()
        ticks = []
        ingest = self.e.ingest

        def poll():
            if len(ticks) == 45:
                complete.set()
                drain.wait(10)
            self.t = CLOCK + 3 * len(ticks)
            ticks.append(self.t)
            reading = sample(self.t, flows=[flow(delta=len(ticks))])
            reading["sources"] = dict(networkRates=True, physicalRates=True)
            return reading

        def delayed(reading):
            if not writing.is_set():
                writing.set()
                release.wait(10)
            ingest(reading)
            if self.e.tick == 45:
                saved.set()

        self.e.collector = Mock(sample=poll, spec=["sample"])
        with patch.object(engine, "PERIOD", 0.01), patch.object(self.e, "ingest", delayed):
            worker = threading.Thread(target=self.e.loop, daemon=True)
            worker.start()
            try:
                self.assertTrue(writing.wait(3))
                self.assertTrue(complete.wait(3), "collector blocked behind the history writer")
                self.assertEqual([p["t"] for p in self.act("liveGraph")["points"]], ticks)
                release.set()
                self.assertTrue(saved.wait(5))
                with self.e.lock:
                    self.assertEqual(self.e.error, "")
                    rows = self.e.rows("SELECT t,rx,tx FROM readings ORDER BY t")
                    self.assertEqual([r["t"] for r in rows], ticks)
                    self.assertEqual([(r["rx"], r["tx"]) for r in rows], [(0, 0)] + [(3300, 1650)] * 44)
                    self.assertEqual(self.e.val("SELECT SUM(tx) FROM socket_delta"), sum(range(2, 46)))
                    self.assertEqual(self.e.val("SELECT count(*) FROM detail_ticks"), 44)
            finally:
                release.set()
                self.e._stop_sampling()
                drain.set()
                worker.join(3)
            self.assertFalse(worker.is_alive())

    def test_full_queue_keeps_sampling_and_pause_discards_unsaved_polls(self):
        writing = threading.Event()
        release = threading.Event()
        ticks = []

        def poll():
            # Commit the baseline alone. After one overflow, keep the graph
            # fixed while the test advances the clock past retention.
            if len(ticks) == 1:
                writing.wait(10)
            elif len(ticks) == 4:
                release.wait(10)
            ticks.append(CLOCK + len(ticks) * 3)
            return sample(ticks[-1])

        def versions(epoch):
            writing.set()
            release.wait(10)

        self.e.collector = Mock(sample=poll, spec=["sample"])
        with patch.object(engine, "PERIOD", 0.01), patch.object(engine, "MAX_PENDING_POLLS", 2), \
                patch.object(self.e, "note_versions", versions):
            worker = threading.Thread(target=self.e.loop, daemon=True)
            worker.start()
            try:
                self.assertTrue(writing.wait(5))
                with self.e._polls:
                    self.assertTrue(self.e._polls.wait_for(lambda: len(self.e._pending) == 2, 3))
                    self.assertTrue(self.e._polls.wait_for(lambda: self.e._graph[-1]["t"] == CLOCK + 9, 2),
                                    "the live graph stopped when the queue filled")
                    self.assertEqual(len(self.e._pending), 2)
                    self.t = self.e._graph[-1]["t"]
                    expected = list(range(CLOCK, self.t + 1, 3))[-self.e._graph.maxlen:]
                    self.assertEqual([p["t"] for p in self.act("liveGraph")["points"]], expected)
                self.t += self.e.retention + 1
                self.assertEqual(self.act("liveGraph")["points"], [])
                self.t = ticks[-1]
                self.act("pause")
                self.assertEqual(self.act("liveGraph")["points"], [])
                self.assertFalse(self.e._pending)
                self.assertEqual(self.e.val("SELECT count(*) FROM readings"), 1)
            finally:
                release.set()
                self.e._stop_sampling()
                worker.join(2)
            self.assertFalse(worker.is_alive())

    def test_queue_loss_resets_rates_even_for_a_short_gap(self):
        self.e.collector = Mock(spec=[])
        self.put(0)
        self.put(3)
        with patch.object(engine, "MAX_PENDING_POLLS", 2):
            for offset in (6, 9, 12):
                self.e._pending.append(self.e.epoch, sample(CLOCK + offset), None)
        self.assertEqual(len(self.e._pending), 2)
        self.t += 9
        self.e._write_poll(*self.e._pending.popleft())
        self.assertEqual(self.e.current["elapsed"], 0)
        self.assertTrue(self.e.current["sources"]["gap"])
        self.assertTrue(self.e.current["warnings"])
        self.e._write_poll(*self.e._pending.popleft())
        self.assertEqual(self.e.error, "")
        rows = self.e.rows("SELECT t,tx FROM readings ORDER BY t")
        self.assertEqual([(r["t"] - CLOCK, r["tx"]) for r in rows], [(0, 0), (3, 1650), (9, 0), (12, 1650)])
        self.assertEqual(self.e.val("SELECT SUM(tx) FROM socket_delta"), 600)

    def test_compressed_queue_respects_byte_limit_and_clears_loss_on_pause(self):
        pending = self.e._pending
        with patch.object(engine, "MAX_PENDING_BYTES", 8):
            pending.append(0, {}, None, b"12345")
            pending.append(0, {}, None, b"6789")
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending.popleft(), (0, b"6789", None, True))
            pending.append(0, {}, None, b"12345678")
            pending.append(0, {}, None, b"9")
            self.act("pause")
            self.assertFalse(pending)
            pending.append(1, {}, None, b"1234")
            pending.append(1, {}, None, b"5678")
            self.assertEqual(len(pending), 2)
            self.assertEqual(pending.popleft(), (1, b"1234", None, False))

    def test_oversized_poll_only_marks_loss_if_the_writer_still_has_a_backlog(self):
        pending = self.e._pending
        reading = sample(CLOCK)
        with patch.object(engine, "MAX_PENDING_BYTES", 1):
            pending.append(0, reading, None, b"12")
            self.assertEqual(pending.popleft(), (0, reading, None, False))
            pending.append(0, sample(CLOCK - 3), None)
            pending.append(0, reading, None, b"12")
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending.popleft(), (0, reading, None, True))

    def test_late_sample_cannot_repopulate_after_clear(self):
        started = threading.Event()
        release = threading.Event()
        captured = threading.Event()
        cached = []

        class FakeCollector:
            def __init__(self):
                self.first = not started.is_set()

            def sample(self):
                if self.first:
                    started.set()
                    release.wait(2)
                    old = sample(CLOCK, processes=[process("Old")], flows=[flow("Old")])
                    old["sources"] = dict(networkRates=True, physicalRates=True)
                    return old
                cached.append(engine.classify.cache_info().currsize)
                captured.set()
                return sample(CLOCK + 3, processes=[process("New")], flows=[])

        self.e.collector = FakeCollector()
        self.e._collector_factory = FakeCollector
        worker = threading.Thread(target=self.e.loop, daemon=True)
        worker.start()
        try:
            self.assertTrue(started.wait(2))
            self.act("clear")
            self.t = CLOCK + 3
            self.act("resume")
            release.set()
            self.assertTrue(captured.wait(2))
            until = time.monotonic() + 2
            while self.e.tick == 0 and time.monotonic() < until:
                time.sleep(0.01)
            self.assertEqual(self.e.tick, 1)
            self.assertEqual(cached[0], 0)
            self.assertEqual([p["t"] for p in self.act("liveGraph")["points"]], [CLOCK + 3])
            self.assertEqual(self.history("processes", app="Old")["total"], 0)
            self.assertEqual(self.history("processes", app="New")["total"], 1)
        finally:
            release.set()
            self.e._stop_sampling()
            worker.join(2)


class EngineProtocolTest(unittest.TestCase):
    def test_file_check_cancellation_does_not_wait_for_history(self):
        for action in ("cancelScan", "windowClosed", "clear"):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as folder:
                blocked, cancelled, release = threading.Event(), threading.Event(), threading.Event()
                output = io.StringIO()
                scanner = Mock()
                scanner.start.return_value = dict(state="running")

                def interrupt(**kwargs):
                    if scanner.start.called:
                        cancelled.set()
                    return dict(state="stopping")

                scanner.cancel.side_effect = interrupt

                def slow_snapshot(*args, **kwargs):
                    blocked.set()
                    release.wait(8)
                    return {}

                def requests():
                    yield '{"id":1,"action":"snapshot"}'
                    blocked.wait(5)
                    yield '{"id":2,"action":"pickScan","path":"synthetic"}'
                    yield json.dumps(dict(action=action, id=3))
                    release.wait(8)

                with patch.object(engine.protection, "Scanner", return_value=scanner), \
                        patch.object(replay, "collector", lambda: Mock(sample=lambda: sample(CLOCK)), create=True), \
                        patch.object(replay, "tools", slow_snapshot):
                    worker = threading.Thread(target=engine.main, args=(replay, Path(folder)),
                                              kwargs=dict(reader=requests(), writer=output), daemon=True)
                    worker.start()
                    try:
                        self.assertTrue(blocked.wait(5))
                        self.assertTrue(cancelled.wait(2), "File check blocked behind snapshot")
                        scanner.start.assert_called_once_with("synthetic")
                        self.assertNotIn("synthetic", output.getvalue())
                    finally:
                        release.set()
                        worker.join(10)
                    self.assertFalse(worker.is_alive())

    def test_graph_reads_bypass_pending_snapshot_and_stop_at_pause(self):
        writing, release = threading.Event(), threading.Event()
        ready, stopped = threading.Event(), threading.Event()
        replies = {}

        class Output(io.StringIO):
            def write(self, raw):
                if raw.strip():
                    packet = json.loads(raw)
                    replies[packet["id"]] = packet
                    if packet["id"] == 2:
                        ready.set()
                    if packet["id"] == 4:
                        stopped.set()
                return super().write(raw)

        def slow_write(self, reading):
            writing.set()
            release.wait(10)

        def requests():
            writing.wait(10)
            yield '{"id":1,"action":"snapshot"}'
            yield '{"id":2,"action":"liveGraph"}'
            ready.wait(5)
            yield '{"id":3,"action":"pause"}'
            yield '{"id":4,"action":"liveGraph"}'
            release.wait(10)

        reading = sample(CLOCK)
        reading["sources"] = dict(physicalRates=True, networkRates=True)
        with tempfile.TemporaryDirectory() as folder, patch.object(engine, "now", lambda: CLOCK), \
                patch.object(engine.Engine, "ingest", slow_write), \
                patch.object(replay, "collector", lambda: Mock(sample=lambda: reading, spec=["sample"]), create=True):
            worker = threading.Thread(target=engine.main, args=(replay, folder),
                                      kwargs=dict(reader=requests(), writer=Output()), daemon=True)
            worker.start()
            try:
                self.assertTrue(writing.wait(15))
                self.assertTrue(ready.wait(3), "graph blocked behind snapshot")
                self.assertTrue(stopped.wait(3), "graph did not stop at pause")
                self.assertNotIn(1, replies)
                self.assertEqual(replies[2]["data"], dict(epoch=0, points=[
                    dict(t=CLOCK, coverage=3, rx=3300, tx=1650, down=1100, up=550, cpu=18, peers=1)
                ]))
                self.assertEqual(replies[4]["data"]["points"], [])
            finally:
                release.set()
                worker.join(10)
            self.assertFalse(worker.is_alive())
            self.assertEqual(replies[1]["data"]["epoch"], 0)
            self.assertGreater(replies[3]["data"]["epoch"], 0)

    def test_pause_reaches_collector_while_snapshot_waits_for_a_write(self):
        writing, paused, release = threading.Event(), threading.Event(), threading.Event()
        extra = threading.Event()
        output = io.StringIO()

        def poll():
            if paused.is_set():
                extra.set()
            return sample(engine.now())

        def slow_write(self, reading):
            writing.set()
            release.wait(10)

        def requests():
            writing.wait(10)
            yield '{"id":1,"action":"snapshot"}'
            yield '{"id":2,"action":"pause"}'
            paused.set()
            release.wait(10)

        with tempfile.TemporaryDirectory() as folder, patch.object(engine, "PERIOD", 0.01), \
                patch.object(engine.Engine, "ingest", slow_write), \
                patch.object(replay, "collector", lambda: Mock(sample=poll, spec=["sample"]), create=True):
            worker = threading.Thread(target=engine.main, args=(replay, folder),
                                      kwargs=dict(reader=requests(), writer=output), daemon=True)
            worker.start()
            try:
                self.assertTrue(writing.wait(15))
                self.assertTrue(paused.wait(2), "pause blocked behind snapshot")
                self.assertFalse(extra.wait(0.7))
            finally:
                release.set()
                worker.join(10)
            self.assertFalse(worker.is_alive())
            self.assertFalse(json.loads(output.getvalue().splitlines()[-1])["data"]["live"])

    @patch.object(engine.Engine, "loop", lambda self: None)
    @patch.object(replay, "collector", None, create=True)
    def test_failed_transitions_report_the_actual_recording_state(self):
        actions = ("pause", "resume", "clear", "snapshot")
        requests = [json.dumps(dict(id=i, action=a)) for i, a in enumerate(actions)]
        output = io.StringIO()
        # Fail while building each snapshot, after the state change took effect.
        with tempfile.TemporaryDirectory() as folder, patch.object(replay, "tools", side_effect=OSError("busy")):
            engine.main(replay, folder, reader=requests, writer=output)
        self.assertEqual([json.loads(line) for line in output.getvalue().splitlines()], [
            dict(id=0, ok=False, error="busy", live=False),
            dict(id=1, ok=False, error="busy", live=True),
            dict(id=2, ok=False, error="busy", live=False),
            dict(id=3, ok=False, error="busy"),
        ])


class LiveSmoke(unittest.TestCase):
    @unittest.skipUnless(
        os.getenv("MAC_ENGINE_SMOKE") == "1", "Live local smoke test requires opt-in"
    )
    def test_two_real_polls(self):
        from collector import Collector

        with tempfile.TemporaryDirectory(prefix="scope-live-") as d:
            e = engine.Engine(d, collector_factory=Collector)
            try:
                for cycle in range(2):
                    if cycle:
                        time.sleep(2.8)
                    with e.lock:
                        e.ingest(e.collector.sample())
                    s = e.handle(dict(action="snapshot"))
                    self.assertFalse(bool(s["error"]))
                    self.assertTrue(bool(s["apps"]))
                    self.assertTrue(bool(s["sample"]["interfaces"]))
                    self.assertTrue(bool(s["sample"]["processes"]))
                    self.assertTrue(bool(json.dumps(s, allow_nan=False)))
                e.handle(dict(action="pause"))
                for mode in ["connections", "processes"]:
                    hist = e.handle(dict(action="history", view=mode))
                    self.assertGreater(hist["total"], 0)
                    self.assertTrue(bool(json.dumps(hist, allow_nan=False)))
            finally:
                e.stop()
        self.assertFalse(Path(d).exists())


if __name__ == "__main__":
    unittest.main()
