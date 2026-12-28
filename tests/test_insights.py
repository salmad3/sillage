"""Synthetic-only window, health, rule, identity and preferences regression suite."""

import json
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, engine, flow, process, sample, replay_engine
import insights


class InsightsTest(unittest.TestCase):
    def setUp(self):
        self.t = CLOCK
        self.tmp = tempfile.TemporaryDirectory(prefix="macscope-insights-")
        self.addCleanup(self.tmp.cleanup)
        self.clock = patch.object(engine, "now", lambda: self.t)
        self.clock.start()
        self.addCleanup(self.clock.stop)
        self.e = replay_engine(self.tmp.name)
        self.addCleanup(lambda: self.e.stop())

    def push(self, delta, **kwargs):
        self.t = CLOCK + delta
        s = sample(self.t, **kwargs)
        self.e.ingest(s)
        return s

    def ask(self, action="investigate", **kwargs):
        data = self.e.handle(dict(action=action, **kwargs))
        json.dumps(data, allow_nan=False)
        return data

    def test_no_history_legacy_and_invalid_windows(self):
        empty = self.ask()
        self.assertEqual(empty["coverage"], 0)
        self.assertEqual(empty["series"], [])
        self.assertFalse(empty["previous"]["available"])
        self.push(0)
        self.push(3)
        self.push(6)
        with self.e.db:
            self.e.db.execute("DELETE FROM detail_ticks")
            self.e.db.execute("DELETE FROM socket_delta")
        full = self.ask(span=engine.WEEK * 2)
        self.assertEqual(full["start"], self.t - engine.WEEK)
        self.assertIn("incomplete", full["provenance"])
        self.assertEqual(full["detailedCoverage"], 0)
        self.assertEqual(full["totals"]["rx"], 6600)
        self.assertEqual(full["flows"][0]["rx"], 0)
        self.assertEqual(full["apps"][0]["rx"], 0)
        self.assertEqual(full["destinations"][0]["rx"], 0)
        filtered = self.ask(app="Example")
        self.assertEqual(filtered["totals"]["rx"], 0)
        self.assertFalse(filtered["previous"]["available"])
        with self.assertRaises(ValueError):
            self.ask(start=CLOCK + 5, end=CLOCK + 1)

    def test_socket_boundary_filter_and_previous(self):
        for n in range(0, 31, 3):
            self.push(
                n,
                flows=[
                    flow(delta=n * 100),
                    flow(app="Peer B", pid=19, delta=n * 10, port=8443),
                    flow(app="Peer C", pid=20, ip="192.0.2.1", delta=450),
                ],
            )
        global_scope = self.ask(start=CLOCK + 18, end=CLOCK + 26)
        self.assertEqual(global_scope["totals"]["rx"], 3300 * 3)
        self.assertEqual(global_scope["totals"]["tx"], 1650 * 3)
        self.assertEqual(global_scope["totals"]["destinations"], 2)
        self.assertEqual(global_scope["totals"]["connections"], 3)
        self.assertEqual(global_scope["basis"], "interfaces")
        self.assertEqual(global_scope["coverage"], 9)
        self.assertEqual(global_scope["detailedCoverage"], 9)
        dom = global_scope["destinations"][0]
        self.assertEqual(
            (dom["apps"], dom["app"], dom["ports"]), (2, "Example", "443, 8443")
        )
        self.assertEqual(dom["tx"], (18 + 21 + 24) * 110)
        self.assertEqual(len(global_scope["series"]), 3)
        filtered = self.ask(
            start=CLOCK + 18, end=CLOCK + 26, remote="8.8.8.8", app="Example"
        )
        self.assertEqual(filtered["basis"], "sockets")
        self.assertEqual(filtered["totals"]["tx"], (18 + 21 + 24) * 100)
        self.assertEqual(filtered["previous"]["tx"], (9 + 12 + 15) * 100)
        self.assertTrue(filtered["previous"]["available"])
        self.assertEqual(filtered["previous"]["end"], filtered["start"] - 1)
        self.assertEqual(filtered["flows"][0]["tx"], 6300)
        self.assertEqual(filtered["flows"][0]["state"], "UNKNOWN")
        self.assertEqual(filtered["apps"][0]["minutes"], 1)
        self.assertEqual(filtered["processes"][0]["partial"], 1)
        self.assertEqual(
            sum(r["tx"] for r in filtered["series"]), filtered["totals"]["tx"]
        )
        self.assertEqual(self.ask(search="pEeR b")["totals"]["connections"], 1)
        self.assertEqual(self.ask(search="8.8.8")["totals"]["connections"], 2)
        self.assertEqual(self.ask(search="%_';DROP TABLE tasks;--")["totals"]["tx"], 0)
        self.assertEqual(self.ask(scope="Internet")["totals"]["connections"], 2)
        self.assertEqual(self.ask(remote="8.8.8.8")["totals"]["connections"], 2)
        self.assertIsNone(
            self.e.val("SELECT name FROM sqlite_temp_master WHERE name='focus'")
        )

    def test_changes_include_lost_apps_and_filter_addresses_before_comparing(self):
        old = [
            flow(app="Shared", ip="192.0.2.2", delta=100),
            flow(app="Departed", pid=22, ip="192.0.2.3", delta=8000),
        ]
        current = [
            flow(app="Shared", ip="192.0.2.2", delta=200),
            flow(app="Shared", ip="192.0.2.9", delta=120),
            flow(app="Arriving", pid=23, ip="192.0.2.3", delta=1500),
            flow(app="Arriving", pid=23, ip="192.0.2.9", port=80, delta=2500),
        ]
        self.push(0, flows=old)
        for second in (3, 6, 9):
            self.push(second, flows=old)
        for second in (12, 15, 18):
            self.push(second, flows=current)

        def compare(**kwargs):
            return self.ask(start=CLOCK + 12, end=CLOCK + 20, **kwargs)

        # The time slider always ends at or before the current clock.
        self.t = CLOCK + 20
        result = compare()
        changes = result["changes"]
        self.assertEqual(
            [c["app"] for c in changes], ["Departed", "Arriving", "Shared"]
        )
        self.assertEqual(
            changes[0],
            dict(
                app="Departed",
                rx=0,
                tx=0,
                prevRx=900,
                prevTx=24000,
                delta=-24900,
                peers=0,
                prevPeers=1,
            ),
        )
        self.assertEqual(changes[1]["delta"], 13800)
        self.assertEqual(changes[2]["peers"], 2)
        self.assertEqual(changes[2]["prevPeers"], 1)
        self.assertEqual(changes[2]["delta"], 1560)
        self.assertEqual(result["newCount"], 1)
        (new,) = result["newDestinations"]
        self.assertEqual(
            new, next(d for d in result["destinations"] if d["remote"] == "192.0.2.9")
        )
        self.assertEqual(new["apps"], 2)
        self.assertEqual(compare(app="Arriving")["newCount"], 2)
        self.assertEqual(compare(remote="192.0.2.3")["newCount"], 0)
        self.assertEqual(compare(search="dePARTed")["changes"][0]["delta"], -24900)
        self.assertEqual(compare(scope="Internet")["newCount"], 0)
        self.assertEqual(compare(scope="Internet")["changes"], [])
        self.assertEqual(
            self.e.val(
                "SELECT COUNT(*) FROM sqlite_temp_master WHERE name LIKE 'prior_%'"
            ),
            0,
        )

    def test_changes_require_both_windows_to_have_detail(self):
        for t in range(0, 13, 3):
            self.push(t, flows=[flow(delta=t * 200)])
        for sample_range in ((CLOCK, CLOCK + 6), (CLOCK + 7, CLOCK + 12)):
            with self.e.db:
                self.e.db.execute("DELETE FROM detail_ticks")
                self.e.db.execute(
                    "INSERT INTO detail_ticks SELECT t FROM readings WHERE t BETWEEN ? AND ?",
                    sample_range,
                )
            result = self.ask(start=CLOCK + 7, end=CLOCK + 12)
            self.assertIsNone(result["newCount"])
            self.assertEqual(result["changes"], [])
            self.assertEqual(result["newDestinations"], [])
        self.assertIsNone(self.ask(span=engine.WEEK)["newCount"])

    def test_sparse_prior_or_current_window_suppresses_new_destination_claims(self):
        # Two thirty-second intervals, ten polls in each. Retain the actual
        # counters but simulate an unavailable source by removing markers.
        for i in range(21):
            self.push(3 * i, flows=[flow(ip="8.8.8.8" if i <= 10 else "1.1.1.1")])
        window = dict(start=CLOCK + 31, end=CLOCK + 60, app="Example")
        for missing, ready in [
            ((3,), True),
            ((3, 6), False),
            ((33, 36), False),
            ((3, 33), True),
        ]:
            with self.e.db:
                self.e.db.execute("INSERT OR IGNORE INTO detail_ticks SELECT t FROM readings")
                self.e.db.executemany(
                    "DELETE FROM detail_ticks WHERE t=?", [(CLOCK + t,) for t in missing]
                )
            result = self.ask(**window)
            self.assertTrue(result["previous"]["available"])
            self.assertEqual(result["comparisonReady"], ready)
            self.assertEqual(result["newCount"], 1 if ready else None)
            self.assertEqual(len(result["newDestinations"]), int(ready))
            if not ready:
                self.assertEqual(result["changes"], [])
                self.assertIn("90%", result["provenance"])
            current = 300 * (10 - sum(t > 30 for t in missing))
            self.assertEqual(result["totals"]["tx"], current)
            self.assertEqual(sum(p["tx"] for p in result["series"]), current)
            self.assertEqual(result["flows"][0]["tx"], current)
            self.assertEqual(result["destinations"][0]["tx"], current)

    def test_poll_coverage_is_independent_and_survives_detail_eviction(self):
        self.push(0)
        self.push(3)
        self.t = CLOCK + 6
        broken = sample(self.t)
        broken["sources"] = {"interfaces": False}
        self.e.ingest(broken)
        self.push(9)  # Need another reading after interface recovery.
        self.push(12, flows=[], warnings=["Socket sample unavailable"])
        self.push(15)  # Need another reading after socket recovery.
        self.push(18)
        period = dict(start=CLOCK + 6, end=CLOCK + 14)
        overall = self.ask(**period)
        filtered = self.ask(**period, app="Example")
        self.assertEqual((overall["coverage"], overall["detailedCoverage"]), (3, 6))
        self.assertIn("Physical counters were unavailable", overall["provenance"])
        self.assertEqual([p["coverage"] for p in overall["series"]], [0, 0, 3])
        self.assertEqual([p["detailedCoverage"] for p in filtered["series"]], [3, 3, 0])
        self.assertEqual(overall["totals"]["tx"], 1650)
        self.assertEqual(filtered["totals"]["tx"], 600)
        # The preceding three seconds have working socket detail only.
        previous = self.ask(start=CLOCK + 9, end=CLOCK + 11)
        self.assertTrue(previous["comparisonReady"])
        self.assertTrue(previous["previous"]["available"])
        self.assertEqual(previous["previous"]["coverage"], 0)
        self.assertEqual(previous["previous"]["detailedCoverage"], 3)
        self.assertEqual(self.ask("triage")["physicalCoverage15m"], 15)
        self.assertEqual(self.ask("triage")["detailCoverage15m"], 15)
        with patch.object(insights, "MAX_DELTAS", 1):
            self.e.clean(self.t)
        self.assertEqual(self.ask(**period)["coverage"], 3)
        self.assertEqual(self.ask(**period)["detailedCoverage"], 0)
        self.ask("clear")
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM interface_gaps"), 0)

    def test_lagging_session_cannot_erase_committed_deltas(self):
        # Simulate exit after writing a counter but before the endpoint
        # metadata batch was flushed. The old state and RTT are stale.
        for t in (0, 3, 6):
            self.push(t)
        self.e.flush()
        with self.e.db:
            self.e.db.execute("UPDATE connections SET last=?", (CLOCK + 3,))
        q = dict(start=CLOCK + 6, end=CLOCK + 6)
        result = self.ask(app="Example", **q)
        (item,) = result["flows"]
        self.assertEqual([item["first"], item["last"]], [CLOCK + 6] * 2)
        self.assertEqual([item["state"], item["rtt"]], ["UNKNOWN", None])
        self.assertEqual(result["totals"]["tx"], 300)
        self.assertEqual(result["series"][0]["tx"], 300)
        self.assertEqual(self.ask(search="established", **q)["flows"], [])

    def test_temporal_search_and_gaps_exclude_unobserved_activity(self):
        for t in (0, 3):
            self.push(t)
        self.push(6, flows=[], warnings=["Socket sample unavailable"])
        self.push(9)
        self.push(12, flows=[dict(flow(), state="CLOSE_WAIT")])
        q = dict(start=CLOCK, end=CLOCK + 3)
        self.assertEqual(self.ask(search="close_wait", **q)["flows"], [])
        self.assertEqual(self.ask(search="unknown", **q)["flows"][0]["state"], "UNKNOWN")
        self.assertEqual(self.ask(search="close_wait")["flows"][0]["state"], "CLOSE_WAIT")
        empty = self.ask(start=CLOCK + 4, end=CLOCK + 5)
        self.assertEqual(empty["processes"], [])
        self.assertEqual(empty["flows"], [])
        gap = self.ask(start=CLOCK + 6, end=CLOCK + 6)
        self.assertEqual(gap["totals"]["connections"], 0)
        self.assertEqual(gap["flows"], [])
        self.assertEqual(gap["destinations"], [])

    def test_change_in_direction_and_peer_count_at_constant_volume(self):
        self.push(0)
        self.push(3, flows=[dict(flow(), drx=300, dtx=300)])
        self.push(
            6,
            flows=[
                dict(flow(), drx=100, dtx=200),
                dict(flow(ip="1.1.1.1"), drx=100, dtx=200),
            ],
        )
        result = self.ask(start=CLOCK + 4, end=CLOCK + 6)
        (change,) = result["changes"]
        self.assertEqual(change["delta"], 0)
        self.assertEqual([change["prevPeers"], change["peers"]], [1, 2])
        self.assertEqual([change["prevTx"], change["tx"]], [300, 400])

    def test_changes_are_not_computed_from_the_top_lists(self):
        old = [flow(app="Old", pid=7, ip="192.0.2.1", delta=30000)]
        self.push(0, flows=old)
        self.push(3, flows=old)
        self.push(
            6,
            flows=old
            + [
                flow(app=f"A{i}", pid=i + 90, ip=f"192.0.2.{i + 2}", delta=i)
                for i in range(180)
            ],
        )
        result = self.ask(start=CLOCK + 4, end=CLOCK + 6)
        self.assertEqual(result["newCount"], 180)
        self.assertEqual(len(result["newDestinations"]), 150)
        self.assertEqual(len(result["changes"]), 150)
        self.assertTrue(result["truncated"])
        self.assertNotIn("Old", [c["app"] for c in result["changes"]])
        self.assertEqual(result["newDestinations"][0]["remote"], "192.0.2.181")

    def test_record_limits_attribution_and_alerts(self):
        flows = [
            flow(ip="192.0.2." + str(i), pid=i, app="App" + str(i), delta=i)
            for i in range(1, 201)
        ]
        self.push(0, flows=flows)
        self.push(3, flows=flows)
        with self.e.db:
            self.e.alert(self.t, "first", "App199", "Test alert", "Sample text")
        result = self.ask()
        self.assertTrue(result["truncated"])
        self.assertEqual(result["totals"]["destinations"], 200)
        self.assertEqual(len(result["apps"]), 150)
        self.assertEqual(len(result["destinations"]), 150)
        self.assertEqual(len(result["flows"]), 150)
        self.assertEqual(result["apps"][0]["app"], "App200")
        self.assertEqual(self.ask(remote="192.0.2.199")["totals"]["alerts"], 1)
        self.assertEqual(self.ask(remote="192.0.2.198")["totals"]["alerts"], 0)
        self.assertEqual(self.ask(search="Sample text")["totals"]["alerts"], 1)

    def test_session_cap_prunes_detail_once_and_preserves_physical_gaps(self):
        db = self.e.db
        oldest = self.t - self.e.retention
        with db:
            db.executemany(
                "INSERT INTO connections(id,first,last) VALUES(?,?,?)",
                [
                    ("expired", oldest - 1, oldest - 1),
                    ("z", oldest, oldest),
                    ("a", oldest, oldest),
                    ("b", oldest + 3, oldest + 3),
                ],
            )
            for table in ("readings", "detail_ticks"):
                db.executemany(
                    "INSERT INTO " + table + "(t) VALUES(?)", [(oldest,), (oldest + 3,)]
                )
            db.execute("INSERT INTO interface_gaps VALUES(?)", (oldest,))
            db.executemany(
                "INSERT INTO socket_delta VALUES(?,?,1,1)",
                [(oldest, "z"), (oldest, "a"), (oldest + 3, "b")],
            )
        with patch.object(engine, "MAX_CONNECTIONS", 2), patch.object(
            insights, "prune", wraps=insights.prune
        ) as prune:
            self.e.clean(self.t)
        prune.assert_called_once()
        self.assertEqual(
            [r[0] for r in db.execute("SELECT id FROM connections ORDER BY rowid")],
            ["a", "b"],
        )
        self.assertEqual(self.e.val("SELECT t FROM interface_gaps"), oldest)
        for table in ("socket_delta", "detail_ticks"):
            self.assertEqual(self.e.val("SELECT MIN(t) FROM " + table), oldest + 3)

    def test_delta_cap_drops_whole_ticks_on_ties(self):
        for second in (0, 3, 6):
            self.push(second, flows=[flow(), flow(port=80)])
        with patch.object(insights, "MAX_DELTAS", 3):
            self.e.clean(self.t)
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM socket_delta"), 2)
        self.assertEqual(self.e.val("SELECT MIN(t) FROM socket_delta"), self.t)
        self.assertEqual(self.e.val("SELECT MIN(t) FROM detail_ticks"), self.t)
        self.assertEqual(self.ask(app="Example")["detailedCoverage"], 3)

    def test_cap_retention_and_clear(self):
        for second in range(0, 31, 3):
            self.push(second)
        with patch.object(insights, "MAX_DELTAS", 4):
            self.e.clean(self.t)
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM socket_delta"), 4)
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM detail_ticks"), 4)
        result = self.ask(app="Example")
        self.assertEqual(result["detailedCoverage"], 12)
        self.assertEqual(result["totals"]["tx"], 1200)
        self.assertIn("incomplete", result["provenance"])
        self.t += 4000
        self.ask("retention", seconds=3600)
        for table in ["socket_delta", "detail_ticks"]:
            self.assertEqual(self.e.val("SELECT COUNT(*) FROM " + table), 0)
        self.push(4100)
        self.push(4103)
        self.ask("clear")
        for table in ["socket_delta", "detail_ticks"]:
            self.assertEqual(self.e.val("SELECT COUNT(*) FROM " + table), 0)

    def test_path_readings_distinguish_submillisecond_and_unavailable(self):
        for i, delta in enumerate((125, 0, None, 31)):
            s = sample(CLOCK + i * 3, flows=[
                dict(flow(), dretrans=delta, rtt=0),
                dict(flow(ip="192.0.2.15"), dretrans=None, rtt=None),
            ])
            s.setdefault("sources", {}).update(retrans=delta is not None, rtt=True)
            self.e.ingest(s)
            h = s["health"]
            self.assertEqual((h["samples"], h["rtt"], h["p95"]), (1, 0, 0))
            self.assertEqual(h["retrans"], delta if i else None)

    def test_health_and_sparklines(self):
        for i in range(34):
            self.t = CLOCK + i * 3
            s = sample(
                self.t,
                flows=[
                    dict(flow(), dretrans=54, rtt=12.0),
                    dict(flow(ip="192.0.2.15"), dretrans=3, rtt=22.0),
                    dict(flow(listen=True), rtt=540.0),
                ],
            )
            s["interfaces"][0].update(rxErrors=i * 3, txErrors=i * 8)
            s["interfaces"][-1].update(rxErrors=i * 10, txErrors=i * 16)
            self.e.ingest(s)
            h = s["health"]
            self.assertEqual(h["rtt"], 17)
            self.assertEqual(h["p95"], 22)
            self.assertEqual(h["samples"], 2)
            self.assertEqual(h["retrans"], 57 if i else 0)
            self.assertEqual(h["rxErrors"], 3 if i else 0)
            self.assertEqual(h["txErrors"], 8 if i else 0)
        self.assertEqual(len(self.ask("snapshot")["apps"][0]["spark"]), 30)
        self.ask("pause")
        self.ask("resume")
        self.push(105)
        self.assertEqual(self.ask("snapshot")["apps"][0]["spark"], [dict(up=0, down=0)])
        h = self.push(108, flows=[])["health"]
        self.assertIsNone(h["rtt"])
        self.assertIsNone(h["p95"])

    def test_sparkline_validity_tracks_clock_and_recovery(self):
        for second in range(0, 93, 3):
            self.push(second)
        self.push(93, flows=[], warnings=["Socket sample unavailable"])
        self.push(96)
        self.push(99)
        snapshot = self.ask("snapshot")
        health = snapshot["sample"]["health"]
        self.assertEqual(health["clock"], list(range(CLOCK + 12, CLOCK + 100, 3)))
        self.assertEqual(health["rateValidity"], [True] * 27 + [False, False, True])
        self.assertEqual(len(snapshot["apps"][0]["spark"]), len(health["clock"]))
        self.ask("pause")
        self.ask("resume")
        recovered = self.push(102)["health"]
        self.assertEqual(recovered["clock"], [CLOCK + 102])
        self.assertEqual(recovered["rateValidity"], [True])

    def test_configurable_rules_persistence_and_validation(self):
        before = self.ask("rules")
        self.assertEqual(before["defaults"], before["rules"])
        self.ask(
            "rules",
            rules={
                "cpu": {"threshold": 5, "seconds": 3},
                "first": {"enabled": False},
                "listen": {"enabled": False},
            },
        )
        self.push(0, processes=[process(cpu=10)], flows=[])
        self.push(3, processes=[process(cpu=10)], flows=[flow(), flow(listen=True)])
        signals = self.ask()["signals"]
        self.assertEqual([x["kind"] for x in signals], ["cpu"])
        self.assertIn("5%", signals[0]["body"])
        self.assertIn("3 seconds", signals[0]["body"])
        self.e.stop()
        self.e = replay_engine(self.tmp.name)
        self.assertEqual(self.ask("rules")["rules"]["cpu"]["seconds"], 3)
        with self.assertRaises(ValueError):
            self.ask("rules", rules={"cpu": {"enabled": 0}})
        with self.assertRaises(ValueError):
            self.ask("rules", rules={"spread": {"threshold": 1.1}})
        with self.assertRaises(ValueError):
            self.ask("rules", rules={"upload": {"threshold": 0}})
        with self.assertRaises(ValueError):
            self.ask("rules", rules={"unknown": {}})
        with self.assertRaises(ValueError):
            self.ask("rules", rules={"cpu": {"seconds": float("nan")}})
        self.assertEqual(self.ask("rules", reset=True), before)

    def test_preferences_roundtrip_and_clear(self):
        view = dict(
            label="Example app", view="connections", scope="Internet", query="Example"
        )
        expected = dict(pins=["One", "Two"], saved=[view])
        self.assertEqual(
            self.ask("preferences", pins=["One", "One", "Two"], saved=[view]), expected
        )
        for value in [
            dict(pins=31 * ["item"]),
            dict(saved=13 * [view]),
            dict(saved=["not a view"]),
            dict(pins=["bad\x00name"]),
        ]:
            with self.assertRaises(ValueError):
                self.ask("preferences", **value)
        self.e.stop()
        self.e = replay_engine(self.tmp.name)
        self.assertEqual(self.ask("snapshot")["preferences"], expected)
        self.assertEqual(self.ask("preferences", pins=[])["saved"], [view])
        self.ask("clear")
        self.assertEqual(self.ask("preferences"), dict(pins=[], saved=[]))
        self.assertIsNone(
            self.e.val("SELECT value FROM settings WHERE key='preferences'")
        )

    def test_identity_requires_current_pair_and_unchanged_session(self):
        self.push(0)
        payload = dict(pid=17, started=CLOCK - 10)
        with patch.object(self.e.host, "inspect_process", return_value=dict(pid=17, verified=True)) as inspect:
            self.assertEqual(
                self.ask("identity", **payload), dict(pid=17, verified=True)
            )
            with self.assertRaises(ValueError):
                self.ask("identity", pid=17, started=CLOCK)
            inspect.side_effect = lambda pid, start: self.ask("pause")
            with self.assertRaises(ValueError):
                self.ask("identity", **payload)
            with self.assertRaises(ValueError):
                self.ask("identity", **payload)


if __name__ == "__main__":
    unittest.main()
