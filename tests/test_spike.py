"""Exercise the read-only spike contract against isolated replay data."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "qa")]
from test_tabtraffic import BRAVE, CHROME, CLOCK, MeasurementFixture, P1, P2, T1, replay, response
import browserlink
import spike
import tabtraffic
import traffic
import traffic_examples

SITE = "studio.example"
HOST = "assets.example"


class SpikeTests(MeasurementFixture, unittest.TestCase):
    host = replay

    def poll(self, offset, rx=60, tx=30, *, elapsed=3, name=HOST, sid="a"):
        t = CLOCK + offset
        db = self.e.db
        db.execute("INSERT OR IGNORE INTO readings(t,elapsed) VALUES(?,?)", (t, elapsed))
        db.execute("INSERT OR IGNORE INTO detail_ticks VALUES(?)", (t,))
        port = ord(sid)
        db.execute(
            """INSERT INTO connections(id,first,last,app,remote,rport,scope,rx,tx)
               VALUES(?,?,?,?,?,?, 'Internet',0,0)
               ON CONFLICT(id) DO UPDATE SET last=excluded.last""",
            (sid, t, t, CHROME, "8.8.8.8", port),
        )
        db.execute("INSERT INTO socket_delta VALUES(?,?,?,?)", (t, sid, rx, tx))
        db.execute("INSERT INTO browser_events VALUES(?,?,?,?,?,?,?,?)",
                   (t, t, "8.8.8.8", port, name, "site", SITE, CHROME))

    def graph(self, **query):
        return traffic.report(self.e, CLOCK, dict({"browser": CHROME, "span": 420}, **query))

    def test_dashboard_peak_uses_the_displayed_points_and_independent_responses(self):
        with patch.object(browserlink, "APPS", (traffic_examples.APP,)):
            addresses, _ = traffic_examples.populate(self.e, CLOCK)
            with patch.object(browserlink, "canonical", lambda ip: ip if ip in addresses else ""):
                graph = self.graph(browser=traffic_examples.APP)
            point = max(graph["timeline"]["points"], key=lambda p: p["rx"])
            before, writes = json.dumps(graph), self.e.db.total_changes
            result = spike.describe(self.e, graph, point["t"])
            self.assertEqual(before, json.dumps(graph))
            self.assertEqual(writes, self.e.db.total_changes)
        self.assertEqual(result["point"], point)
        self.assertEqual((result["start"], result["end"]), (CLOCK - 107, CLOCK - 105))
        c = result["comparison"]
        self.assertEqual((c["metric"], c["leader"], c["uploadLeader"]),
                         ("rx", "imagery.example", "sync.example"))
        self.assertEqual(len(c["peaks"]), 9)
        self.assertTrue(all(p["uploadLeader"] == "imagery.example" for p in c["peaks"]))
        self.assertEqual(c["medianTxRate"], sorted(p["tx"] / p["elapsed"] for p in c["peaks"])[4])
        m = result["measured"]
        self.assertEqual((m["state"], m["matches"], m["total"], m["rx"]),
                         ("observed", 6, 2, 7180927))
        self.assertEqual([r["rx"] for r in m["tabs"]], [5457507, 1723420])
        for row in m["tabs"]:
            self.assertEqual(row["rx"], sum(h["rx"] for h in row["hosts"]))
            self.assertNotIn("tx", row)

    def test_reused_socket_cannot_gain_an_owner_by_narrowing_to_the_pin(self):
        self.poll(-3)
        self.poll(0, name="changed.example")
        sample = spike.describe(self.e, self.graph(), CLOCK - 3)
        self.assertEqual(sample["point"]["unresolved"]["rx"], 60)
        self.assertIsNone(sample["comparison"]["leader"])
        self.assertIsNone(sample["comparison"]["uploadLeader"])

    def test_a_different_download_leader_can_still_refute_a_change_in_uploads(self):
        for i in range(24):
            at = (i - 23) * 3
            self.poll(at, rx=300 if i in (2, 7, 12, 23) else 10, tx=3)
            if i in (17, 23):
                self.poll(at, rx=400 if i == 17 else 1, tx=40, name="sync.example", sid="b")
        result = spike.describe(self.e, self.graph(), CLOCK)
        self.assertEqual(len(result["comparison"]["peaks"]), 3)
        check = next(f for f in result["findings"] if f["kind"] == "comparison")
        self.assertFalse(check["changed"])

    def test_ties_quiet_samples_and_hidden_competitors(self):
        self.poll(-6)
        self.poll(-6, name="equal.example", sid="b")
        self.poll(-3, 0, 0)
        for i in range(8):
            self.poll(0, name=f"cdn{i}.example", sid=chr(99 + i))
        graph = self.graph()
        for t in (CLOCK - 6, CLOCK - 3, CLOCK):
            detail = spike.describe(self.e, graph, t)
            self.assertEqual(detail["point"]["t"], t)
            self.assertIsNone(detail["comparison"]["leader"])
            self.assertIsNone(detail["comparison"]["medianTxRate"])
        for pin in (CLOCK - 1, True, float(CLOCK)):
            with self.assertRaises(ValueError):
                spike.describe(self.e, graph, pin)

    def test_strict_prior_peaks_use_rates_and_do_not_cross_gaps(self):
        # A two-second transfer outranks a three-second transfer with more bytes.
        for offset, elapsed, sent in (
            (-33, 3, 3), (-30, 3, 15), (-28, 2, 12), (-25, 3, 12), (-22, 3, 3),
            (-19, 3, 3), (-13, 3, 180), (-10, 3, 6), (-7, 3, 3), (0, 3, 250),
        ):
            self.poll(offset, 0, sent, elapsed=elapsed)
        graph = self.graph()
        c = spike.describe(self.e, graph, CLOCK - 7)["comparison"]
        self.assertEqual(c["metric"], "tx")
        self.assertEqual([p["t"] for p in c["peaks"]], [CLOCK - 28])
        self.assertIsNone(c["medianTxRate"])
        self.assertEqual(spike.describe(self.e, graph, CLOCK - 22)["comparison"]["peaks"], [])
        incomplete = spike.describe(self.e, graph, CLOCK)["comparison"]
        self.assertFalse(incomplete["complete"])
        self.assertEqual(incomplete["peaks"], [])

    def test_only_completions_inside_the_pin_site_and_browser_are_in_scope(self):
        self.poll(-3)
        self.poll(0, elapsed=3.05)
        self.add(response(t=CLOCK - 3), response(2, t=CLOCK - 2, rx=21),
                 response(3, rx=28), response(4, site="elsewhere.example"), response(5, profile=P2))
        self.add(response(6), app=BRAVE)
        graph = self.graph()
        m = spike.describe(self.e, graph, CLOCK)["measured"]
        self.assertEqual((m["rx"], m["matches"], m["total"]), (149, 3, 2))
        self.assertEqual(m["tabs"][1]["hosts"], [dict(name=HOST, rx=49, matches=2)])
        for private in (P1, T1, P2, "elsewhere.example", BRAVE):
            self.assertNotIn(private, json.dumps(m))
        both = spike.describe(self.e, self.graph(browser=""), CLOCK)["measured"]
        self.assertEqual((both["total"], both["rx"]), (3, 249))
        self.assertEqual(len({row["profile"] for row in both["tabs"]}), 3)
        reverse = spike.describe(self.e, self.graph(group="destination"), CLOCK)
        self.assertEqual(reverse["measured"]["state"], "unsupported")
        self.assertEqual(reverse["comparison"]["leader"], SITE)
        self.link.enabled = False
        self.assertEqual(spike.describe(self.e, graph, CLOCK)["measured"]["state"], "unavailable")

    def test_precision_integer_limit_is_scoped_to_the_pinned_site(self):
        self.poll(0)
        graph = self.graph()
        self.add(response())
        # A different page in this tab has a total outside the desktop's
        # exact integer range. Each response remains within the wire limit.
        with self.e.db:
            self.e.db.executemany(
                """INSERT INTO tab_requests(app,profile,tab,request,t,site,host,rx,protocol)
                   VALUES(?,?,?,?,?,'other.example','bulk.example',?,'h2')""",
                ((CHROME, P1, T1, f"{i:024x}", CLOCK, 1 << 40) for i in range(2, 8194)),
            )
        with patch.object(tabtraffic, "measured_sites", side_effect=AssertionError("Unscoped ranking")):
            m = spike.describe(self.e, graph, CLOCK)["measured"]
        self.assertEqual((m["rx"], m["matches"], m["total"]), (100, 1, 1))
        self.assertEqual(m["tabs"][0]["hosts"], [dict(name=HOST, rx=100, matches=1)])
        with self.e.db:
            self.e.db.execute("UPDATE tab_requests SET site=?", (SITE,))
        detail = spike.describe(self.e, graph, CLOCK)
        self.assertEqual(detail["point"]["rx"], 60)
        m = detail["measured"]
        self.assertEqual((m["state"], m["limited"], m["tabs"]), ("unavailable", True, []))
        self.assertTrue(all(m[k] is None for k in ("rx", "matches", "total")))

    def test_tab_and_host_limits_are_independent_of_missing_history(self):
        self.poll(0)
        graph = self.graph()
        self.link.mark_request_gaps([CLOCK])
        m = spike.describe(self.e, graph, CLOCK)["measured"]
        self.assertEqual((m["state"], m["limited"], m["rx"]), ("empty", True, None))
        self.add(*(response(i, tab=f"{i:024x}") for i in range(1, 14)))
        self.add(*(response(i, host=f"cdn{i}.example") for i in range(14, 24)))
        statements = []
        self.e.db.set_trace_callback(statements.append)
        try:
            m = spike.describe(self.e, graph, CLOCK)["measured"]
        finally:
            self.e.db.set_trace_callback(None)
        # The host breakdown cannot add another query for every shown tab.
        self.assertEqual(sum("GROUP BY" in sql.upper() for sql in statements), 1)
        self.assertEqual((m["total"], m["rx"], m["matches"]), (14, 2300, 23))
        self.assertTrue(m["limited"])
        self.assertEqual(len(m["tabs"]), spike.TAB_LIMIT)
        self.assertEqual({row["profile"] for row in m["tabs"]}, {1})
        first = m["tabs"][0]
        self.assertEqual(len(first["hosts"]), spike.HOST_LIMIT)
        self.assertEqual([h["name"] for h in first["hosts"]], [f"cdn{i}.example" for i in range(14, 22)])
        self.assertTrue(first["more"])

    def test_binned_seconds_clip_to_the_graph_and_reject_incomplete_comparisons(self):
        self.poll(-5)
        self.poll(-2)
        self.poll(0)
        self.add(response(1, t=CLOCK - 6), response(2, t=CLOCK - 1), response(3))
        graph = self.graph(span=900)
        prior = spike.describe(self.e, graph, CLOCK - 6)
        self.assertEqual((prior["start"], prior["end"], prior["measured"]["matches"]),
                         (CLOCK - 6, CLOCK - 1, 2))
        self.assertTrue(prior["comparison"]["complete"])
        last = spike.describe(self.e, graph, CLOCK)
        self.assertEqual((last["start"], last["end"], last["measured"]["matches"]), (CLOCK, CLOCK, 1))
        self.assertFalse(last["comparison"]["complete"])

    def test_aggregate_duration_cannot_hide_a_poll_gap(self):
        # Both polls contribute three seconds in one six-second bin, but the
        # five-second gap would invalidate attribution across those readings.
        self.poll(-6)
        self.poll(-1)
        detail = spike.describe(self.e, self.graph(span=900), CLOCK - 6)
        self.assertEqual(detail["point"]["elapsed"], 6)
        self.assertFalse(detail["comparison"]["complete"])

    def test_continuous_fractional_cadence_can_have_nineteen_polls_per_minute(self):
        # The peak minute starts three seconds before a poll and contains
        # 19 completions. Its predecessor ends one second before the edge.
        for i in range(-59, 78):
            offset = -240 + (300 + 305 * i) // 100
            self.poll(offset, rx=100 if -240 <= offset < -180 else 60, elapsed=3.05)
        graph = self.graph(span=10800)
        self.assertEqual(graph["timeline"]["step"], 60)
        minute = spike.describe(self.e, graph, CLOCK - 240)
        self.assertAlmostEqual(minute["point"]["elapsed"], 19 * 3.05)
        self.assertEqual((minute["start"], minute["end"]), (CLOCK - 240, CLOCK - 181))
        self.assertTrue(minute["comparison"]["complete"])
        peaks = spike.describe(self.e, graph, CLOCK - 60)["comparison"]["peaks"]
        self.assertEqual([p["t"] for p in peaks], [CLOCK - 240])
        with self.e.db:
            self.e.db.execute("DELETE FROM detail_ticks WHERE t=?", (CLOCK - 237,))
        damaged = self.graph(span=10800)
        self.assertFalse(spike.describe(self.e, damaged, CLOCK - 240)["comparison"]["complete"])
        self.assertFalse(spike.describe(self.e, damaged, CLOCK - 60)["comparison"]["peaks"])

    def test_missing_boundary_polls_disqualify_both_edges(self):
        # Missing first tick, missing final tick, and then a gap crossing
        # into the next minute. The last uninterrupted minute is usable.
        for offset in range(-237, 0, 3):
            if offset != -123:
                self.poll(offset)
        graph = self.graph(span=10800)
        for offset in (-240, -180, -120):
            self.assertFalse(spike.describe(self.e, graph, CLOCK + offset)["comparison"]["complete"])
        self.assertTrue(spike.describe(self.e, graph, CLOCK - 60)["comparison"]["complete"])

    def test_small_individual_timing_errors_cannot_accumulate_into_a_gap(self):
        for offset in range(-60, 0, 3):
            self.poll(offset, elapsed=2.6)
        result = spike.describe(self.e, self.graph(span=10800), CLOCK - 60)
        self.assertFalse(result["comparison"]["complete"])


if __name__ == "__main__":
    unittest.main()
