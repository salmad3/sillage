"""Browser site rankings on synthetic socket sessions. No collector or browser runs."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, engine, flow, process, sample, replay_engine
import browserlink
import traffic
import spike

APP = browserlink.LEGACY_APP
CHROME = "Google Chrome"
IP = "8.8.8.8"
SITE = "studio.example"
HOST = "assets.example"


class SiteTrafficTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="site-traffic-")
        self.addCleanup(folder.cleanup)
        self.now = CLOCK
        for override in (
            patch.object(Path, "home", return_value=Path(folder.name)),
            patch.object(engine, "now", lambda: self.now),
        ):
            override.start()
            self.addCleanup(override.stop)
        self.e = replay_engine(folder.name)
        self.addCleanup(self.e.stop)
        self.db = self.e.db
        # Enable reads in this temporary engine without configuring a helper.
        self.e.browser.enabled = True
        self.assertFalse(self.e.browser.listening)

    def delta(self, at, session, rx, tx, *, ip=IP, port=443, app=APP, scope="Internet"):
        t = CLOCK + at
        self.db.execute("INSERT OR IGNORE INTO readings(t,elapsed) VALUES(?,3)", (t,))
        self.db.execute("INSERT OR IGNORE INTO detail_ticks VALUES(?)", (t,))
        # Deliberately set large lifetime counters. Only socket_delta may contribute.
        self.db.execute(
            """INSERT INTO connections(id,first,last,app,remote,rport,scope,rx,tx)
               VALUES(?,?,?,?,?,?,?,900000000,800000000)
               ON CONFLICT(id) DO UPDATE SET last=max(excluded.last,last),
                                              first=min(excluded.first,first)""",
            (session, t, t, app, ip, port, scope),
        )
        self.db.execute(
            "INSERT INTO socket_delta VALUES(?,?,?,?)", (t, session, rx, tx)
        )

    def event(self, at, source=SITE, host=HOST, *, kind="site", ip=IP, port=443, age=0, app=APP):
        t = CLOCK + at
        self.db.execute(
            """INSERT OR IGNORE INTO browser_events(tick,t,ip,port,host,kind,source,app)
               VALUES(?,?,?,?,?,?,?,?)""",
            (t, t - age, ip, port, host, kind, source, app),
        )

    def report(self, **query):
        r = traffic.report(self.e, self.now, query)
        json.dumps(r, allow_nan=False)
        s = r["summary"]
        for key in ("traffic", "rx", "tx"):
            self.assertEqual(s["shared"][key], sum(m[key] for m in s["reasons"].values()))
            self.assertEqual(
                s["public"][key],
                sum(s[k][key] for k in ("assigned", "shared", "unmatched")),
                key,
            )
        totals = [s[k] for k in ("assigned", "shared", "unmatched", "public")]
        for metric in totals + r["rows"] + r["details"]:
            self.assertEqual(metric["traffic"], metric["rx"] + metric["tx"])
        if r["selected"] is None:
            self.assertIsNone(r["timeline"])
        else:
            points = r["timeline"]["points"]
            for key in ("rx", "tx"):
                self.assertEqual(sum(p[key] for p in points), r["selected"][key])
            self.assertLessEqual(sum(p["newConnections"] for p in points),
                                 r["selected"]["connections"])
            for point in points:
                self.assertGreater(point["elapsed"], 0)
                self.assertLessEqual(len(point["peers"]), 5)
                parts = [*point["peers"], point["unresolved"], point["other"]]
                for key in ("rx", "tx", "newConnections"):
                    self.assertEqual(sum(p[key] for p in parts), point[key])
        if not r["hasMore"] and not r["offset"] and not query.get("search"):
            for key in ("rx", "tx", "connections"):
                self.assertEqual(
                    sum(row[key] for row in r["rows"]), s["assigned"][key], key
                )
            self.assertEqual(sum(row["matches"] for row in r["rows"]), s["matches"])
        return r

    def metric(self, row, connections, rx, tx):
        self.assertEqual((row["connections"], row["rx"], row["tx"]), (connections, rx, tx))

    def test_timeline_uses_poll_time_elapsed_seconds_and_first_observed_session(self):
        self.delta(-15, "old", 6, 1)
        self.delta(-12, "old", 80, 20)
        self.event(-12, age=1)
        self.event(-12)
        self.db.execute("UPDATE readings SET elapsed=2.5 WHERE t=?", (CLOCK - 12,))
        self.db.execute("INSERT INTO readings(t,elapsed) VALUES(?,3)", (CLOCK - 9,))
        self.db.execute("INSERT INTO detail_ticks VALUES(?)", (CLOCK - 9,))
        self.delta(-6, "missing", 100, 20)
        self.event(-6)
        self.db.execute("DELETE FROM detail_ticks WHERE t=?", (CLOCK - 6,))
        self.delta(-3, "new", 90, 60)
        self.event(-3)
        self.delta(0, "new", 15, 24)
        self.event(0)
        timeline = self.report(span=14)["timeline"]
        self.assertEqual(timeline["step"], 3)
        self.assertEqual([
            (p["t"] - CLOCK, p["elapsed"], p["rx"], p["tx"], p["newConnections"])
            for p in timeline["points"]
        ], [(-12, 2.5, 80, 20, 0), (-9, 3, 0, 0, 0), (-3, 3, 90, 60, 1), (0, 3, 15, 24, 0)])
        self.assertEqual(timeline["points"][1]["peers"], [])
        self.assertEqual(timeline["points"][2]["peers"], [
            dict(name=HOST, key="destination:" + HOST, rx=90, tx=60, newConnections=1)
        ])

    def test_timeline_missing_or_invalid_duration_is_not_a_rate_sample(self):
        for i, duration in enumerate((None, 0, -2, 16, 4)):
            tick = -12 + i * 3
            self.delta(tick, str(i), 80, 4)
            self.event(tick)
            self.db.execute("UPDATE readings SET elapsed=? WHERE t=?", (duration, CLOCK + tick))
        point, = self.report(span=420)["timeline"]["points"]
        self.assertEqual((point["t"], point["elapsed"], point["rx"]), (CLOCK, 4, 80))

    def test_excluded_parallel_sockets_can_change_the_leader_without_earning_bytes(self):
        self.delta(0, "clear", 1, 250)
        self.event(0)
        self.delta(0, "p1", 0, 9000, port=8443)
        self.delta(0, "p2", 0, 8000, port=8443)
        self.event(0, host="parallel.example", port=8443)
        self.event(0, host="parallel.example", port=8443, age=1)
        self.delta(0, "other", 0, 10000, port=8444)
        self.event(0, source="other.example", port=8444)
        report = self.report(span=420, select="site:" + SITE)
        result = spike.describe(self.e, report, CLOCK)
        self.assertEqual(result["point"]["excluded"], dict(rx=0, tx=17000, newConnections=2))
        self.assertEqual(result["point"]["tx"], 250)
        self.assertTrue(result["comparison"]["shared"])
        self.assertIsNone(result["comparison"]["uploadLeader"])
        self.assertEqual(result["comparison"]["metric"], "tx")
        focused = spike.describe(self.e, report, CLOCK, "rx")
        self.assertEqual(focused["comparison"]["metric"], "rx")
        self.assertEqual(focused["comparison"]["leader"], HOST)

    def test_ambiguous_neighbors_cannot_create_an_earlier_peak(self):
        for i in range(6):
            tick = 3 * (i - 5)
            self.delta(tick, "clear", 120 if i == 2 else 20, 0)
            self.event(tick)
        before = spike.describe(self.e, self.report(span=420), CLOCK)
        self.assertEqual(len(before["comparison"]["peaks"]), 1)
        for source in (SITE, "other.example"):
            self.event(-6, source=source, port=8443)
        self.delta(-6, "mixed", 900, 0, port=8443)
        after = spike.describe(self.e, self.report(span=420, select="site:" + SITE), CLOCK)
        self.assertEqual(after["comparison"]["peaks"], [])

    def test_timeline_rechecks_ownership_across_the_entire_window_and_per_browser(self):
        self.delta(-3, "a", 800, 10)
        self.event(-3)
        self.delta(0, "a", 700, 35)
        self.event(0, host="images.example")
        self.delta(-3, "b", 70, 1, app=CHROME)
        self.event(-3, host="store.example", app=CHROME)
        self.delta(0, "parallel", 100, 20, app=CHROME)
        self.delta(0, "b", 75, 20, app=CHROME)
        self.event(0, host="store.example", app=CHROME)
        before, after = self.report(span=420)["timeline"]["points"]
        self.assertEqual(before["peers"], [
            dict(name="store.example", key="destination:store.example",
                 rx=70, tx=1, newConnections=1)
        ])
        self.assertEqual(before["unresolved"], dict(rx=800, tx=10, newConnections=1))
        self.assertEqual(after["unresolved"], dict(rx=700, tx=35, newConnections=0))
        self.assertEqual(after["peers"], [])
        chrome = self.report(span=420, browser=CHROME)["timeline"]["points"]
        self.assertEqual([p["rx"] for p in chrome], [70, 0])
        reverse = self.report(span=420, group="destination", select="destination:store.example")
        self.assertEqual(reverse["timeline"]["points"][0]["peers"][0]["key"], "site:" + SITE)
        self.event(0, source="other.example", host="images.example")
        blocked = self.report(span=420, browser=APP, select="site:" + SITE)
        self.assertEqual([p["rx"] for p in blocked["timeline"]["points"]], [0, 0])

    def test_timeline_retains_directional_and_connection_leaders_in_a_busy_poll(self):
        for i in range(7):
            port = 5000 + i
            self.delta(0, str(i), 100, 90 - i, port=port)
            self.event(0, host=f"large{i}.example", port=port)
        for i, (name, rx, tx) in enumerate((
            ("up", 1, 110), ("down", 120, 1), ("burst", 1, 1), ("burst", 1, 1),
        )):
            port = 6000 + i
            self.delta(0, str(port), rx, tx, port=port)
            self.event(0, host=name + ".example", port=port)
        point, = self.report(span=420)["timeline"]["points"]
        self.assertEqual([p["name"] for p in point["peers"]], [
            "large0.example", "large1.example", "down.example", "up.example", "burst.example"
        ])
        self.assertEqual(point["peers"][-1]["newConnections"], 2)
        self.assertEqual(point["newConnections"], 11)
        self.assertEqual(point["other"], dict(rx=500, tx=430, newConnections=5))

    def test_timeline_coalesces_by_wall_clock_with_a_single_denominator_per_poll(self):
        for at in (-7, -5, -2, 0):
            for port in (443, 8443):
                self.delta(at, str(port), 18, 3, port=port)
                self.event(at, port=port)
        timeline = self.report(span=900)["timeline"]
        self.assertEqual(timeline["step"], 6)
        self.assertEqual([
            (p["t"] - CLOCK, p["elapsed"], p["rx"], p["tx"], p["newConnections"])
            for p in timeline["points"]
        ], [(-12, 3, 36, 6, 2), (-6, 6, 72, 12, 0), (0, 3, 36, 6, 0)])
        self.now += 2
        self.assertEqual(self.report(span=900)["timeline"], timeline)
        for span in (3600, 86400, 604800):
            result = self.report(span=span)["timeline"]
            self.assertLessEqual(span / result["step"], 180)

    def test_simultaneous_browsers_keep_distinct_sources_on_one_endpoint(self):
        self.delta(0, "brave", 10, 1)
        self.event(0)
        self.delta(0, "chrome", 70, 2, app=CHROME)
        self.event(0, "news.example", app=CHROME)
        combined = self.report()
        self.assertEqual(combined["browser"], "")
        self.assertEqual(combined["browsers"], list(browserlink.APPS))
        self.assertEqual(combined["rows"], self.report(browser="")["rows"])
        self.metric(combined["summary"]["public"], 2, 80, 3)
        self.metric(combined["summary"]["assigned"], 2, 80, 3)
        dest = self.report(group="destination")
        self.metric(dest["selected"], 2, 80, 3)
        self.assertEqual(dest["selected"]["peers"], 2)
        self.assertEqual(dest["details"], combined["rows"])
        for app, site, rx, tx in ((APP, SITE, 10, 1), (CHROME, "news.example", 70, 2)):
            with self.subTest(app=app):
                result = self.report(browser=app)
                self.assertEqual(result["browser"], app)
                row, = result["rows"]
                detail, = result["details"]
                self.assertEqual((row["name"], detail["name"]), (site, HOST))
                self.metric(result["summary"]["public"], 1, rx, tx)
                self.metric(row, 1, rx, tx)
                self.metric(detail, 1, rx, tx)

    def test_identical_reports_and_conflicting_initiators_are_local_to_each_browser(self):
        for app in (CHROME, "Chromium", APP):
            self.delta(0, app, 11, 2, app=app)
            self.event(0, app=app)
        result = self.report()
        row, = result["rows"]
        self.assertEqual((row["matches"], row["peers"]), (3, 1))
        self.metric(row, 3, 33, 6)
        self.metric(result["details"][0], 3, 33, 6)
        self.event(0, "competing.example", app=CHROME)
        result = self.report(select="site:" + SITE)
        self.metric(result["selected"], 2, 22, 4)
        self.metric(result["details"][0], 2, 22, 4)
        self.assertEqual(result["selected"]["sharedConnections"], 1)
        self.metric(result["summary"]["shared"], 1, 11, 2)
        self.metric(self.report(browser=CHROME)["summary"]["assigned"], 0, 0, 0)
        self.metric(self.report(browser="Chromium")["summary"]["assigned"], 1, 11, 2)

    def test_missing_report_never_borrows_from_another_browser(self):
        self.delta(0, "chrome", 18, 3, app=CHROME)
        self.event(0)
        self.delta(0, "unrecognized", 40, 8, app="Unknown")
        self.event(0, app="Unknown")
        for app in ("", CHROME):
            result = self.report(browser=app)
            self.assertFalse(result["rows"])
            self.metric(result["summary"]["unmatched"], 1, 18, 3)
        self.metric(self.report(browser=APP)["summary"]["public"], 0, 0, 0)

    def test_reused_and_parallel_sockets_do_not_multiply_observations_or_bytes(self):
        self.delta(-6, "a", 20, 5)
        self.delta(-6, "b", 70, 2)
        self.delta(-3, "a", 3, 0)
        self.delta(0, "a", 0, 53)  # no matching browser report in the last poll
        self.event(-6)
        self.event(-6)  # duplicate
        self.event(-6, age=1)
        self.event(-6, age=2)
        self.event(-3)
        for group in ("source", "destination"):
            r = self.report(group=group)
            row, = r["rows"]
            detail, = r["details"]
            self.assertEqual((row["first"], row["last"]), (CLOCK - 8, CLOCK - 3))
            self.assertEqual(r["selected"]["key"], row["key"])
            self.assertEqual(row["peers"], 1)
            for item in (row, detail):
                self.assertEqual(item["matches"], 4)
                # Only the second poll has an unambiguous active socket.
                self.metric(item, 1, 3, 0)
            self.metric(r["summary"]["shared"], 2, 90, 7)
            self.metric(r["summary"]["unmatched"], 1, 0, 53)
            self.metric(r["summary"]["public"], 2, 93, 60)

    def test_parallel_sessions_even_with_one_site_and_one_report(self):
        self.delta(0, "a", 7, 31)
        self.delta(0, "b", 100, 1)
        self.event(0)
        r = self.report()
        self.assertEqual(r["summary"]["matches"], 1)
        row, = r["rows"]
        self.assertEqual(row["sharedConnections"], 2)
        self.metric(row, 0, 0, 0)
        self.metric(r["summary"]["shared"], 2, 107, 32)

    def test_two_initiators_on_one_host_exclude_whole_session_from_source_totals(self):
        self.delta(-6, "reused", 10, 1)
        self.delta(-3, "reused", 20, 2)
        self.delta(0, "reused", 30, 3)
        self.event(-6)
        self.event(-3, "news.example")
        self.event(0)
        self.event(0, "news.example")
        r = self.report()
        self.metric(r["summary"]["shared"], 1, 60, 6)
        self.assertEqual(r["summary"]["sites"], 2)
        self.assertEqual(r["summary"]["destinations"], 1)
        self.assertEqual(r["summary"]["matches"], 4)
        self.assertEqual(len(r["rows"]), 2)
        for row in r["rows"]:
            self.metric(row, 0, 0, 0)
            self.assertEqual(row["sharedConnections"], 1)
        self.metric(r["details"][0], 0, 0, 0)
        # Filtering must not turn ambiguity into an apparent attribution.
        filtered = self.report(search="StUdIo")
        self.assertEqual(filtered["summary"], r["summary"])
        self.assertEqual(filtered["filtered"], 1)
        self.metric(filtered["rows"][0], 0, 0, 0)
        other = self.report(group="destination")
        self.metric(other["rows"][0], 1, 60, 6)
        self.assertEqual(other["rows"][0]["peers"], 2)
        self.assertEqual(len(other["details"]), 2)
        for row in other["details"]:
            self.metric(row, 0, 0, 0)

    def test_same_session_different_sources_in_different_polls(self):
        self.delta(-6, "a", 100, 11)
        self.event(-6)
        self.delta(-3, "a", 200, 20)
        self.event(-3, "reader.example")
        self.metric(self.report()["summary"]["shared"], 1, 300, 31)
        # Sharing is scoped to the selected window.
        short = self.report(start=CLOCK - 4, end=CLOCK)
        row, = short["rows"]
        self.assertEqual(row["name"], "reader.example")
        self.metric(row, 1, 200, 20)

    def test_one_source_several_hosts_and_stricter_counterpart_list(self):
        self.delta(-3, "a", 500, 41)
        self.event(-3)
        self.event(-3, host="img.example")
        self.delta(0, "b", 300, 23, port=8443)
        self.event(0, port=8443)
        r = self.report()
        row, = r["rows"]
        self.metric(row, 2, 800, 64)
        self.assertEqual((row["peers"], row["matches"]), (2, 3))
        d = {x["name"]: x for x in r["details"]}
        self.metric(d[HOST], 1, 300, 23)
        self.metric(d["img.example"], 0, 0, 0)
        self.assertEqual(d[HOST]["matches"], 2)
        dest = self.report(group="destination")
        self.metric(dest["summary"]["assigned"], 1, 300, 23)
        self.metric(dest["summary"]["shared"], 1, 500, 41)

    def test_direct_visit_corroborated_by_exact_self_request_preserves_session(self):
        for tick in (-6, -3, 0):
            self.delta(tick, "same", 100, 9)
            self.event(tick, host=SITE)
        # The visit has no recorded initiator. Keep that fact in both views.
        self.event(-3, "", SITE, kind="navigation", age=1)
        r = self.report(select="site:" + SITE, span=420)
        self.metric(r["selected"], 1, 300, 27)
        self.metric(r["details"][0], 1, 300, 27)
        self.assertEqual(r["selected"]["matches"], 3)
        self.assertEqual([p["rx"] for p in r["timeline"]["points"]], [100] * 3)
        reverse = self.report(group="destination")
        self.assertEqual(reverse["details"], r["rows"])
        navigation = self.report(select="navigation:")
        self.metric(navigation["selected"], 0, 0, 0)
        self.assertEqual(navigation["selected"]["matches"], 1)
        self.assertEqual(r["summary"]["matches"], 4)
        self.assertFalse(r["summary"]["reasons"])
        self.event(0, "other.example", SITE)
        self.metric(self.report()["summary"]["shared"], 1, 300, 27)

    def test_direct_visit_needs_same_browser_poll_endpoint_and_self_request(self):
        self.delta(-6, "cross", 10, 1)
        self.event(-6, "", SITE, kind="navigation")
        self.event(-6, SITE, HOST)
        self.delta(-3, "mismatch", 20, 2)
        self.event(-3, "", "www." + SITE, kind="navigation")
        self.event(-3, SITE, SITE)
        self.delta(0, "opaque", 30, 3)
        self.event(0, "", SITE, kind="navigation")
        self.event(0, SITE, SITE)
        self.event(0, "", SITE, kind="unknown")
        self.delta(-9, "visit", 40, 4)
        self.event(-9, "", SITE, kind="navigation")
        self.event(-9, SITE, SITE, app=CHROME)
        self.event(-9, SITE, SITE, port=80)
        self.delta(-12, "visit", 50, 5)
        self.event(-12, SITE, SITE)
        result = self.report(search="studio")
        self.metric(result["summary"]["assigned"], 0, 0, 0)
        reasons = {k: v["traffic"] for k, v in result["summary"]["reasons"].items()}
        self.assertEqual(reasons, dict(conflict=33, unknown=33, navigation=44, reused=55))

    def test_parallel_visits_give_context_but_never_enter_estimate_or_graph(self):
        self.delta(-3, "main", 1000, 1)
        self.delta(-3, "other", 20, 2)
        self.event(-3, "", SITE, kind="navigation")
        self.event(-3, SITE, SITE)
        self.delta(0, "main", 500, 3)
        self.event(0, SITE, SITE)
        r = self.report(span=420)
        self.metric(r["selected"], 1, 500, 3)
        self.assertEqual(r["selected"]["parallel"], 1023)
        self.assertEqual(r["summary"]["parallelLeader"], dict(name=SITE, traffic=1023))
        self.assertEqual([p["rx"] for p in r["timeline"]["points"]], [0, 500])
        self.metric(r["summary"]["reasons"]["parallel"], 2, 1020, 3)
        self.delta(-6, "other", 5, 1)
        self.event(-6, "another.example", SITE)
        self.assertIsNone(self.report(search=SITE)["summary"]["parallelLeader"])
        self.assertEqual(self.report(group="destination")["selected"]["parallel"], 1023)

    def test_navigation_and_unknown_do_not_become_reported_sites(self):
        for i, (kind, source) in enumerate(
            [("navigation", ""), ("unknown", ""), ("extension", "c" * 32)]
        ):
            self.delta(-3 * i, "s" + str(i), 5, 1)
            self.event(-3 * i, source, kind=kind)
        r = self.report()
        rows = {x["kind"]: x for x in r["rows"]}
        self.assertEqual(set(rows), {"navigation", "unknown", "extension"})
        self.assertEqual(r["summary"]["sites"], 0)
        self.assertEqual(r["summary"]["extensions"], 1)
        self.metric(rows["extension"], 1, 5, 1)
        self.metric(rows["navigation"], 0, 0, 0)
        self.metric(rows["unknown"], 0, 0, 0)
        self.metric(r["summary"]["shared"], 2, 10, 2)
        d = self.report(group="destination")
        self.metric(d["rows"][0], 3, 15, 3)
        self.assertEqual(sum(row["traffic"] for row in d["details"]), 6)

    def test_window_includes_both_edges_and_checks_event_and_poll_times(self):
        for i, at in enumerate((-12, -9, -6, -3, 0, 3)):
            self.delta(at, str(i), i + 1, 1)
            self.event(at, "site%d.example" % i)
        # Browser second outside the range even though the poll is inside.
        self.event(-9, "too-early.example", age=1)
        # Poll outside the range even though the browser second is inside.
        self.event(0, "too-late.example", age=3)
        r = self.report(start=CLOCK - 9, end=CLOCK - 3)
        self.assertEqual((r["start"], r["end"]), (CLOCK - 9, CLOCK - 3))
        self.assertEqual((r["summary"]["first"], r["summary"]["last"]), (CLOCK - 9, CLOCK - 3))
        self.assertEqual(r["summary"]["matches"], 3)
        # The first poll also covered a competing initiator just before
        # the requested start. Its name stays hidden and vetoes assignment.
        self.metric(r["summary"]["assigned"], 2, 7, 2)
        self.metric(r["summary"]["reasons"]["conflict"], 1, 2, 1)
        reverse = self.report(group="destination", start=CLOCK - 9, end=CLOCK - 3)
        self.metric(reverse["summary"]["assigned"], 3, 9, 3)
        self.assertNotIn("too-", json.dumps(r))
        self.assertNotIn("site5.example", json.dumps(self.report()))
        self.assertEqual(self.report(span=3)["summary"]["matches"], 3)

    def test_partial_poll_cannot_assign_full_delta_to_only_visible_destination(self):
        self.delta(-3, "shared", 40, 2)
        self.event(-3, host="expired.example", age=1)
        self.event(-3)
        self.delta(0, "shared", 80, 5)
        self.event(0)
        for group, totals in (("source", (1, 120, 7)), ("destination", (0, 0, 0))):
            r = self.report(group=group, start=CLOCK - 3, end=CLOCK)
            self.metric(r["summary"]["assigned"], *totals)
            self.assertEqual(r["summary"]["matches"], 2)
            self.assertNotIn("expired.example", json.dumps(r))
        self.metric(r["summary"]["reasons"]["conflict"], 1, 40, 2)
        self.metric(r["summary"]["reasons"]["reused"], 1, 80, 5)
        browserlink.History.prune(self.db, CLOCK - 3)
        self.assertEqual(self.report(group="destination", start=CLOCK - 3, end=CLOCK), r)
        self.metric(self.report()["summary"]["assigned"], 1, 120, 7)

    def test_pruning_preserves_partial_poll_conflict_across_reused_socket(self):
        self.delta(-3, "reused", 20, 0)
        self.event(-3, "expired.example", age=2)
        self.event(-3, "visible.example", age=1)
        self.event(-3, "visible.example")
        self.delta(0, "reused", 90, 0)
        self.event(0)
        for cutoff in (CLOCK - 4, CLOCK - 3):
            query = dict(start=cutoff, end=CLOCK)
            before = self.report(**query)
            browserlink.History.prune(self.db, cutoff)
            after = self.report(**query)
            self.assertEqual(after, before)
            self.assertNotIn("expired.example", json.dumps(after))
            self.assertEqual({r["name"] for r in after["rows"]}, {"visible.example", SITE})
            self.metric(after["summary"]["reasons"]["conflict"], 1, 20, 0)
            self.metric(after["summary"]["reasons"]["reused"], 1, 90, 0)
            self.metric(self.report(group="destination", **query)["summary"]["assigned"], 1, 110, 0)
        self.assertEqual(self.db.execute("SELECT count(*) FROM browser_events").fetchone()[0], 2)

    def test_partial_poll_missing_source_is_not_a_competing_name(self):
        self.delta(0, "shared", 50, 2)
        self.event(0, "", kind="unknown", age=2)
        self.event(0, age=1)
        before = self.report(start=CLOCK - 1, end=CLOCK)
        browserlink.History.prune(self.db, CLOCK - 1)
        self.assertEqual(self.report(start=CLOCK - 1, end=CLOCK), before)
        self.assertEqual(set(before["summary"]["reasons"]), {"unknown"})
        self.metric(before["summary"]["reasons"]["unknown"], 1, 50, 2)
        self.assertEqual(before["summary"]["matches"], 1)
        browserlink.History.prune(self.db, CLOCK)
        self.assertEqual(self.db.execute("SELECT count(*) FROM browser_clips").fetchone()[0], 0)

    def test_missing_detail_unmatched_endpoint_and_other_apps(self):
        self.delta(-12, "missing", 1, 1)
        self.event(-12, "missing.example")
        self.db.execute("DELETE FROM detail_ticks WHERE t=?", (CLOCK - 12,))
        self.delta(-9, "other", 50, 50, app="Another Browser")
        self.event(-9, "other.example")
        self.delta(-6, "private", 400, 400, scope="Private", ip="10.0.0.1")
        self.event(-6, "private.example", ip="10.0.0.1")
        self.delta(-3, "port", 8, 4, port=8443)
        self.event(-3, "wrong-port.example")
        self.delta(0, "ip", 8, 4, ip="1.1.1.1")
        self.event(0, "wrong-ip.example")
        self.event(-15, "stale.example")
        r = self.report()
        self.assertEqual(r["total"], 0)
        self.assertIsNone(r["selected"])
        self.assertEqual(r["details"], [])
        self.assertEqual(r["summary"]["matches"], 0)
        self.metric(r["summary"]["unmatched"], 2, 16, 8)

    def test_public_ip_normalization_follows_browser_receiver(self):
        self.delta(-3, "v6", 300, 3, ip="2606:4700:4700:0:0:0:0:1111")
        self.event(-3, ip="2606:4700:4700::1111")
        self.delta(0, "v4", 40, 1, ip="::ffff:8.8.8.8")
        self.event(0)
        self.metric(self.report()["summary"]["assigned"], 2, 340, 4)

    def test_ranking_search_pagination_and_full_selected_details(self):
        for i in range(123):
            port = 5000 + i
            self.delta(0, str(i), i + 1, 1, port=port)
            self.event(0, "origin%03d.example" % i, port=port)
        r = self.report()
        self.assertEqual((r["total"], r["filtered"]), (123, 123))
        self.assertEqual(len(r["rows"]), 60)
        self.assertTrue(r["hasMore"])
        self.assertEqual(r["selected"]["name"], "origin122.example")
        second = self.report(offset=60)
        third = self.report(offset=120)
        self.assertEqual(len(third["rows"]), 3)
        self.assertFalse(third["hasMore"])
        combined = r["rows"] + second["rows"] + third["rows"]
        self.assertEqual(len({x["key"] for x in combined}), 123)
        self.assertEqual([x["rx"] for x in combined], list(range(123, 0, -1)))
        selected = self.report(select=combined[17]["key"])
        self.assertEqual(selected["selected"]["key"], combined[17]["key"])
        self.assertEqual(selected["details"][0]["name"], HOST)
        self.assertEqual(self.report(search="ORIGIN010")["filtered"], 1)
        self.assertEqual(self.report(search="' OR 1=1--")["filtered"], 0)
        self.assertEqual(self.report(search="%")["filtered"], 0)
        self.assertEqual(
            self.report(sort="name", desc=False)["rows"][0]["name"], "origin000.example"
        )
        d = self.report(group="destination")
        self.assertEqual(d["detailTotal"], 123)
        self.assertEqual(len(d["details"]), 60)
        self.assertTrue(d["detailHasMore"])
        last = self.report(
            group="destination", select=d["selected"]["key"], detailOffset=120
        )
        self.assertEqual(len(last["details"]), 3)
        self.assertFalse(last["detailHasMore"])
        self.assertEqual(last["details"][-1]["name"], "origin000.example")

    def test_live_selection_follows_rank_across_pages_in_both_directions(self):
        self.delta(-3, "anchor", 1, 0)
        self.event(-3)
        for i in range(traffic.PAGE + 1):
            port = 5000 + i
            self.delta(0, str(i), 10, 0, port=port)
            self.event(0, f"site{i}.example", f"cdn{i}.example", port=port)
        self.delta(3, "anchor", 20, 0)
        self.event(3)
        for group, peer in (("source", HOST), ("destination", SITE)):
            with self.subTest(group=group):
                self.now = CLOCK - 3
                key = self.report(group=group)["selected"]["key"]
                self.now += 3
                lower = self.report(group=group, select=key)
                self.assertEqual(lower["offset"], traffic.PAGE)
                self.assertEqual(lower["selected"], lower["rows"][1])
                self.assertEqual(lower["selected"]["key"], key)
                self.assertEqual(lower["details"][0]["name"], peer)
                self.now += 3
                higher = self.report(group=group, select=key, offset=lower["offset"])
                self.assertEqual(higher["offset"], 0)
                self.assertEqual(higher["selected"], higher["rows"][0])
                self.assertEqual(higher["selected"]["key"], key)
                self.metric(higher["details"][0], 1, 21, 0)

    def test_missing_selection_never_inspects_a_different_site(self):
        self.delta(-3, "old", 5, 0)
        self.event(-3)
        self.delta(0, "new", 10, 0, app=CHROME)
        self.event(0, "news.example", app=CHROME)
        for query in ({"span": 2}, {"search": "news"}, {"browser": CHROME}):
            with self.subTest(query=query):
                r = self.report(select="site:" + SITE, detailOffset=60, **query)
                self.assertEqual(r["rows"][0]["name"], "news.example")
                self.assertIsNone(r["selected"])
                self.assertEqual(r["details"], [])
                self.assertEqual(r["detailOffset"], 0)
                self.assertNotIn(SITE, json.dumps(r))

    def test_shrinking_interval_clamps_site_and_peer_pages(self):
        for i in range(2 * traffic.PAGE + 1):
            at = -3 if i < traffic.PAGE else 0
            self.delta(at, str(i), 1, 0, port=5000 + i)
            self.event(at, f"site{i}.example", port=5000 + i)
        last = 2 * traffic.PAGE
        for elapsed, expected in ((0, last), (1, traffic.PAGE), (4, 0)):
            self.now = CLOCK + elapsed
            sites = self.report(span=3, offset=last)
            peers = self.report(span=3, group="destination", select="destination:" + HOST,
                                detailOffset=last)
            self.assertEqual(sites["offset"], expected)
            self.assertEqual(peers["detailOffset"], expected)
            self.assertEqual(len(sites["rows"]), 1 if expected else 0)
            self.assertEqual(sites["rows"], peers["details"])

    def test_each_ranking_selects_its_actual_leader(self):
        # One receiving site, another sending site, two small sockets,
        # and a low-volume source with repeated responses and distinct hosts.
        self.delta(-9, "a", 130, 0)
        self.event(-9, "read.example")
        self.delta(-6, "b", 0, 100)
        self.event(-6, "write.example")
        self.delta(-3, "c", 8, 2)
        self.event(-3, "parallel.example")
        self.delta(-3, "d", 2, 8, port=8443)
        self.event(-3, "parallel.example", port=8443)
        self.delta(0, "e", 10, 1)
        for label in ("a", "b", "c"):
            self.event(0, "many.example", label + ".example")
        for sort, first in (
            ("traffic", "read.example"),
            ("rx", "read.example"),
            ("tx", "write.example"),
            ("connections", "parallel.example"),
            ("matches", "many.example"),
            ("last", "many.example"),
            ("peers", "many.example"),
        ):
            with self.subTest(sort=sort):
                r = self.report(sort=sort)
                self.assertEqual(r["rows"][0]["name"], first)
                self.assertEqual(r["selected"]["name"], first)
                self.metric(r["summary"]["public"], 5, 150, 111)
                self.assertEqual(self.report(sort=sort, desc=False)["rows"][-1]["name"], first)

    def test_validate_user_inputs(self):
        for params in (
            {"browser": "Unknown"},
            {"browser": "google chrome"},
            {"browser": None},
            {"browser": []},
            {"group": "random"},
            {"sort": "not-a-key"},
            {"desc": 1},
            {"span": -1},
            {"span": False},
            {"span": 60, "start": CLOCK - 5, "end": CLOCK},
            {"start": CLOCK},
            {"start": CLOCK - 5, "end": CLOCK + 1},
            {"start": CLOCK, "end": CLOCK - 1},
            {"offset": -1},
            {"detailOffset": False},
            {"offset": 1.5},
            {"search": {}},
            {"select": []},
        ):
            with self.subTest(params=params), self.assertRaises(ValueError):
                self.report(**params)

    def test_disabled_companion_and_retention_remove_rankings(self):
        self.delta(0, "s", 20, 5)
        self.event(0)
        self.e.browser.enabled = False
        disabled = self.report()
        self.assertEqual(disabled["total"], 0)
        self.metric(disabled["summary"]["public"], 0, 0, 0)
        self.assertNotIn(SITE, json.dumps(disabled))
        self.e.browser.enabled = True
        self.e.retention = 3600
        self.now += 3601
        self.assertEqual(self.report()["total"], 0)

    def test_engine_entry_pause_and_clear_use_only_local_history(self):
        self.now -= 3
        self.e.ingest(sample(self.now, [process(APP)], [flow(APP)]))
        self.now += 3
        self.e.ingest(sample(self.now, [process(APP)], [flow(APP, delta=25)]))
        self.event(0)
        self.db.commit()
        query = {"action": "siteTraffic"}
        r = self.e.handle(query)
        self.metric(r["rows"][0], 1, 300, 25)
        self.assertTrue(r["link"]["enabled"])
        self.assertEqual(r["asOf"], self.now)
        self.e.handle({"action": "pause"})
        paused = self.e.handle(query)
        self.assertFalse(paused["live"])
        self.assertEqual(paused["rows"], r["rows"])
        self.e.handle({"action": "clear"})
        self.assertEqual(self.e.handle(query)["rows"], [])


if __name__ == "__main__":
    unittest.main()
