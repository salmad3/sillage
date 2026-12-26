"""Exercise both investigation actions through the offline desktop engine."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, engine, flow, process, replay_engine, sample
from test_tabtraffic import CHROME, response

SCHEMA = "sillage.investigation/v1"
SITE = "studio.example"
HOST = "assets.example"


class Investigations(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.now = CLOCK - 120
        clock = patch.object(engine, "now", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.e = replay_engine(folder.name)
        self.addCleanup(self.e.stop)
        self.e.browser.enabled = True
        for t in range(self.now, CLOCK + 1, 3):
            self.e.browser.pending.append((t - 1, "8.8.8.8", 443, HOST, "site", SITE, CHROME))
            self.poll(t)

    def poll(self, t):
        self.now = t
        self.e.ingest(sample(t, [process(CHROME, started=CLOCK - 121)], [flow(CHROME)]))

    def graph(self, span=420, **options):
        return self.e.handle(dict(action="siteTraffic", browser=CHROME, span=span, **options))

    def detail(self, graph, t=CLOCK - 3):
        result = self.e.handle(dict(action="spikeDetail", id=7, revision=graph["revision"], t=t))
        self.assertEqual((result["schema"], result["kind"]), (SCHEMA, "spike"))
        self.assertEqual((result["revision"], result["t"]), (graph["revision"], t))
        return result

    def test_late_evidence_can_update_precision_but_not_prior_socket_attribution(self):
        original = self.graph()
        first = self.detail(original)
        self.assertEqual(first["measured"]["state"], "empty")
        # A competing destination arrives one poll late on this same socket.
        self.e.browser.pending.append((CLOCK - 1, "8.8.8.8", 443, "cdn.example", "site", SITE, CHROME))
        self.e.browser.requests.append(dict(response(t=CLOCK - 3), app=CHROME))
        self.poll(CLOCK + 3)
        refreshed = self.detail(self.graph())
        self.assertIsNone(refreshed["comparison"]["leader"])
        self.assertEqual(refreshed["point"]["unresolved"]["rx"], 300)
        retained = self.detail(original)
        self.assertEqual(retained["point"], first["point"])
        self.assertEqual(retained["comparison"]["leader"], HOST)
        self.assertEqual(retained["measured"]["rx"], 100)
        self.assertEqual((retained["asOf"], retained["measuredAsOf"]), (CLOCK, CLOCK + 3))
        self.assertEqual(retained["anchor"], dict(browser=CHROME, group="source", key="site:" + SITE,
                                                 t=CLOCK - 3, start=CLOCK - 420, end=CLOCK, step=3))
        json.dumps(retained, allow_nan=False)

    def test_response_mutation_cannot_change_another_read(self):
        graph = self.graph()
        writes = self.e.db.total_changes
        graph["selected"]["key"] = "site:elsewhere.example"
        graph["timeline"]["points"][-2]["peers"][0]["rx"] = -10
        detail = self.detail(graph)
        self.assertEqual(detail["anchor"]["key"], "site:" + SITE)
        self.assertEqual(detail["point"]["peers"][0]["rx"], 300)
        detail["point"]["peers"].clear()
        self.assertEqual(self.detail(graph)["point"]["peers"][0]["name"], HOST)
        self.assertEqual(self.e.db.total_changes, writes)

    def test_sharing_a_pin_keeps_one_snapshot_and_masks_measured_tabs(self):
        self.e.browser.requests.append(dict(response(t=CLOCK - 3), app=CHROME))
        self.poll(CLOCK + 3)
        graph = self.graph()
        first, other = self.detail(graph), self.detail(graph, CLOCK - 6)
        self.assertNotEqual(first["shareId"], other["shareId"])
        case = self.e.agents.cases[first["shareId"]]
        summary = case.read("sillage_case", {}, False)
        self.assertEqual(summary["measured"]["rx"], 100)
        self.assertEqual(summary["sections"]["measured"], 1)
        data = [case.read("sillage_evidence", dict(section=s), False) for s in summary["sections"]]
        text = json.dumps([summary, data, case.read("sillage_compare", {}, False)])
        measured = case.read("sillage_evidence", dict(section="measured"), False)["rows"][0]
        self.assertRegex(measured["tab"], "^tab-[0-9a-f]{16}$")
        self.assertNotIn("profile", measured)
        for value in (SITE, HOST, CHROME, response()["tab"], response()["profile"], "8.8.8.8", first["shareId"]):
            self.assertNotIn(value, text)

    def test_case_totals_distinguish_measured_tabs_from_rows_on_screen(self):
        for i in range(1, 14):
            self.e.browser.requests.append(dict(response(i, t=CLOCK - 3, tab=f"{i:024x}"), app=CHROME))
        self.poll(CLOCK + 3)
        report = self.detail(self.graph())
        case = self.e.agents.cases[report["shareId"]]
        summary = case.read("sillage_case", {}, False)
        self.assertEqual(summary["sections"]["measured"], 12)
        self.assertEqual(summary["measured"]["rx"], 1300)
        self.assertEqual(summary["measured"]["total"], 13)
        self.assertTrue(summary["measured"]["tabsTruncated"])
        self.assertEqual(summary["measured"]["state"], "observed")
        self.assertEqual(summary["other"], {k: report["point"]["other"][k] for k in ("rx", "tx", "newConnections")})

    def test_only_two_displayable_graphs_are_retained(self):
        first, second = self.graph(), self.graph(group="destination")
        self.assertNotEqual(first["revision"], second["revision"])
        self.assertNotIn("revision", self.graph(group="measured"))
        self.assertNotIn("revision", self.graph(select="site:missing.example"))
        self.assertEqual(self.detail(first)["comparison"]["leader"], HOST)
        third = self.graph()
        with self.assertRaises(ValueError):
            self.detail(first)
        self.assertEqual(self.detail(second)["comparison"]["leader"], SITE)
        self.assertEqual(self.detail(third)["comparison"]["leader"], HOST)

    def test_repeated_skipped_live_refreshes_preserve_the_displayed_chart(self):
        displayed = self.graph()
        first = self.graph(displayed=displayed["revision"])
        for _ in range(4):
            latest = self.graph(displayed=displayed["revision"])
        self.assertEqual(self.detail(displayed)["comparison"]["leader"], HOST)
        self.assertTrue(self.detail(latest)["measured"]["settling"])
        with self.assertRaises(ValueError):
            self.detail(first)

    def test_precision_delivery_window_includes_the_eighth_second(self):
        graph = self.graph()
        self.now += 8
        self.assertTrue(self.detail(graph, CLOCK)["measured"]["settling"])
        self.now += 1
        self.assertFalse(self.detail(graph, CLOCK)["measured"]["settling"])

    def test_only_an_exact_pin_and_revision_are_accepted(self):
        graph = self.graph()
        pin = dict(action="spikeDetail", revision=graph["revision"], t=CLOCK)
        for change in (dict(t=True), dict(t=float(CLOCK)), dict(t=str(CLOCK)), dict(t=CLOCK - 1),
                       dict(t=CLOCK + 3), dict(revision=[]), dict(revision="unseen"), dict(focus="path"),
                       dict(point=graph["timeline"]["points"][-1]), dict(start=CLOCK), dict(browser="")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.e.handle(dict(pin, **change))
        for key in ("revision", "t"):
            with self.assertRaises(ValueError):
                self.e.handle({k: v for k, v in pin.items() if k != key})

    def test_explicit_track_drives_comparison_and_unambiguous_links(self):
        graph = self.graph()
        for metric in ("rx", "tx", "newConnections"):
            result = self.e.handle(dict(action="spikeDetail", revision=graph["revision"],
                                        t=CLOCK, focus=metric))
            self.assertEqual(result["comparison"]["metric"], metric)
            leaders = [f for f in result["findings"] if f["kind"] == "leader"]
            self.assertEqual({f["metric"] for f in leaders}, {"rx", "tx"})
            for f in leaders:
                self.assertEqual(result["point"][f["section"]][f["index"]]["name"], HOST)

    def test_rollback_expires_a_future_revision_even_after_clock_recovery(self):
        graph = self.graph()
        self.now -= 1
        with self.assertRaises(ValueError):
            self.detail(graph)
        self.now += 1
        with self.assertRaises(ValueError):
            self.detail(graph)
        self.assertEqual(self.detail(self.graph())["comparison"]["leader"], HOST)

    def test_session_and_policy_changes_invalidate_revisions(self):
        for action in (dict(action="retention", seconds=3600), dict(action="retention", seconds=86400),
                       dict(action="pause"), dict(action="clear")):
            with self.subTest(action=action):
                graph = self.graph()
                self.e.handle(action)
                with self.assertRaises(ValueError):
                    self.detail(graph)
                if action["action"] == "pause":
                    paused = self.graph()
                    self.assertEqual(self.detail(paused)["comparison"]["leader"], HOST)
                    self.e.handle(dict(action="resume"))
                    with self.assertRaises(ValueError):
                        self.detail(paused)

    def test_disabling_site_inspector_erases_existing_revisions(self):
        graph = self.graph()
        self.e.handle(dict(action="braveLink", enabled=False))
        # Re-enable replay reads without registering a native receiver.
        self.e.browser.enabled = True
        with self.assertRaises(ValueError):
            self.detail(graph)

    def test_rolling_expiration_removes_whole_bins_and_preserves_the_original_anchor(self):
        graph = self.graph(span=900)
        anchor = self.detail(graph, CLOCK - 6)["anchor"]
        self.now += self.e.retention - 8
        for t in (CLOCK - 18, CLOCK - 12):
            with self.assertRaises(ValueError):
                self.detail(graph, t)
        self.assertEqual(self.detail(graph, CLOCK - 6)["anchor"], anchor)
        # Between scheduled cleanups the same cutoff applies at read time.
        self.now += 4
        with self.assertRaises(ValueError):
            self.detail(graph, CLOCK - 6)

    def test_precision_never_reads_an_expired_completion_between_cleanups(self):
        self.e.browser.requests.append(dict(response(t=CLOCK - 5), app=CHROME))
        self.poll(CLOCK + 3)
        graph = self.graph()
        self.now = CLOCK + self.e.retention - 8
        self.assertEqual(self.detail(graph)["measured"]["rx"], 100)
        self.now += 4
        # The response has aged out, even though its socket poll is retained.
        detail = self.detail(graph)
        self.assertEqual(detail["start"], CLOCK - 4)
        self.assertFalse(detail["comparison"]["complete"])
        self.assertEqual(detail["measured"]["state"], "empty")
        # At the next second even the browser observation behind the
        # attribution has expired. A saved poll alone cannot name a host.
        self.now += 1
        with self.assertRaises(ValueError):
            self.detail(graph)

    def test_event_detail_links_resolve_in_the_same_retained_report(self):
        with self.e.db:
            self.e.alert(CLOCK, "burst", CHROME, "Upload", "Original observation")
            self.e.alert(CLOCK, "spread", CHROME, "Many destinations", "Same app")
        note = self.e.val("SELECT id FROM notes WHERE kind='burst'")
        query = dict(action="eventDetail", id=8, note=note, app=CHROME, time=CLOCK)
        report = self.e.handle(query)
        json.dumps(report, allow_nan=False)
        self.assertEqual((report["schema"], report["kind"], report["asOf"]), (SCHEMA, "alert", CLOCK))
        self.assertEqual(report["anchor"], dict(note=note, app=CHROME, t=CLOCK))
        self.assertEqual(report["assessment"]["level"], "urgent")
        links = {r["kind"]: r["index"] for r in report["findings"]}
        self.assertEqual(report["peers"][links["recipient"]]["tx"], 6000)
        self.assertEqual(report["processes"][links["process"]]["pid"], 17)
        self.assertEqual(report["browser"]["matches"][links["requests"]]["source"], SITE)
        self.assertEqual(report["related"][links["related"]]["kind"], "spread")
        self.assertNotEqual(self.e.handle(query)["revision"], report["revision"])
        self.assertEqual(self.e.val("SELECT SUM(reviewed) FROM notes"), 0)
        for change in (dict(note=True), dict(note=0), dict(note=2**63), dict(note=str(note)),
                       dict(note=None), dict(app="Other"), dict(time=CLOCK - 1), dict(time=float(CLOCK)),
                       dict(scope="All"), dict(start=CLOCK - 120)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.e.handle(dict(query, **change))
        self.e.handle(dict(action="clear"))
        with self.assertRaises(ValueError):
            self.e.handle(query)


if __name__ == "__main__":
    unittest.main()
