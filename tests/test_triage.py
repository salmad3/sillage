"""All triage fixtures use synthetic readings in temporary SQLite databases."""

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, engine, flow, sample, replay_engine


class TriageTest(unittest.TestCase):
    def setUp(self):
        self.now = CLOCK
        folder = tempfile.TemporaryDirectory(prefix="scope-triage-")
        self.addCleanup(folder.cleanup)
        clock = patch.object(engine, "now", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.e = replay_engine(folder.name)
        self.addCleanup(self.e.stop)

    def act(self, action="triage", **q):
        return self.e.handle(dict(action=action, **q))

    def note(self, app, kind, age=0, text="Observation"):
        with self.e.db:
            return self.e.db.execute(
                "INSERT INTO notes(t,kind,app,title,body,level) VALUES(?,?,?,?,?,?)",
                (self.now - age, kind, app, "Event", text, "Info"),
            ).lastrowid

    def test_exact_kind_combinations_and_sort(self):
        fixtures = {
            "urgent": [
                ["burst", "first", "spread"],
                ["listen", "burst"],
                ["spread", "burst", "upload"],
            ],
            "review": [
                ["burst", "first"],
                ["burst", "first", "upload"],
                ["burst", "upload"],
                ["upload", "spread", "listen", "first"],
                ["burst"],
                ["upload"],
                ["spread"],
                ["listen"],
                ["cpu", "ram"],
            ],
            "info": [["cpu"], ["ram"], ["first"], ["cpu", "first"]],
        }
        expected = {}
        for level, combinations in fixtures.items():
            for kinds in combinations:
                app = "-".join(kinds)
                expected[app] = level
                for kind in kinds:
                    self.note(app, kind, age=100 - len(expected))
        result = self.act()
        self.assertEqual(result["counts"], dict(urgent=3, review=9, info=4))
        self.assertEqual({g["app"]:g["level"] for g in result["groups"]}, expected)
        self.assertEqual(
            result["priorityByApp"],
            {a: l for a, l in expected.items() if l != "info"},
        )
        self.assertEqual(
            [g["level"] for g in result["groups"]],
            ["urgent"] * 3 + ["review"] * 9 + ["info"] * 4,
        )
        self.assertEqual(result["groups"][0]["app"], "spread-burst-upload")
        snapshot = self.act("snapshot")
        self.assertEqual(snapshot["triage"]["counts"], result["counts"])
        self.assertEqual(snapshot["triage"]["priorityByApp"], result["priorityByApp"])
        self.assertEqual(snapshot["triage"]["groups"], result["groups"][:5])
        self.assertTrue(snapshot["triage"]["hasMore"])
        self.assertEqual(snapshot["new"], result["noteCount"])
        json.dumps(snapshot, allow_nan=False)

    def test_strict_window_and_crossing_pair(self):
        self.note("Example", "cpu", 1100)
        public = self.note("Example", "burst", 600)
        listener = self.note("Example", "listen", 0)
        self.note("Elsewhere", "spread", 601)
        self.note("Elsewhere", "burst", 0)
        self.note("Other", "first", 0)
        r = self.act()
        self.assertEqual(r["counts"], dict(urgent=1, review=2, info=2))
        self.assertTrue(all(g["last"] - g["first"] <= 600 for g in r["groups"]))
        hot = r["groups"][0]
        self.assertEqual(hot["kinds"], ["burst", "listen"])
        self.assertEqual([n["id"] for n in hot["notes"]], [public, listener])
        self.assertEqual(
            hot["key"], self.act(app="Example", span=600)["groups"][0]["key"]
        )
        self.assertEqual(self.act(app="Example", span=599)["counts"]["urgent"], 0)
        self.assertEqual(self.act(app="example")["total"], 0)
        self.assertEqual(self.act()["noteCount"], 6)

    def test_filters_keep_evidence_and_level_counts(self):
        self.note("Éditeur", "burst", 780, "IP 1.2.3.4")
        self.note("Éditeur", "spread", 790)
        self.note("Éditeur", "listen", 0)
        self.note("Other", "first", 100)
        r = self.act(search="éDITeUr", level="review")
        self.assertEqual(r["total"], 2)
        self.assertEqual(r["noteCount"], 3)
        self.assertEqual(r["filteredTotal"], 1)
        self.assertEqual(r["counts"], dict(urgent=1, review=1, info=0))
        self.assertEqual(r["priorityByApp"], {"Éditeur": "urgent"})
        self.assertEqual(r["groups"][0]["level"], "review")
        self.assertFalse(r["hasMore"])
        self.assertEqual(
            self.act(search="ip 1.2")["groups"][0]["kinds"], ["spread", "burst"]
        )
        self.assertEqual(self.act(search="' OR 1=1 --")["total"], 0)
        self.assertEqual(self.act(search="%")["total"], 0)
        with self.assertRaises(ValueError):
            self.act(level="invalid")

    def test_pagination_and_retention(self):
        for i in range(44):
            self.note(str(i), "first", i)
        self.note("Stale", "burst", engine.WEEK + 1)
        self.note("Later", "spread", -1)
        self.note("Edge", "listen", engine.WEEK)
        first = self.act(span=engine.WEEK * 2)
        self.assertEqual(first["total"], 45)
        self.assertEqual(first["span"], engine.WEEK)
        self.assertEqual(len(first["groups"]), 40)
        self.assertTrue(first["hasMore"])
        last = self.act(offset=40)
        self.assertEqual(len(last["groups"]), 5)
        self.assertFalse(last["hasMore"])
        self.assertEqual(len({g["key"] for g in first["groups"] + last["groups"]}), 45)
        self.assertEqual(self.act(offset=100)["groups"], [])
        self.assertEqual(self.act("retention", seconds=3600)["triage"]["total"], 44)

    def test_priority_search_accepts_visible_labels(self):
        self.note("One", "burst")
        self.note("One", "listen")
        self.note("Two", "spread")
        self.note("Three", "cpu")
        for label, app in (
            ("CHECK NOW", "One"),
            ("Investigate", "Two"),
            ("for Context", "Three"),
        ):
            (group,) = self.act(search=label)["groups"]
            self.assertEqual(group["app"], app)

    def test_atomic_review_subset_newer_notes_undo_and_single_review(self):
        a = self.note("Example", "burst", 15)
        b = self.note("Example", "listen", 5)
        key = self.act()["groups"][0]["key"]
        c = self.note("Example", "cpu")
        self.assertEqual(self.act()["groups"][0]["key"], key)
        self.assertEqual(
            self.act("ackGroup", ids=[a, b, b, 10000], value=True), {"updated": 2}
        )
        self.assertEqual(self.act("ackGroup", ids=[a, b], value=True), {"updated": 0})
        self.assertEqual(self.act()["groups"][0]["notes"][0]["id"], c)
        self.assertEqual(self.act("history", view="signals", onlyNew=True)["total"], 1)
        self.assertEqual(self.act("history", view="signals")["total"], 3)
        self.assertEqual(self.act("ackGroup", ids=[a, b], value=False), {"updated": 2})
        self.assertEqual(self.act()["groups"][0]["level"], "urgent")
        self.assertTrue(self.act("review", note=b, value=True))
        self.assertEqual(self.act()["groups"][0]["level"], "review")
        self.assertEqual(self.act("clear")["triage"]["groups"], [])

    def test_invalid_input_and_rollback(self):
        a = self.note("Example", "burst")
        b = self.note("Example", "spread")
        stale = self.note("Old", "first", engine.WEEK + 1)
        for ids, value in [
            ([], True),
            ([a, -1], True),
            ([a, "x"], True),
            ([a, True], True),
            ([a], 1),
            ([2**63], True),
        ]:
            with self.assertRaises(ValueError):
                self.act("ackGroup", ids=ids, value=value)
        self.assertEqual(self.act("ackGroup", ids=[stale], value=True)["updated"], 0)
        self.e.db.execute(
            f"""CREATE TEMP TRIGGER reject BEFORE UPDATE ON notes WHEN OLD.id={b}
                BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END"""
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.act("ackGroup", ids=[a, b], value=True)
        self.assertEqual(self.act()["noteCount"], 2)

    def test_coverage_disabled_rules_and_baseline_reset(self):
        empty = self.act("snapshot")["triage"]
        self.assertEqual(empty["coverage"], 0)
        self.assertEqual(empty["enabled"], empty["ruleCount"])
        self.act("rules", rules={"ram": {"enabled": False}})
        for i in range(61):
            self.now = CLOCK + i * 3
            self.e.ingest(sample(self.now))
        r = self.act()
        self.assertEqual(r["coverage15m"], 183)
        self.assertEqual(r["detailCoverage15m"], 183)
        self.assertEqual(r["samples15m"], 61)
        self.assertEqual(r["enabled"], r["ruleCount"] - 1)
        self.assertEqual((r["baselineApps"], r["baselineReady"]), (1, 1))
        self.now += 3
        self.e.ingest(
            sample(self.now, flows=[], warnings=["Socket sample unavailable"])
        )
        r = self.act()
        self.assertEqual(r["coverage15m"], 186)
        self.assertEqual(r["detailCoverage15m"], 183)
        self.assertEqual(r["baselineApps"], 0)
        paused = self.act("pause")["triage"]
        self.assertFalse(paused["live"])
        self.assertEqual(paused["baselineReady"], 0)
        self.now += 901
        self.assertEqual(self.act()["coverage15m"], 0)
        self.assertEqual(self.act()["coverage"], 186)
        self.assertEqual(self.act("resume")["triage"]["baselineApps"], 0)

    def test_coverage_cache_retention_changes_and_clear(self):
        with self.e.db:
            self.e.db.executemany(
                "INSERT INTO readings VALUES(?,3,0,0,0,0,0)",
                [
                    (self.now - age,)
                    for age in (0, 4000, 10000, 100000, engine.WEEK - 2)
                ],
            )
        self.assertEqual(self.act()["coverage"], 15)
        self.now += 3
        self.assertEqual(self.act()["coverage"], 12)
        self.assertEqual(self.act("retention", seconds=3600)["triage"]["coverage"], 3)
        self.assertEqual(
            self.act("retention", seconds=engine.WEEK)["triage"]["coverage"], 3
        )
        self.assertEqual(self.act("clear")["triage"]["coverage"], 0)

    def test_real_rule_notes_keep_local_upload_separate(self):
        self.e.ingest(sample(self.now, flows=[]))
        for _ in range(3):
            self.now += 3
            flows = [flow(ip="127.0.0.1", delta=20 * 1024**2), flow(listen=True)]
            self.e.ingest(sample(self.now, flows=flows))
        group = self.act()["groups"][0]
        self.assertEqual(group["kinds"], ["listen", "upload"])
        self.assertEqual(group["level"], "review")

    def test_public_evidence_excludes_heavy_local_and_lan_transfers(self):
        local = 24 * 1024**2
        for second in range(0, 19, 3):
            self.now = CLOCK + second
            self.e.ingest(sample(self.now, flows=[
                flow(ip="127.0.0.1", delta=local),
                flow(ip="192.168.1.20", delta=local),
                flow(ip="8.8.8.8", delta=300 if second < 12 else 600),
            ]))
        q = dict(app="Example", start=CLOCK + 10, end=CLOCK + 18)
        whole = self.act("investigate", **q)
        self.assertEqual(whole["totals"]["tx"], 3 * (2 * local + 600))
        public = self.act("investigate", scope="Internet", **q)
        self.assertTrue(public["comparisonReady"])
        self.assertEqual(public["totals"]["tx"], 1800)
        self.assertEqual(public["previous"]["tx"], 900)
        self.assertEqual(public["totals"]["connections"], 1)
        self.assertEqual([p["tx"] for p in public["series"]], [600] * 3)
        self.assertEqual([d["remote"] for d in public["destinations"]], ["8.8.8.8"])
        self.assertEqual([f["scope"] for f in public["flows"]], ["Internet"])


if __name__ == "__main__":
    unittest.main()
