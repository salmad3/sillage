"""Decision support and integration checks on fictitious metadata."""

import sys
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

BASE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BASE / "tests"), str(BASE), str(BASE / "scope")]
import casefile
from test_engine import CLOCK, engine, replay_engine


class Assessment(unittest.TestCase):
    def result(self, kind="spread", neighbors=(), **kwargs):
        w = dict(
            coverage=59.8,
            tx=502493,
            rx=3422222,
            active=31,
            publicTx=374733,
            endValid=True,
        )
        w.update(kwargs)
        return casefile.assess(
            dict(
                note=dict(kind=kind, t=CLOCK),
                related=[
                    dict(kind=name, t=CLOCK + offset) for name, offset in neighbors
                ],
                asOf=CLOCK + 60,
                truncated=False,
                during=w,
                before=dict(coverage=60),
                after=dict(coverage=60, active=17, tx=200000, end=CLOCK + 60),
            )
        )

    def test_reassurance_requires_evidence(self):
        self.assertEqual(self.result()["title"], "Lower concern if expected")
        for changes in [
            dict(rx=0),
            dict(tx=2**20 + 1),
            dict(endValid=False),
            dict(coverage=51),
            dict(tx=140000),
            dict(active=15),
        ]:
            self.assertEqual(self.result(**changes)["level"], "review")
        self.assertEqual(self.result(neighbors=[("listen", 60)])["level"], "review")
        self.assertEqual(self.result(neighbors=[("upload", -88)])["level"], "review")

    def test_pairs_use_the_actual_two_timestamps(self):
        self.assertEqual(
            self.result("ram", [("burst", -600), ("listen", 600)])["level"], "review"
        )
        self.assertEqual(
            self.result("ram", [("burst", -300), ("listen", 300)])["level"], "urgent"
        )
        self.assertEqual(self.result("spread", [("burst", 50)])["level"], "urgent")
        self.assertEqual(self.result("first", [("burst", 50)])["level"], "review")

    def test_resources_local_upload_and_network_rules(self):
        self.assertEqual(self.result("first")["level"], "info")
        for name in ("ram", "cpu"):
            self.assertEqual(self.result(name)["title"], "Performance concern")
        for name in ("listen", "upload", "burst"):
            self.assertEqual(self.result(name)["level"], "review")
        self.assertIn("local transfer", self.result("upload", publicTx=0)["title"])
        self.assertNotIn(
            "local transfer", self.result("upload", publicTx=0, tx=0)["title"]
        )

    def test_case_bound_to_id_timestamp_app_and_retention(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(engine, "now", return_value=CLOCK),
        ):
            e = replay_engine(folder)
            try:
                with e.db:
                    e.alert(
                        CLOCK - 5,
                        "spread",
                        "Browser",
                        "Many IPs",
                        "Original observation",
                    )
                    e.alert(CLOCK, "burst", "Browser", "Spike", "Original observation")
                    e.alert(CLOCK, "listen", "Browser Helper", "Other app", "Unrelated")
                query = dict(
                    action="eventDetail", note=1, id=300, time=CLOCK - 5, app="Browser"
                )
                case = e.handle(query)
                self.assertEqual(case["note"]["id"], 1)
                self.assertEqual(case["assessment"]["level"], "urgent")
                self.assertIsNone(case["browser"])
                self.assertEqual([r["id"] for r in case["related"]], [2])
                self.assertEqual(e.val("SELECT SUM(reviewed) FROM notes"), 0)
                for opts in [
                    dict(time=CLOCK),
                    dict(app="Another app"),
                    dict(note=True),
                ]:
                    with self.assertRaises(ValueError):
                        e.handle(dict(query, **opts))
            finally:
                e.stop()
