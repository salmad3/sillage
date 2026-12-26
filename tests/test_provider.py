"""Keep and read back the record of the internet connection."""
import datetime
from pathlib import Path
import sqlite3
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scope"))
import habits
import provider
from companies import Network
from spells import Spell

MAPLE, OTHER = Network("maple", "Maple Cable"), Network("birch", "Birch Mobile")
WEEK, DAY = 604800, 86400
NOON = int(datetime.datetime(2026, 11, 20, 12).timestamp())


def at(days, hour, minute=0):
    return int((datetime.datetime(2026, 11, 20, hour, minute) - datetime.timedelta(days=days)).timestamp())


def spell(start, seconds, kind="down", place="beyond", isp="silent", app=None):
    return Spell(start, start + seconds, kind, place, app, isp, None if kind == "down" else 180.0, 30.0, 1.0 if kind == "down" else 0.1)


class RecordTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(provider.SCHEMA)

    def spells(self):
        return self.db.execute("SELECT first,last,kind FROM net_spells ORDER BY first").fetchall()

    def test_a_spell_in_progress_grows(self):
        provider.save_spell(self.db, spell(NOON, 60), MAPLE)
        provider.save_spell(self.db, spell(NOON, 300), MAPLE)
        self.assertEqual(self.spells(), [(NOON, NOON + 300, "down")])

    def test_a_short_slow_spell_does_not_count(self):
        provider.save_spell(self.db, spell(NOON, 70, "slow"), MAPLE)
        provider.save_spell(self.db, spell(NOON, 40, "slow"), MAPLE)
        provider.save_spell(self.db, spell(NOON + 500, 15, "down"), None)
        self.assertEqual(self.spells(), [(NOON + 500, NOON + 515, "down")])

    def test_the_report_is_about_one_provider(self):
        provider.save_stretch(self.db, NOON - DAY, NOON - DAY + 7200, MAPLE)
        provider.save_stretch(self.db, NOON - DAY + 7260, NOON - DAY + 9000, MAPLE)
        provider.save_stretch(self.db, NOON - 3600, NOON - 1800, OTHER)
        for found, isp in ((spell(NOON - DAY + 60, 600), MAPLE), (spell(NOON - DAY + 3000, 120, "slow", isp="late"), MAPLE),
                           (spell(NOON - DAY + 5000, 90, place="home"), MAPLE), (spell(NOON - 3000, 30), OTHER)):
            provider.save_spell(self.db, found, isp)
        found = provider.report(self.db, NOON, 14, None)
        self.assertEqual((found["provider"], [row["key"] for row in found["providers"]]), ("maple", ["maple", "birch"]))
        self.assertEqual(found["stretches"], [[NOON - DAY, NOON - DAY + 9000]])
        # The two marks join on the chart, but the minute between them was unobserved.
        self.assertEqual(found["totals"], dict(watched=7200 + 1740, down=dict(count=1, seconds=600), slow=dict(count=1, seconds=120), unclear=dict(down=dict(count=0, seconds=0), slow=dict(count=0, seconds=0))))
        self.assertEqual(found["providers"][0]["watched"], found["totals"]["watched"])
        self.assertEqual([row["place"] for row in found["spells"]], ["beyond", "beyond", "home"])
        self.assertEqual((len(found["edges"]), found["since"]), (15, NOON - DAY))
        self.assertTrue(found["edges"][-2] <= NOON < found["edges"][-1])
        self.assertEqual(provider.report(self.db, NOON, 14, "birch")["totals"]["down"], dict(count=1, seconds=30))
        self.assertEqual(provider.report(self.db, NOON, 14, "birch")["since"], NOON - 3600)
        self.assertEqual(provider.report(self.db, NOON, 14, "gone")["provider"], "maple")
        with self.assertRaisesRegex(ValueError, "Unknown time range"):
            provider.report(self.db, NOON, 5, None)

    def test_only_the_days_shown_count(self):
        provider.save_stretch(self.db, NOON - 60 * DAY, NOON, MAPLE)
        edge = habits.midnight(habits.day_of(NOON) - 13)
        provider.save_spell(self.db, spell(edge - 600, 1000), MAPLE)
        provider.save_spell(self.db, spell(NOON - 900, 300, place="either"), MAPLE)
        found = provider.report(self.db, NOON, 14, None)
        self.assertEqual((found["totals"]["watched"], found["totals"]["down"]), (NOON - edge, dict(count=1, seconds=400)))
        self.assertEqual((found["totals"]["unclear"]["down"], found["spells"][0]["first"]), (dict(count=1, seconds=300), edge - 600))

    def test_provider_selection_counts_only_observed_time_in_the_requested_days(self):
        edge = habits.midnight(habits.day_of(NOON) - 13)
        provider.save_stretch(self.db, edge - 60 * DAY, edge + 60, MAPLE)
        provider.save_stretch(self.db, NOON - 1800, NOON, OTHER)
        found = provider.report(self.db, NOON, 14, None)
        self.assertEqual(found["provider"], OTHER.key)
        self.assertEqual([p["watched"] for p in found["providers"]], [1800, 60])

    def test_display_joins_cannot_turn_isolated_observations_into_coverage(self):
        for n in range(10):
            t = NOON - n * 120
            provider.save_stretch(self.db, t, t, MAPLE)
        self.assertEqual(provider.report(self.db, NOON, 14, None)["totals"]["watched"], 0)

    def test_an_empty_record(self):
        found = provider.report(self.db, NOON, 90, None)
        self.assertEqual((found["provider"], found["providers"], found["spells"], found["since"], found["gathered"]), (None, [], [], None, None))

    def test_old_rows_go_and_a_short_history_keeps_nothing(self):
        for start in (NOON - 100 * DAY, NOON - 80 * DAY):
            provider.save_stretch(self.db, start, start + 60, MAPLE)
            provider.save_spell(self.db, spell(start, 60), MAPLE)
        provider.prune(self.db, NOON, WEEK)
        self.assertEqual(self.spells(), [(NOON - 80 * DAY, NOON - 80 * DAY + 60, "down")])
        provider.prune(self.db, NOON, DAY)
        self.assertEqual([self.db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0] for table in provider.TABLES], [0, 0])
        self.assertFalse(habits.kept(DAY))


class GatheredTests(unittest.TestCase):
    whole = [(at(day, 0), at(day, 23, 59)) for day in range(1, 9)]

    def test_trouble_in_the_evening(self):
        trouble = [(at(day, 20, 10), at(day, 21, 30)) for day in (1, 3, 4, 6)] + [(at(5, 9), at(5, 9, 20))]
        found = provider.gathered(trouble, self.whole)
        self.assertTrue(found["start"] in (18, 19, 20) and found["end"] == (found["start"] + 4) % 24 and found["share"] > 0.9, found)

    def test_chance_is_not_a_pattern(self):
        for trouble in ([(at(day, 20), at(day, 21)) for day in (1, 2)], [(at(day, 3 * day), at(day, 3 * day + 1)) for day in range(1, 8)], []):
            self.assertIsNone(provider.gathered(trouble, self.whole))
        # The computer was only on in the evening, so nothing else could be found.
        evenings = [(at(day, 19), at(day, 23)) for day in range(1, 9)]
        self.assertIsNone(provider.gathered([(at(day, 20), at(day, 21)) for day in range(1, 6)], evenings))

    def test_around_midnight(self):
        trouble = [(at(day, 23), at(day - 1, 1)) for day in (2, 4, 6, 8)]
        found = provider.gathered(trouble, self.whole)
        self.assertIn((found["start"], found["end"]), ((21, 1), (22, 2), (23, 3)))


if __name__ == "__main__":
    unittest.main()
