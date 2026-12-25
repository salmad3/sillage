"""Judge where a delay comes from, with made-up answer times."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scope"))
import verdict
from verdict import Track

FINE, SLOW, LOST = (30.0,) * 24, (180.0,) * 24, (30.0, None, 30.0, 30.0) * 6


def end(name, ticks=FINE, usual=31.0, limit=71.0):
    return Track("company", name, name, ticks, usual, limit)


def router(ticks=(7.0,) * 12):
    return Track("router", "", "Your router", ticks, None, verdict.ROUTER_LIMIT)


def provider(ticks=(14.0,) * 12):
    return Track("provider", "maple", "Maple Cable", ticks, None, verdict.PROVIDER_LIMIT)


class UsualTests(unittest.TestCase):
    def test_usual_comes_from_enough_earlier_connections(self):
        times = [30.0] * 60 + [31.0] * 31 + [60.0] * 9
        self.assertEqual(verdict.usual(times), (30.0, 70.0))
        self.assertEqual(verdict.usual([30.0] * (verdict.ENOUGH - 1)), (None, None))
        # A company far away, or one whose times vary, gets more room.
        self.assertEqual(verdict.usual([200.0] * 40), (200.0, 350.0))
        self.assertEqual(verdict.usual([30.0] * 60 + [150.0] * 40), (30.0, 170.0))

    def test_without_a_past_only_a_change_during_the_check_counts(self):
        steady, jumpy = end("a", (300.0,) * 24, None, None), end("b", (30.0, 30.0, 390.0) * 8, None, None)
        self.assertEqual((verdict.state(steady), verdict.state(jumpy)), ("fine", "slow"))
        self.assertEqual(verdict.state(end("c", (600.0,) * 24, None, None)), "slow")  # Slow for anyone.


class StateTests(unittest.TestCase):
    def test_each_state(self):
        for ticks, expected in (
                (FINE, "fine"), (SLOW, "slow"), ((None,) * 24, "mute"), (LOST, "slow"),
                ((30.0,) * 22 + (None,) * 2, "fine"),  # A few lost messages are ordinary.
                ((30.0,) * 21 + (None,) * 3, "slow"), ((30.0,) * 19 + (200.0,) * 5, "fine"),
                ((30.0,) * 18 + (200.0,) * 6, "slow"), ((), "mute")):
            self.assertEqual(verdict.state(end("x", ticks)), expected, ticks)


class JudgeTests(unittest.TestCase):
    def judge(self, *ends, first=None, second=None, chosen=None, busy=None, tunnel=False, moving=True):
        tracks = [*(t for t in (first, second) if t), *ends]
        return verdict.judge(tracks, chosen, busy, tunnel, moving)

    def place(self, *ends, **q):
        return self.judge(*ends, **q)["place"]

    def test_nothing_is_slow(self):
        ends = [end(n) for n in "abcd"]
        self.assertEqual(self.place(*ends, first=router(), second=provider()), "clear")
        self.assertEqual(self.place(*ends, first=router(), chosen="a"), "beyond")

    def test_a_router_that_answers_late_slows_nothing_by_itself(self):
        found = self.judge(end("a"), end("b"), end("c"), first=router((90.0, None) * 6), second=provider((300.0,) * 12))
        self.assertEqual((found["place"], found["states"][:2]), ("clear", ["fine", "fine"]))

    def test_everything_is_slow(self):
        ends = [end(n, SLOW) for n in "abc"] + [end("d")]
        late = router((150.0,) * 12)
        self.assertEqual(self.place(*ends, first=router(), second=provider((170.0,) * 12)), "provider")
        self.assertEqual(self.place(*ends, first=late, second=provider((160.0,) * 12)), "home")
        self.assertEqual(self.place(*ends, second=provider()), "either")
        self.assertEqual(self.place(*ends, first=router((None,) * 12)), "either")
        self.assertEqual(self.place(*ends, first=late, tunnel=True), "either")
        self.assertEqual(self.place(*ends, first=late, busy=dict(app="Rook Sync")), "app")
        self.assertEqual(self.place(*ends, first=router(), busy=dict(app="Rook Sync"), chosen="a"), "app")

    def test_the_provider_is_named_only_when_its_own_router_is_late(self):
        ends = [end(n, SLOW) for n in "abc"]
        for second in (provider(), provider((None,) * 12), provider((14.0, None) * 6), None):
            found = self.judge(*ends, first=router(), second=second)
            self.assertEqual((found["place"], found["states"][0]), ("past", "fine"))

    def test_lost_answers_do_not_blame_the_router(self):
        ends = [end(n, SLOW) for n in "abc"]
        patchy = router((3.0, 3.0, 3.0, None) * 3)  # Many routers answer only some test messages.
        self.assertEqual(self.place(*ends, first=patchy, second=provider()), "either")
        self.assertEqual(self.place(*ends, first=router((150.0, 150.0, 150.0, None) * 3)), "home")

    def test_a_small_delay_does_not_explain_a_large_one(self):
        ends = [end(n, (400.0,) * 24) for n in "abc"]
        found = self.judge(*ends, first=router((45.0,) * 12), second=provider((90.0,) * 12))
        self.assertEqual((found["place"], found["states"][:2]), ("past", ["fine", "fine"]))
        self.assertEqual(self.place(*ends, first=router((45.0,) * 12), second=provider((390.0,) * 12)), "provider")

    def test_half_of_the_companies(self):
        ends = [end(n, SLOW) for n in "abc"] + [end(n) for n in "def"]
        for first, chosen, expected in ((router(), None, "unsure"), (router(), "a", "unsure"), (router((150.0,) * 12), None, "home")):
            self.assertEqual(self.place(*ends, first=first, chosen=chosen), expected)

    def test_one_company_is_slow(self):
        ends = [end("a", SLOW), end("b"), end("c"), end("d")]
        for chosen, expected in (("a", "them"), ("b", "beyond"), (None, "some")):
            found = self.judge(*ends, first=router(), second=provider(), chosen=chosen)
            self.assertEqual((found["place"], found["slow"]), (expected, ["a"]))
        self.assertEqual(self.place(*ends, chosen="a", busy=dict(app="Rook Sync")), "them")

    def test_too_little_to_compare_with(self):
        self.assertEqual(self.place(end("a", SLOW), end("b"), chosen="a"), "unsure")
        self.assertEqual(self.place(end("a", SLOW), chosen="a"), "unsure")
        self.assertEqual(self.place(end("a", SLOW), end("b", SLOW), chosen="a", first=router()), "unsure")
        self.assertEqual(self.place(end("a", SLOW)), "unsure")

    def test_a_company_that_never_answers(self):
        silent = end("a", (None,) * 24)
        self.assertEqual(self.place(silent, end("b"), end("c"), chosen="a"), "unseen")
        self.assertEqual(self.place(silent, end("b"), end("c")), "clear")
        self.assertEqual(self.place(silent, end("b", SLOW), end("c", SLOW), end("d", SLOW), first=router(), chosen="a"), "past")

    def test_nobody_answers(self):
        silent = [end(n, (None,) * 24) for n in "abc"]
        self.assertEqual(self.place(*silent, first=router()), "blocked")
        found = self.judge(*silent, first=router(), moving=False)
        self.assertEqual((found["place"], found["states"]), ("offline", ["fine", "mute", "mute", "mute"]))
        self.assertEqual(self.place(*silent, moving=False), "offline")


class BusyTests(unittest.TestCase):
    def flows(self, *rows):
        return [dict(app=app, scope="Internet", down=down, up=up) for app, down, up in rows]

    def test_an_app_that_takes_most_of_the_connection(self):
        peak = dict(down=20e6, up=2e6)
        samples = [self.flows(("Rook Sync", 1e5, 1.5e6), ("Loam", 4e5, 2e4)), self.flows(("Rook Sync", 1e5, 1.3e6))]
        self.assertEqual(verdict.busy(samples, peak), dict(app="Rook Sync", way="up", rate=1400000, share=0.7))
        self.assertIsNone(verdict.busy(samples, dict(down=None, up=None))["share"])  # The record is too short to compare.
        self.assertEqual(verdict.busy([self.flows(("Loam", 15e6, 0))], peak)["way"], "down")

    def test_ordinary_traffic_is_not_busy(self):
        peak = dict(down=20e6, up=2e6)
        for rows in ((("Loam", 3e6, 1e5),), (("Loam", 6e6, 0), ("Rook", 5e6, 0), ("Atlas", 5e6, 0)), ()):
            self.assertIsNone(verdict.busy([self.flows(*rows)], peak), rows)
        self.assertIsNone(verdict.busy([], peak))
        self.assertIsNone(verdict.busy([self.flows(("Loam", 9e5, 1e5))], dict(down=1e6, up=1.2e5)))  # A quiet week has a low peak.
        local = [dict(app="Backup", scope="Local", down=0, up=9e6)]
        self.assertIsNone(verdict.busy([local], peak))


if __name__ == "__main__":
    unittest.main()
