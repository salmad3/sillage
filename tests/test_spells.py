"""Find spells in made-up answers. Every round is one message to each stop."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scope"))
import spells
from spells import Answer, Round


def round_(t, ms=(30, 28, 31), router=4.0, isp=12.0, received=0, app=None):
    return Round(t, router, isp, tuple(Answer(value, 30.0, 70.0) for value in ms), received, app)


FINE, SLOW, DOWN = {}, dict(ms=(180, 190, 170), isp=160.0), dict(ms=(None,) * 3, isp=None)


def play(*parts, pace=10):
    """Return every spell in a series of (count, round) parts, and the state at the end."""
    line, found, t = spells.START, [], 1000
    for count, kwargs in parts:
        for _ in range(count):
            line, ended = spells.step(line, round_(t, **kwargs))
            found += [spells.describe(*ended)] if ended else []
            t += pace
    return found, line


class LookTests(unittest.TestCase):
    def test_one_round(self):
        for kwargs, expected in ((FINE, "fine"), (SLOW, "slow"), (DOWN, "down"), (dict(ms=(30, 30, None)), "fine"),
                                 (dict(ms=(30, 300, None)), "slow"), (dict(ms=(None, None, 30)), "slow"), (dict(ms=(30, None)), "fine"),
                                 (dict(DOWN, received=90_000), None)):
            self.assertEqual(spells.look(round_(0, **kwargs)), expected, kwargs)

    def test_without_a_past_only_a_long_time_is_slow(self):
        answers = tuple(Answer(ms, None, None) for ms in (250, 260, 270))
        self.assertEqual(spells.look(Round(0, 4, 12, answers, 0, None)), "fine")
        self.assertEqual(spells.look(Round(0, 4, 12, tuple(a._replace(ms=400) for a in answers), 0, None)), "slow")


class StepTests(unittest.TestCase):
    def test_an_outage_has_a_beginning_and_an_end(self):
        (spell,), line = play((20, FINE), (6, DOWN), (5, FINE))
        self.assertEqual((spell.kind, spell.start, spell.end, spell.place, spell.isp), ("down", 1200, 1260, "beyond", "silent"))
        self.assertEqual((spell.ms, spell.usual, spell.lost, line.kind), (None, 30.0, 1.0, "fine"))

    def test_two_bad_rounds_are_nothing(self):
        for bad in (SLOW, DOWN):
            self.assertEqual(play((20, FINE), (2, bad), (20, FINE), (2, bad), (9, FINE))[0], [])

    def test_a_spell_survives_a_good_moment(self):
        (spell,), _ = play((12, FINE), (4, SLOW), (2, FINE), (4, SLOW), (5, FINE))
        self.assertEqual((spell.start, spell.end, spell.kind), (1120, 1220, "slow"))
        self.assertEqual((spell.ms, spell.usual, spell.isp), (180, 30.0, "late"))

    def test_slow_can_turn_into_down_and_back(self):
        found, line = play((12, FINE), (5, SLOW), (5, DOWN), (4, SLOW), (5, FINE))
        self.assertEqual([(s.kind, s.start, s.end) for s in found],
                         [("slow", 1120, 1170), ("down", 1170, 1220), ("slow", 1220, 1260)])
        self.assertEqual(line.kind, "fine")

    def test_scattered_losses_add_up(self):
        lossy = [(1, dict(ms=(30, None, 30))), (1, dict(ms=(None, 30, 30)))]
        (spell,), _ = play((12, FINE), *lossy * 8, (12, FINE))
        self.assertEqual((spell.kind, spell.place), ("slow", "beyond"))
        self.assertAlmostEqual(spell.lost, 0.33, delta=0.1)
        rare = [(1, dict(ms=(30, None, 30))), (4, FINE)]
        self.assertEqual(play((12, FINE), *rare * 8)[0], [])

    def test_one_company_in_trouble_is_no_spell(self):
        dead = dict(ms=(None, 30, 30))
        self.assertEqual(play((12, FINE), (40, dead))[0], [])
        self.assertEqual(play((12, FINE), (40, dead))[1].kind, "fine")
        # It does not keep a spell from ending either.
        self.assertEqual([s.end - s.start for s in play((12, FINE), (6, SLOW), (8, dead))[0]], [60])

    def test_heavy_loss_is_one_spell(self):
        found, _ = play((12, FINE), *[(1, SLOW), (1, DOWN), (1, FINE), (1, DOWN)] * 6, (5, FINE))
        self.assertEqual([(s.kind, s.end - s.start) for s in found], [("slow", 240)])

    def test_losses_after_an_outage_do_not_prolong_it(self):
        light = [(1, dict(ms=(30, None, 30))), (1, FINE), (1, dict(ms=(30, 30, None))), (2, FINE)]
        found, line = play((12, FINE), (6, DOWN), *light * 30)
        self.assertEqual(([(s.kind, s.end - s.start) for s in found], line.kind), ([("down", 60)], "fine"))

    def test_data_that_arrives_ends_a_spell(self):
        for bad in (DOWN, SLOW):
            (spell,), line = play((12, FINE), (6, bad), (4, dict(DOWN, received=90_000)))
            self.assertEqual((spell.end - spell.start, line), (60, spells.START))

    def test_silence_while_apps_receive_data_is_no_outage(self):
        found, line = play((12, FINE), (9, dict(DOWN, received=50_000)))
        self.assertEqual((found, line.kind), ([], "fine"))


class PlaceTests(unittest.TestCase):
    def place(self, **kwargs):
        (spell,), _ = play((12, FINE), (6, kwargs), (5, FINE))
        return spell.place, spell.isp

    def test_the_router_decides_about_an_outage(self):
        self.assertEqual(self.place(**DOWN), ("beyond", "silent"))
        self.assertEqual(self.place(**dict(DOWN, isp=12.0)), ("beyond", "fine"))
        self.assertEqual(self.place(**dict(DOWN, isp=False)), ("beyond", None))
        self.assertEqual(self.place(**dict(DOWN, router=None)), ("home", "silent"))
        self.assertEqual(self.place(**dict(DOWN, router=False)), ("either", "silent"))

    def test_a_slow_spell(self):
        self.assertEqual(self.place(**SLOW), ("beyond", "late"))
        self.assertEqual(self.place(**dict(SLOW, isp=12.0)), ("beyond", "fine"))
        self.assertEqual(self.place(**dict(SLOW, router=150.0)), ("home", "late"))
        self.assertEqual(self.place(**dict(SLOW, router=False)), ("either", "late"))
        self.assertEqual(self.place(**dict(SLOW, app="Rook Sync")), ("app", "late"))

    def test_weak_wifi_loses_messages_to_the_router_too(self):
        lossy = dict(ms=(None, None, 30), router=None)
        (spell,), _ = play((12, FINE), *[(2, lossy), (1, dict(ms=(None, None, 30)))] * 4, (5, FINE))
        self.assertEqual((spell.kind, spell.place), ("slow", "home"))

    def test_an_unsteady_home_network_is_no_long_outage(self):
        found, _ = play((12, FINE), *[(3, dict(DOWN, router=None)), (4, FINE)] * 8)
        self.assertEqual({(s.kind, s.place, s.end - s.start) for s in found}, {("down", "home", 30)})
        self.assertEqual(len(found), 8)

    def test_an_app_behind_scattered_losses(self):
        lossy = [(1, dict(ms=ms, app="Rook Sync")) for ms in ((30, None, 30), (None, 30, 30), (30, 30, None))]
        (spell,), _ = play((12, FINE), *lossy * 8, (6, FINE))
        self.assertEqual((spell.kind, spell.place, spell.app), ("slow", "app", "Rook Sync"))

    def test_an_app_has_to_be_there_for_most_of_the_spell(self):
        (spell,), _ = play((12, FINE), (3, dict(SLOW, app="Rook Sync")), (6, SLOW), (5, FINE))
        self.assertEqual((spell.place, spell.app), ("beyond", None))

    def test_a_long_spell_keeps_its_beginning(self):
        (spell,), _ = play((12, FINE), (spells.MOST + 50, DOWN), (5, FINE))
        self.assertEqual((spell.start, spell.end - spell.start), (1120, (spells.MOST + 50) * 10))


if __name__ == "__main__":
    unittest.main()
