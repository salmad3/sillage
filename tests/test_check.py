"""Run the check against made-up networks. Nothing leaves this computer."""
from pathlib import Path
import sys
import threading
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scope"))
import check
import companies
import pathmap
from check import Check, End
from companies import Network
from tracer import Reply

NAMES = {"11.1.": "Maple Cable", "11.3.": "Shop", "11.4.": "News", "11.5.": "Mail", "11.6.": "Files"}
TARGETS = tuple(End("name:" + name.lower(), name, f"{start}0.1", 20.0, 60.0) for start, name in list(NAMES.items())[1:])


def lookup(address):
    return next((Network(name.lower(), name) for start, name in NAMES.items() if address.startswith(start)), companies.UNLISTED)


class Network_:
    """Answers for a router, a provider and any company, with a delay for each."""

    def __init__(self, **ms):
        self.ms = {"router": 3, "provider": 9, **ms}
        self.here, self.asked, self.broken, self.hidden, self.lock = "10.0.0.5", [], False, False, threading.Lock()

    def answer(self, target, ttl):
        with self.lock:
            self.asked.append((target, ttl))
        if ttl == 1:
            return self.ms["router"] and Reply("192.168.1.1", self.ms["router"], False)
        if ttl == 2:
            return self.ms["provider"] and Reply("11.1.0.1", self.ms["provider"], False)
        ms = self.ms.get(lookup(target).name, 20)
        return ms and Reply(target, ms, True)

    def Line(self, target):
        network = self

        class Line:
            def __enter__(self):
                if network.broken:
                    raise OSError("no network")
                return self

            def __exit__(self, *_):
                pass

            def exchange(self, ttls, wait):
                return {ttl: reply for ttl in ttls if (reply := network.answer(target, ttl))}
        return Line()

    def tunnelled(self, address):
        return self.hidden

    def origin(self):
        return self.here

    def network(self):
        return self.here


class CheckTests(unittest.TestCase):
    def setUp(self):
        for name, value in (("PACE", 0.004), ("ROUNDS", 12)):
            patcher = patch.object(check, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(companies, "lookup", lookup)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.flows = []

    def make(self, **ms):
        self.net = Network_(**ms)
        platform = lambda: self.net  # noqa: E731
        self.survey = pathmap.Survey(platform)
        return Check(platform, self.survey, lambda: dict(ts=time.time(), flows=self.flows))

    def done(self, found, chosen=None, peak=None):
        found.start(TARGETS, chosen, peak or dict(down=20e6, up=2e6), 100)
        end = time.time() + 10
        while found.report()["phase"] != "done":
            self.assertLess(time.time(), end, "The check did not end")
            time.sleep(0.01)
        return found.report()

    def test_a_quiet_network(self):
        result = self.done(self.make())
        self.assertEqual((result["place"], result["error"], result["at"]), ("clear", "", 100))
        self.assertEqual([(t["kind"], t["name"]) for t in result["tracks"]][:3],
                         [("router", "Your router"), ("provider", "Maple Cable"), ("company", "Shop")])
        self.assertEqual([len(t["ticks"]) for t in result["tracks"]], [12, 12, 24, 24, 24, 24])
        self.assertEqual({t["state"] for t in result["tracks"]}, {"fine"})
        # Nothing goes to the router itself. It is reached by messages that stop early.
        self.assertEqual({target for target, _ in self.net.asked}, {end.address for end in TARGETS})
        self.assertEqual(sum(ttl == check.FAR for _, ttl in self.net.asked), 24 * 4)

    def test_each_place(self):
        slow = dict(Shop=200, News=200, Mail=200, Files=200)
        for ms, chosen, place in ((slow, None, "past"), (dict(slow, provider=190), None, "provider"), (dict(slow, router=150, provider=160), None, "home"),
                                  (dict(slow, router=0), None, "either"), (dict(Shop=200), "name:shop", "them"),
                                  (dict(Shop=0), "name:shop", "unseen"), (dict(News=200), "name:shop", "beyond")):
            with self.subTest(place=place):
                self.assertEqual(self.done(self.make(**ms), chosen)["place"], place)

    def test_an_app_that_fills_the_connection(self):
        self.flows = [dict(app="Rook Sync", remote="11.6.0.1", scope="Internet", down=1e4, up=1.9e6, rtt=0)]
        result = self.done(self.make(Shop=200, News=200, Mail=200))
        self.assertEqual((result["place"], result["busy"]["app"], result["busy"]["way"]), ("app", "Rook Sync", "up"))

    def test_a_tunnel_hides_the_router_and_the_provider(self):
        found = self.make(Shop=200, News=200, Mail=200)
        self.net.hidden = True
        result = self.done(found)
        self.assertEqual((result["place"], result["tunnel"], {t["kind"] for t in result["tracks"]}), ("either", True, {"company"}))

    def test_real_connections_speak_for_a_silent_company(self):
        self.flows = [dict(app="Shop", remote="11.3.0.1", scope="Internet", down=900, up=10, rtt=210.0)]
        with patch.object(check, "OWN", 1):
            result = self.done(self.make(Shop=0), "name:shop")
        self.assertEqual((result["place"], [t["key"] for t in result["tracks"] if t["own"]]), ("them", ["name:shop"]))

    def test_the_provider_is_not_compared_with_itself(self):
        found = self.make()
        own = End("name:maple cable", "Maple Cable", "11.1.0.9", None, None)
        for targets, chosen, listed in ((TARGETS + (own,), None, False), (TARGETS + (own,), own.key, True), (TARGETS[:2] + (own,), None, True)):
            with self.subTest(chosen=chosen, targets=len(targets)):
                found.clear()
                found.start(targets, chosen, dict(down=1, up=1), 1)
                while found.report()["phase"] != "done":
                    time.sleep(0.01)
                self.assertEqual(any(t["kind"] == "company" and t["key"] == own.key for t in found.report()["tracks"]), listed)

    def test_no_network(self):
        found = self.make()
        self.net.broken = True
        result = self.done(found)
        self.assertIn("could not be sent", result["error"])
        self.assertIsNone(result["place"])

    def test_known_routes_are_used_again(self):
        found = self.make()
        self.done(found)
        self.net.asked.clear()
        self.done(found)
        self.assertEqual({ttl for _, ttl in self.net.asked}, {1, 2, check.FAR})

    def test_a_check_never_probes_an_old_address_for_the_same_company(self):
        found = self.make()
        old = "11.3.0.9"
        self.survey.start([(TARGETS[0].key, old)], 1)
        deadline = time.monotonic() + 5
        while self.survey.job()["running"] and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertIn(TARGETS[0].key, self.survey.routes())
        self.net.asked.clear()
        self.done(found)
        self.assertNotIn(old, {address for address, _ in self.net.asked})
        self.assertIn((TARGETS[0].address, 3), self.net.asked)

    def test_entering_a_tunnel_invalidates_the_cached_diagnostics(self):
        found = self.make()
        self.done(found)
        self.net.hidden = True
        result = self.done(found)
        self.assertTrue(result["tunnel"])
        self.assertEqual({row["kind"] for row in result["tracks"]}, {"company"})

    def test_stopping_ends_the_messages(self):
        found = self.make()
        with patch.object(check, "PACE", 0.2):
            found.start(TARGETS, None, dict(down=1, up=1), 1)
            found.start(TARGETS, "name:shop", dict(down=1, up=1), 2)  # Changes nothing while one runs.
            self.assertEqual((found.report()["chosen"], found.report()["at"]), (None, 1))
            time.sleep(0.5)
            self.assertEqual(found.report()["phase"], "answers")
            found.cancel()
            time.sleep(0.05)
            sent = len(self.net.asked)
            time.sleep(0.5)
        self.assertEqual((len(self.net.asked), found.report()["phase"], found.report()["tracks"]), (sent, "", []))

    def test_stopping_early_ends_the_tracing(self):
        for other in (False, True):
            with self.subTest(other=other):
                found, wait = self.make(), threading.Event()
                self.addCleanup(wait.set)
                answer = self.net.answer
                self.net.answer = lambda target, ttl: wait.wait(5) and answer(target, ttl)
                if other:  # A trace that the user started on the map goes on.
                    self.survey.start([(end.key, end.address) for end in TARGETS], 1)
                found.start(TARGETS, None, dict(down=1, up=1), 1)
                time.sleep(0.05)
                self.assertTrue(self.survey.job()["running"])
                found.cancel()
                self.assertEqual((found.report()["phase"], self.survey.job()["running"]), ("", other))

    def test_the_connection_drops(self):
        found = self.make()
        with patch.object(check, "PACE", 0.05):
            found.start(TARGETS, None, dict(down=1, up=1), 1)
            while found.report()["phase"] != "answers":
                time.sleep(0.01)
            self.net.here = None
            while found.report()["phase"] != "done":
                time.sleep(0.01)
        self.assertEqual((found.report()["place"], found.report()["error"]), ("gone", ""))
        self.net.broken = True
        found.clear()
        self.assertEqual(self.done(found)["place"], "gone")

    def test_the_network_changes_during_the_check(self):
        found = self.make()
        with patch.object(check, "PACE", 0.2):
            found.start(TARGETS, None, dict(down=1, up=1), 1)
            time.sleep(0.05)
            self.net.here = "10.9.0.1"
            for _ in range(2):
                self.assertEqual((found.report()["phase"], found.report()["error"]), ("done", "The network changed during the check."))

    def test_a_result_belongs_to_one_network(self):
        found = self.make()
        self.done(found)
        found.cancel()
        self.assertEqual(found.report()["phase"], "done")
        self.net.here = "10.9.0.1"
        self.assertEqual(found.report()["phase"], "")


class PeakTests(unittest.TestCase):
    def test_the_best_rate_needs_a_day_on_record(self):
        for first, expected in ((100_000, None), (10_000, 9e6)):
            rows = [dict(t=first, down=9e6, up=1e6), dict(t=101_000, down=1e6, up=1e5)]
            engine = types.SimpleNamespace(rows=lambda sql, args: [row for row in rows * 600 if row["t"] < args[0]])
            self.assertEqual(check.peak(engine, 102_000)["down"], expected)


class EndsTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(companies, "lookup", lookup)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.past = {"11.3.0.1": [30.0] * 25, "11.4.0.1": [50.0] * 3, "11.4.0.9": [40.0] * 30}

    def rows(self, sql, args=()):
        if "GROUP BY remote" in sql:
            return [dict(remote=address) for address in self.past]
        return [dict(rtt=ms) for address in args[1:] for ms in self.past.get(address, ())]

    def ends(self, chosen=None, names=("name:shop", "name:news")):
        rows = [dict(key=k, name=k[5:].title(), address={"name:shop": "11.3.0.1", "name:news": "11.4.0.1"}.get(k, "11.5.0.1")) for k in names]
        return check.ends(types.SimpleNamespace(rows=self.rows), 5000, dict(companies=rows), chosen)

    def test_usual_times_come_from_the_address_or_the_whole_company(self):
        self.assertEqual([(e.key, e.usual) for e in self.ends()], [("name:shop", 30.0), ("name:news", 40.0)])
        self.assertEqual([(e.key, e.usual, e.limit) for e in self.ends(names=("name:mail",))], [("name:mail", None, None)])

    def test_the_chosen_company_comes_first(self):
        self.assertEqual([e.key for e in self.ends("name:news")], ["name:news", "name:shop"])
        with self.assertRaises(ValueError):
            self.ends("name:files")
        with self.assertRaises(ValueError):
            self.ends(names=(companies.UNLISTED.key,))


if __name__ == "__main__":
    unittest.main()
