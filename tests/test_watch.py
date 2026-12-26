"""Watch made-up networks for hours in a moment. Nothing leaves this computer."""
from pathlib import Path
import sys
import threading
import time
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_check import Network_, TARGETS, lookup
import companies
import provider
import watch

QUIET = dict(down=20e6, up=2e6)


class Clock:
    """A clock that jumps when the recorder waits. The script changes the network as time passes."""

    def __init__(self, until, script):
        self.t, self.until, self.script, self.waits = 1_800_000_000.0, until, script, []

    def time(self):
        return self.t

    def wait(self, stop, seconds):
        self.waits.append(seconds)
        begin = self.t
        self.t += seconds
        for at, act in self.script:
            if begin <= 1_800_000_000 + at < self.t:
                act()
        if self.t - 1_800_000_000 >= self.until:
            stop.set()
        return stop.is_set()


class Stop(threading.Event):
    clock = None

    def wait(self, timeout=None):
        return self.clock.wait(self, timeout)


class WatchTests(unittest.TestCase):
    def play(self, minutes, *script, sample=lambda: None, ends=TARGETS, **ms):
        """Run the recorder for some minutes and return what it saved."""
        self.net, saved = Network_(**ms), []
        clock = self.clock = Clock(minutes * 60, [(at * 60, lambda act=act: act(self.net)) for at, act in script])
        stop = Stop()
        stop.clock = clock
        found = self.watch = watch.Watch(lambda: self.net, sample, lambda: (ends, QUIET),
                                         lambda stop, name, *values: saved.append((name, *values)))
        found._stop = stop
        threads = types.SimpleNamespace(**{name: getattr(threading, name) for name in ("Event", "Lock", "Thread")})
        times = types.SimpleNamespace(time=clock.time)
        real = patch.object(watch.pathmap, "Survey", self.survey)
        with real, patch.object(watch, "time", times), patch.object(watch, "threading", threads), patch.object(companies, "lookup", lookup):
            found._run(stop, 0)
        self.stretches, self.spells = {}, {}
        for name, *values in saved:
            if name == "stretch":
                self.stretches[values[0]] = values[1]
            else:
                self.spells[values[0].start] = values[0]
            self.isp = values[-1]
        return [(s.kind, s.place, round((s.start - 1_800_000_000) / 60), round((s.end - s.start) / 60)) for s in self.spells.values()]

    def survey(self, platform):
        """Trace at once, so the clock does not run ahead of a background thread."""
        real = self.real_survey(platform)
        def start(targets, at):
            turn = real_start(targets, at)
            while real.job()["running"]:
                time.sleep(0.001)
            return turn
        real_start, real.start = real.start, start
        return real

    def setUp(self):
        self.real_survey = watch.pathmap.Survey

    def test_a_calm_day(self):
        self.assertEqual(self.play(60), [])
        self.assertEqual((len(self.stretches), self.isp.name), (1, "Maple Cable"))
        (first, last), = self.stretches.items()
        self.assertGreater(last - first, 59 * 60)
        # Messages stay rare: one round every half minute.
        self.assertLess(len(self.clock.waits), 60 * 2 + 15)
        rounds = sum(ttl == watch.check.FAR for _, ttl in self.net.asked) / watch.ANCHORS
        self.assertLess(rounds, 60 * 2 + 15)

    def down(self, net):
        net.ms = dict(router=3, provider=0, Shop=0, News=0, Mail=0, Files=0)

    def up(self, net):
        net.ms = dict(router=3, provider=9)

    def test_an_outage(self):
        (found,) = self.play(60, (20, self.down), (31, self.up))
        self.assertEqual(found[:2], ("down", "beyond"))
        self.assertAlmostEqual(found[2], 20, delta=1)
        self.assertAlmostEqual(found[3], 11, delta=1)
        self.assertEqual(next(iter(self.spells.values())).isp, "silent")

    def test_windows_failure_to_send_a_probe_leaves_a_gap(self):
        from platforms.windows import route
        with patch.object(route, "_api") as api, patch.object(route.c, "get_last_error", create=True, return_value=8):
            api.return_value.IcmpSendEcho.return_value = 0
            api.return_value.Icmp6SendEcho2.return_value = 0
            found = self.play(30, (10, lambda net: setattr(net, "Line", route.Line)))
            self.assertTrue(api.return_value.IcmpSendEcho.called)
            self.assertEqual(found, [])
            self.assertEqual(self.watch.status()["phase"], "unseen")

    def test_a_slow_evening(self):
        def slow(net):
            net.ms = dict(router=4, provider=170, Shop=190, News=200, Mail=210, Files=190)
        (found,) = self.play(120, (30, slow), (75, self.up))
        self.assertEqual(found[:2], ("slow", "beyond"))
        self.assertAlmostEqual(found[3], 45, delta=2)

    def test_the_router_restarts(self):
        def gone(net):
            net.ms = dict.fromkeys(("router", "provider", "Shop", "News", "Mail", "Files"), 0)
        (found,) = self.play(40, (15, gone), (18, self.up))
        self.assertEqual(found[:2], ("down", "home"))

    def test_an_app_that_fills_the_connection(self):
        flows = [dict(app="Rook Sync", remote="11.6.0.1", scope="Internet", down=1e4, up=1.9e6, drx=10, rtt=0)]
        def slow(net):
            net.ms = dict(router=4, provider=170, Shop=190, News=200, Mail=210, Files=190)
        found = self.play(40, (10, slow), sample=lambda: dict(ts=self.clock.t, elapsed=3, flows=flows))
        self.assertEqual([row[:2] for row in found], [("slow", "app")])

    def test_silence_is_no_outage_while_apps_receive(self):
        flows = [dict(app="Loam", remote="11.6.0.1", scope="Internet", down=1e5, up=1e3, drx=300_000, rtt=0)]
        said = []
        with patch.object(watch.Watch, "_say", autospec=True, side_effect=lambda *a, real=watch.Watch._say, **k: (said.append((a[2], k.get("kind"))), real(*a, **k))):
            self.assertEqual(self.play(60, (10, self.down), sample=lambda: dict(ts=self.clock.t, elapsed=3, flows=flows)), [])
        self.assertNotIn(("watching", "down"), said)
        self.assertEqual(self.watch.status()["phase"], "unseen")

    def test_sleep_ends_a_stretch(self):
        def sleep(net):
            self.clock.t += 7200
        self.assertEqual(self.play(300, (30, sleep)), [])
        self.assertEqual(len(self.stretches), 2)
        self.assertIn(watch.SETTLE, self.clock.waits)

    def test_offline_is_not_the_provider(self):
        def off(net):
            net.here = None
            self.down(net)
        def on(net):
            net.here = "10.0.0.5"
            self.up(net)
        self.assertEqual(self.play(60, (20, off), (40, on)), [])
        self.assertEqual(len(self.stretches), 2)

    def test_an_outage_that_continues_after_sleep(self):
        def sleep(net):
            self.clock.t += 7200
            self.down(net)
        found = self.play(180, (30, sleep), (170, self.up))
        self.assertEqual([row[:2] for row in found], [("down", "beyond")])

    def test_data_that_arrives_during_an_outage_clears_the_page(self):
        flows = [dict(app="Loam", remote="11.6.0.1", scope="Internet", down=1e5, up=1e3, drx=300_000, rtt=0)]
        begin = 1_800_000_000 + 12 * 60
        said = []
        with patch.object(watch.Watch, "_say", autospec=True, side_effect=lambda *a, real=watch.Watch._say, **k: (said.append((a[2], k.get("kind"))), real(*a, **k))):
            (found,) = self.play(13, (10, self.down), sample=lambda: dict(ts=self.clock.t, elapsed=3, flows=flows if self.clock.t > begin else []))
        self.assertEqual(found, ("down", "beyond", 10, 2))
        last = max(index for index, row in enumerate(said) if row == ("watching", "down"))
        self.assertEqual(said[last + 1], ("watching", "fine"))

    def test_an_outage_on_waking_is_held_until_the_network_is_known(self):
        def sleep(net):
            self.clock.t += 7200
            self.down(net)
        self.assertEqual(self.play(180, (30, sleep)), [])
        self.assertEqual(self.watch.status(), dict(phase="confirming"))

    def test_another_network_with_the_same_addresses(self):
        def move(net):
            net.here = None
        def arrive(net):
            net.here = "10.0.0.5"
            net.answer = lambda target, ttl, old=net.answer: old(target, ttl) if ttl != 2 else watch.tracer.Reply("11.6.0.9", 9, False)
        self.play(60, (20, move), (22, arrive))
        self.assertEqual(self.isp.name, "Files")

    def test_a_provider_change_without_losing_the_local_address(self):
        def change(net):
            net.answer = lambda target, ttl, old=net.answer: old(target, ttl) if ttl != 2 else watch.tracer.Reply("11.6.0.9", 9, False)
            net.ms.update(Shop=190, News=200, Mail=210)
        (found,) = self.play(40, (20, change))
        self.assertEqual(found[:2], ("slow", "beyond"))
        self.assertEqual((self.isp.name, len(self.stretches)), ("Files", 2))
        self.assertLess(max(self.stretches.values()) - max(self.stretches), 20 * 60)

    def test_a_different_router_ends_the_previous_stretch(self):
        def move(net):
            net.answer = lambda target, ttl, old=net.answer: old(target, ttl) if ttl != 1 else watch.tracer.Reply("192.168.2.1", 3, False)
        self.assertEqual(self.play(40, (20, move)), [])
        self.assertEqual((self.watch._plan.router, len(self.stretches)), ("192.168.2.1", 2))

    def test_a_local_probe_error_is_not_an_outage(self):
        def broken(net):
            net.broken = True
        self.assertEqual(self.play(30, (10, broken)), [])
        self.assertLessEqual(max(self.stretches.values()), 1_800_000_000 + 10 * 60)
        self.assertEqual(self.watch.status()["phase"], "unseen")

    def test_a_cafe_with_the_same_addresses_is_not_your_provider(self):
        def move(net):
            net.here = None
        def arrive(net):  # A sign-in page holds everything back. Later another provider answers.
            net.here = "10.0.0.5"
            self.down(net)
        def signed_in(net):
            net.ms = dict(router=3, provider=9)
            net.answer = lambda target, ttl, old=net.answer: old(target, ttl) if ttl != 2 else watch.tracer.Reply("11.6.0.9", 9, False)
        self.assertEqual(self.play(60, (20, move), (22, arrive), (40, signed_in)), [])

    def test_no_recent_traffic(self):
        self.play(5, ends=TARGETS[:1])
        self.assertEqual(self.watch.status(), dict(phase="waiting"))

    def test_a_vpn_is_left_alone(self):
        def hide(net):
            net.hidden = True
        self.assertEqual(self.play(60, (15, hide)), [])
        self.assertEqual(self.watch.status()["phase"], "tunnel")
        (first, last), = self.stretches.items()
        self.assertLess(last - first, 27 * 60)

    def test_a_new_tunnel_is_neither_probed_nor_counted_as_an_outage(self):
        def hide(net):
            self.down(net)
            net.hidden = True
            net.asked.clear()
        self.assertEqual(self.play(30, (12, hide)), [])
        self.assertEqual((self.net.asked, self.watch.status()["phase"]), ([], "tunnel"))

    def test_a_split_tunnel_holds_the_whole_round(self):
        def hide(net):
            net.tunnelled = lambda address: address == TARGETS[1].address
            net.asked.clear()
        self.assertEqual(self.play(30, (12, hide)), [])
        self.assertEqual((self.net.asked, self.watch.status()["phase"]), ([], "tunnel"))

    def test_a_split_tunnel_on_waking_prevents_even_the_cached_probes(self):
        def sleep(net):
            self.clock.t += 7200
            net.tunnelled = lambda address: address == TARGETS[1].address
            net.asked.clear()
        self.assertEqual(self.play(180, (30, sleep)), [])
        self.assertEqual((self.net.asked, self.watch.status()["phase"]), ([], "tunnel"))

    def test_stopping_while_confirming_cannot_restore_a_forgotten_plan(self):
        def sleep(net):
            self.clock.t += 7200
            net.asked.clear()
            def answer(target, ttl, original=net.answer):
                self.watch.stop()
                self.watch.forget()
                return original(target, ttl)
            net.answer = answer
        self.assertEqual(self.play(180, (30, sleep)), [])
        self.assertEqual((len(self.net.asked), self.watch._plan, self.watch.status()["phase"]), (1, None, "off"))

    def test_stopping_while_choosing_prevents_the_trace(self):
        net = Network_()
        def choose():
            recorder.stop()
            return TARGETS, QUIET
        recorder = watch.Watch(lambda: net, lambda: None, choose, lambda *args: self.fail("saved after stopping"))
        recorder._stop.clear()
        with patch.object(companies, "lookup", lookup):
            recorder._session(net, recorder._stop)
        self.assertEqual((net.asked, recorder._plan, recorder.status()["phase"]), ([], None, "off"))

    def test_a_network_that_ignores_test_messages(self):
        self.play(20, Shop=0, News=0, Mail=0, Files=0)
        self.assertEqual((self.watch.status()["phase"], self.stretches), ("unseen", {}))

    def test_the_provider_gets_a_second_chance(self):
        def show(net):
            net.ms = dict(router=3, provider=9)
        self.play(10, (0.02, show), provider=0)
        self.assertEqual(self.isp.name, "Maple Cable")

    def test_a_trace_that_hangs_does_not_hold_up_the_rest(self):
        survey = self.survey
        def hang(platform):
            real = survey(platform)
            start = real.start
            def begin(*args):
                start(*args)
                real.job = lambda: dict(running=True)
            real.start = begin
            return real
        with patch.object(self, "survey", hang):
            self.play(8)
        self.assertEqual(self.watch.status()["phase"], "watching")
        self.assertAlmostEqual(min(self.stretches) - 1_800_000_000, watch.PATIENCE, delta=2)

    def test_a_company_that_stops_answering_is_replaced(self):
        def quiet(net):
            net.ms = dict(net.ms, Shop=0)
        self.assertEqual(self.play(90, (20, quiet)), [])
        self.assertNotIn("name:shop", [end.key for end in self.watch._plan.ends])

    def test_only_one_runs_and_stopping_ends_it(self):
        net, saved = Network_(), []
        found = watch.Watch(lambda: net, lambda: None, lambda: (TARGETS, QUIET), lambda *row: saved.append(row))
        with patch.object(watch, "BRISK", 0.01), patch.object(companies, "lookup", lookup):
            before = threading.active_count()
            found.start(0)
            found.start(0)
            end = time.time() + 10
            while not saved and time.time() < end:
                time.sleep(0.01)
            self.assertEqual(found.status()["phase"], "watching")
            found.stop()
            self.assertEqual(found.status(), dict(phase="off"))
            while threading.active_count() > before and time.time() < end:
                time.sleep(0.01)
            self.assertEqual(threading.active_count(), before)


if __name__ == "__main__":
    unittest.main()
