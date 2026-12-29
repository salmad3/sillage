"""The live map: who talks to whom, and what lies between."""

from pathlib import Path
import sys
import threading
import time
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import companies
import pathmap
from companies import Company, Network, UNLISTED
from tracer import Hop, Reply, Route

ISP, MID, SHOP, NEWS = (Network(f"as{64500 + i}", name) for i, name in enumerate(("Maple Cable", "Long Haul", "Corner Shop", "Daily News")))
# Public addresses that stand for made-up networks in these tests.
OWNERS = {"11.1.": ISP, "11.2.": MID, "11.3.": SHOP, "11.4.": NEWS}


def owner(address):
    return next((found for start, found in OWNERS.items() if address.startswith(start)), UNLISTED)


def key(network):
    return companies.company(*network).key


def route(*addresses, reached=True):
    return Route(tuple(Hop(a, None if a is None else 5.0 * i) for i, a in enumerate(addresses, 1)), reached)


def shape(stretches):
    return [(s["kind"], s["name"], s["hops"], s["silent"]) for s in stretches]


@patch.object(companies, "lookup", owner)
class StretchTests(unittest.TestCase):
    def read(self, found, to=SHOP, provider=ISP, tunnel=False):
        return pathmap.stretches(found, companies.company(*to), companies.company(*provider) if provider else None, tunnel)

    def test_a_route_reads_as_router_provider_networks_and_company(self):
        found = self.read(route("10.0.0.1", "11.1.0.1", "11.1.0.2", "11.2.0.1", "11.3.0.1", "11.3.0.2"))
        self.assertEqual(shape(found), [("router", "Your router", 1, 0), ("provider", "Maple Cable", 2, 0),
                                        ("network", "Long Haul", 1, 0), ("company", "Corner Shop", 2, 0)])
        self.assertEqual([s["ms"] for s in found], [5, 15, 20, 30])

    def test_a_silent_router_between_two_of_one_network_belongs_to_it(self):
        found = self.read(route("10.0.0.1", "11.1.0.1", None, "11.1.0.2", None, "11.3.0.1", None, "11.3.0.2"))
        self.assertEqual(shape(found), [("router", "Your router", 1, 0), ("provider", "Maple Cable", 3, 1),
                                        ("unknown", "No answer", 1, 1), ("company", "Corner Shop", 3, 1)])

    def test_unlisted_and_private_addresses_are_never_given_a_name(self):
        found = self.read(route("10.0.0.1", "10.9.0.1", "11.1.0.1", "11.9.0.1", "10.8.0.1", "11.3.0.1"))
        self.assertEqual(shape(found), [("router", "Your router", 1, 0), ("private", "Private addresses", 1, 0),
                                        ("provider", "Maple Cable", 1, 0), ("unknown", "Unlisted", 2, 0), ("company", "Corner Shop", 1, 0)])

    def test_the_company_stays_at_the_end_of_a_route_that_goes_silent(self):
        found = self.read(route("10.0.0.1", "11.1.0.1", reached=False))
        self.assertEqual(shape(found)[2:], [("unknown", "No answer", None, None), ("company", "Corner Shop", 0, 0)])
        self.assertIsNone(found[-1]["ms"])

    def test_silence_inside_the_company_leaves_no_gap(self):
        found = self.read(route("10.0.0.1", "11.1.0.1", "11.3.0.1", reached=False))
        self.assertEqual(shape(found)[2:], [("company", "Corner Shop", 1, 0)])

    def test_the_first_router_is_yours_even_with_a_public_address(self):
        found = self.read(route("11.1.0.9", "11.1.0.1", "11.3.0.1"))
        self.assertEqual([s["kind"] for s in found], ["router", "provider", "company"])
        found = self.read(route(None, "11.1.0.1", "11.3.0.1"))
        self.assertEqual(shape(found)[0], ("router", "Your router", 1, 1))

    def test_a_tunnel_hides_the_provider(self):
        found = self.read(route("10.8.0.1", "11.1.0.1", "11.3.0.1"), tunnel=True)
        self.assertEqual([s["kind"] for s in found], ["tunnel", "network", "company"])

    def test_a_route_with_no_answer_at_all(self):
        found = self.read(Route((), False))
        self.assertEqual([s["kind"] for s in found], ["unknown", "company"])

    def isp(self, *paths, tunnel=False):
        found = pathmap.provider([pathmap.Traced("11.3.0.1", route(*p, "11.3.0.1"), tunnel, 1) for p in paths])
        return found and found.name

    def test_the_provider_is_the_network_most_routes_enter_first(self):
        maple, long = ("10.0.0.1", "11.1.0.1"), ("10.0.0.1", "11.2.0.1")
        self.assertEqual(self.isp(maple, maple, ("10.0.0.1", None, "11.2.0.1")), "Maple Cable")
        self.assertEqual(self.isp(("192.168.1.1", "192.168.0.1", "11.1.0.1"), maple), "Maple Cable")  # A router behind a router
        # A route to the provider itself neither supports nor weakens the choice.
        own = pathmap.Traced("11.1.0.9", route("10.0.0.1", "11.1.0.1", "11.1.0.9"), False, 1)
        others = [pathmap.Traced("11.3.0.1", route(*maple, "11.3.0.1"), False, 1)] * 2
        self.assertEqual(pathmap.provider([own, own, own, *others]).name, "Maple Cable")

    def test_the_nearest_stops(self):
        def nearest(*path):
            routes = {str(n): pathmap.Traced(f"11.3.0.{n}", route(*path, f"11.3.0.{n}"), False, 1) for n in (1, 2)}
            router, isp, probes = pathmap.nearest(routes, ["1", "2", "gone"])
            return router, isp and isp.name, probes
        self.assertEqual(nearest("10.0.0.1", "11.1.0.1"), ("10.0.0.1", "Maple Cable", dict(router=("11.3.0.1", 1), isp=("11.3.0.1", 2))))
        # With IPv6 the router at home uses an address of the provider.
        self.assertEqual(nearest("11.1.0.9", "11.1.0.1")[2], dict(router=("11.3.0.1", 1), isp=("11.3.0.1", 2)))
        self.assertEqual(nearest("11.1.0.9", None, "11.2.0.1")[2], dict(router=("11.3.0.1", 1)))
        self.assertEqual(nearest(None, "11.1.0.1"), (None, "Maple Cable", dict(isp=("11.3.0.1", 2))))
        self.assertEqual(pathmap.nearest({}, ["1"]), (None, None, {}))

    def test_thin_evidence_names_no_provider(self):
        maple, long = ("10.0.0.1", "11.1.0.1"), ("10.0.0.1", "11.2.0.1")
        silent = ("10.0.0.1", None, "11.2.0.1")
        for paths in ((maple,), (maple, long), (maple, maple, long, long), (silent, silent), (maple, maple, silent, silent),
                      (("10.0.0.1",),) * 3):
            self.assertIsNone(self.isp(*paths), paths)
        # The provider can hide behind private or shared addresses of its own.
        for inside in ("10.9.0.1", "172.16.0.1", "100.64.0.1"):
            self.assertIsNone(self.isp(*[("192.168.1.1", inside, "11.2.0.1")] * 3), inside)
        self.assertIsNone(self.isp(maple, maple, tunnel=True))


class Lines:
    """Stands in for the network of one platform."""

    def __init__(self):
        self.origin_now, self.asked, self.gate, self.fails = "10.0.0.5", [], threading.Event(), False
        self.links = ("ethernet",)
        self.gate.set()

    def Line(self, target):
        self.asked.append(target)
        owner = self

        class Line:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def exchange(self, ttls, wait):
                owner.gate.wait(5)
                if owner.fails:
                    raise OSError("no network")
                answers = {1: Reply("10.0.0.1", 2, False), 2: Reply("11.1.0.1", 9, False), 3: Reply(target, 12, True)}
                return {t: answers[t] for t in ttls if t in answers}
        return Line()

    def tunnelled(self, address):
        return False

    def origin(self):
        return self.origin_now

    def network(self):
        return (self.origin_now, self.links) if self.origin_now else None


def settle(survey):
    end = time.time() + 5
    while survey.job()["running"] and time.time() < end:
        time.sleep(0.005)


@patch.object(companies, "lookup", owner)
class SurveyTests(unittest.TestCase):
    def setUp(self):
        self.lines = Lines()
        self.survey = pathmap.Survey(lambda: self.lines)

    def test_nothing_is_sent_until_asked(self):
        self.survey.routes()
        self.assertEqual(self.lines.asked, [])

    def test_routes_arrive_and_are_kept(self):
        self.survey.start([("shop", "11.3.0.1"), ("news", "11.4.0.1")], 100)
        settle(self.survey)
        self.assertEqual(self.survey.job(), dict(running=False, done=2, total=2, failed=0))
        found = self.survey.routes()
        self.assertEqual((found["shop"].address, found["shop"].route.reached, found["shop"].at), ("11.3.0.1", True, 100))

    def test_one_job_at_a_time(self):
        self.lines.gate.clear()
        self.survey.start([("shop", "11.3.0.1")], 1)
        self.survey.start([("news", "11.4.0.1")], 1)
        self.lines.gate.set()
        settle(self.survey)
        self.assertEqual(list(self.survey.routes()), ["shop"])

    def test_clearing_discards_a_job_in_progress(self):
        self.lines.gate.clear()
        self.survey.start([("shop", "11.3.0.1")], 1)
        self.survey.clear()
        self.lines.gate.set()
        time.sleep(0.05)
        self.assertEqual((self.survey.routes(), self.survey.job()["running"]), ({}, False))

    def test_cancelling_stops_the_queue_and_keeps_what_is_known(self):
        self.survey.start([("shop", "11.3.0.1")], 1)
        settle(self.survey)
        self.lines.gate.clear()
        self.survey.start([(f"news{i}", f"11.4.0.{i + 1}") for i in range(20)], 2)
        time.sleep(0.05)
        self.survey.cancel()
        self.lines.gate.set()
        time.sleep(0.05)
        self.assertEqual((list(self.survey.routes()), self.survey.job()["running"]), (["shop"], False))
        self.assertLessEqual(len(self.lines.asked), 1 + pathmap.WORKERS)

    def test_another_network_makes_old_routes_untrue(self):
        self.survey.start([("shop", "11.3.0.1")], 1)
        settle(self.survey)
        self.lines.origin_now = "192.168.7.20"
        self.assertEqual(self.survey.routes(), {})

    def page(self, shop="11.3.0.1", **request):
        found = pathmap.traffic(rows(("Shop", shop, 90, 1), ("News", "11.4.0.1", 20, 2)), [])
        with patch.object(pathmap, "recent", return_value=(found, ())):
            return pathmap.report(types.SimpleNamespace(survey=self.survey), 100, request)

    def test_trace_again_before_the_next_read_forgets_the_old_network_even_on_failure(self):
        self.page(trace="new")
        settle(self.survey)
        self.assertEqual(self.page()["provider"]["name"], ISP.name)
        self.lines.origin_now = "192.168.7.20"
        self.lines.fails = True
        self.page(trace="again")
        settle(self.survey)
        page = self.page()
        self.assertEqual((page["job"]["failed"], page["waiting"], page["provider"]), (2, 2, None))
        self.assertTrue(all(row["route"] is None for row in page["companies"]))

    def test_new_address_of_the_same_company_needs_its_own_trace(self):
        self.page(trace="new")
        settle(self.survey)
        other = "11.3.0.2"
        page = self.page(other)
        self.assertEqual((page["waiting"], page["provider"], page["companies"][0]["route"]), (1, None, None))
        self.assertIsNotNone(page["companies"][1]["route"])
        self.assertEqual(len(self.lines.asked), 2)
        self.page(other, trace="new")
        settle(self.survey)
        self.assertEqual(self.lines.asked[2:], [other])
        self.assertEqual(self.page(other)["companies"][0]["route"]["address"], other)

    def test_a_failed_retrace_cannot_restore_the_route_it_was_replacing(self):
        self.page(trace="new")
        settle(self.survey)
        self.lines.fails = True
        self.lines.gate.clear()
        self.addCleanup(self.lines.gate.set)
        pending = self.page(trace="again")
        self.assertTrue(pending["job"]["running"])
        self.assertIsNone(pending["provider"])
        self.lines.gate.set()
        settle(self.survey)
        self.assertEqual(self.page()["waiting"], 2)

    def test_network_switch_during_a_probe_invalidates_its_result_before_the_next_read(self):
        def move(line, target, going):
            self.lines.origin_now = changed
            return route("10.0.0.1", target)
        for changed in ("192.168.7.20", None):
            with self.subTest(changed=changed), patch.object(pathmap.tracer, "trace", side_effect=move):
                self.survey.start([("shop", "11.3.0.1")], 1)
                settle(self.survey)
                self.lines.origin_now = "10.0.0.5"
                self.assertEqual(self.survey.routes(), {})
                self.assertEqual(self.survey.job()["done"], 0)

    def test_new_tunnel_adapter_invalidates_routes_even_if_the_local_address_stays_the_same(self):
        self.page(trace="new")
        settle(self.survey)
        self.lines.links += ("vpn",)
        self.assertEqual(self.page()["waiting"], 2)

    def test_offline_trace_cannot_seed_the_next_network(self):
        self.lines.origin_now = None
        self.page(trace="again")
        settle(self.survey)
        self.lines.origin_now = "192.168.0.5"
        self.assertEqual((self.lines.asked, self.page()["waiting"]), ([], 2))

    def test_a_switch_drops_the_previous_failure_count_with_the_old_routes(self):
        self.lines.fails = True
        self.page(trace="new")
        settle(self.survey)
        self.assertEqual(self.page()["job"]["failed"], 2)
        self.lines.origin_now = "192.168.7.20"
        self.assertEqual(self.page()["job"]["failed"], 0)

    def test_a_failure_is_counted_and_the_rest_continue(self):
        self.lines.fails = True
        self.survey.start([("shop", "11.3.0.1"), ("local", "10.0.0.9")], 1)
        settle(self.survey)
        self.assertEqual(self.survey.job(), dict(running=False, done=2, total=2, failed=2))
        self.assertEqual(self.survey.routes(), {})

    def test_a_platform_without_tracing_says_so(self):
        def missing():
            raise ValueError("Tracing is unavailable during replay.")
        with self.assertRaisesRegex(ValueError, "unavailable"):
            pathmap.Survey(missing).start([("shop", "11.3.0.1")], 1)


def rows(*items):
    return [dict(app=a, remote=r, rx=rx, tx=tx) for a, r, rx, tx in items]


@patch.object(companies, "lookup", owner)
class TrafficTests(unittest.TestCase):
    def test_apps_and_companies_are_joined_by_their_traffic(self):
        found = pathmap.traffic(rows(("Browser", "11.3.0.1", 900, 100), ("Browser", "11.3.0.2", 5000, 10), ("Mail", "11.4.0.1", 50, 50)),
                                [dict(app="Browser", remote="11.3.0.2", scope="Internet", down=70, up=5, peer=True)])
        shop = found["companies"][0]
        self.assertEqual((shop["name"], shop["address"], shop["rx"], shop["tx"], shop["down"]), ("Corner Shop", "11.3.0.2", 5900, 110, 70))
        self.assertEqual([a["name"] for a in found["apps"]], ["Browser", "Mail"])
        self.assertEqual([(k["app"], k["company"], k["open"]) for k in found["links"]],
                         [("Browser", key(SHOP), 1), ("Mail", key(NEWS), 0)])

    def test_an_open_connection_without_recent_traffic_is_left_out(self):
        quiet = dict(app="Mail", remote="11.4.0.1", scope="Internet", down=0, up=0, peer=True)
        self.assertEqual(pathmap.traffic([], [quiet])["links"], [])

    def test_a_connection_without_counters_is_shown_as_unmeasured(self):
        flow = dict(app="Mail", remote="11.4.0.1", scope="Internet", down=0, up=0, peer=True, measured=False)
        found = pathmap.traffic([], [flow, dict(flow, closed=True, app="Gone")])
        self.assertEqual([(k["app"], k["open"], k["rx"], k["unmeasured"]) for k in found["links"]], [("Mail", 1, 0, 1)])
        self.assertEqual((found["companies"][0]["address"], found["apps"][0]["unmeasured"]), ("11.4.0.1", 1))
        self.assertEqual(pathmap.traffic([], [dict(flow, measured=True)])["links"], [])

    def test_a_closed_socket_and_local_devices_do_not_count_as_open(self):
        flows = [dict(app="Mail", remote="11.4.0.1", scope="Internet", down=1, up=0, peer=True, closed=True),
                 dict(app="Mail", remote="10.0.0.4", scope="Private", down=1, up=0, peer=True)]
        found = pathmap.traffic(rows(("Mail", "11.4.0.1", 5, 5)), flows)
        self.assertEqual([(k["open"], k["down"]) for k in found["links"]], [(0, 1)])

    def test_the_busiest_companies_are_traced_and_unlisted_ones_are_not(self):
        found = pathmap.traffic(rows(("Mail", "11.4.0.1", 5, 5), ("Browser", "11.3.0.2", 50, 0), ("Browser", "11.99.0.2", 900, 0)), [])
        self.assertEqual(pathmap.waiting(found["companies"], {}), [(key(SHOP), "11.3.0.2"), (key(NEWS), "11.4.0.1")])
        self.assertEqual(pathmap.waiting(found["companies"], {key(SHOP): 1}), [(key(NEWS), "11.4.0.1")])
        with patch.object(pathmap, "MOST", 1):
            self.assertEqual(len(pathmap.waiting(found["companies"], {})), 1)
            self.assertEqual(pathmap.waiting(found["companies"], {key(SHOP): 1}), [])


if __name__ == "__main__":
    unittest.main()
