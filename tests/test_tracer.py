"""Route tracing without sending a packet."""

from pathlib import Path
import sys
import unittest
import unittest.mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import tracer
from tracer import Reply

TARGET = "198.51.100.9"


class Line:
    """A made-up path. Each call to exchange replays the next table of answers."""

    def __init__(self, *rounds):
        self.rounds, self.asked, self.closed = list(rounds), [], False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.closed = True

    def exchange(self, ttls, wait):
        self.asked.append(tuple(ttls))
        answers = self.rounds.pop(0) if self.rounds else {}
        return {ttl: answers[ttl] for ttl in ttls if ttl in answers}


def path(*addresses, first=1, ms=10):
    return {first + i: Reply(a, ms + i, a == TARGET) for i, a in enumerate(addresses) if a}


class TracerTests(unittest.TestCase):
    def test_a_near_destination_needs_only_the_first_probes(self):
        line = Line(path("10.0.0.1", "192.0.2.1", TARGET, TARGET, TARGET))
        route = tracer.trace(line, TARGET)
        self.assertTrue(route.reached)
        self.assertEqual([h.address for h in route.hops], ["10.0.0.1", "192.0.2.1", TARGET])
        self.assertEqual(line.asked[0], tuple(range(1, 9)))
        self.assertEqual(line.asked[1:], [(1, 2, 3)])
        self.assertTrue(line.closed)

    def test_it_looks_further_only_while_something_answers(self):
        far = {**path("10.0.0.1", "192.0.2.1", None, None, None, None, None, "192.0.2.8")}
        line = Line(far, path(None, "192.0.2.10", TARGET, first=9))
        self.assertEqual(len(tracer.trace(line, TARGET).hops), 11)
        silent = Line(path("10.0.0.1", "192.0.2.1"), {})
        route = tracer.trace(silent, TARGET)
        self.assertFalse(route.reached)
        self.assertEqual(len(route.hops), 2)
        self.assertEqual([max(a) for a in silent.asked], [8, 16, 2])

    def test_a_second_pass_fills_gaps_and_keeps_the_fastest_time(self):
        line = Line(path("10.0.0.1", None, TARGET, ms=30), {1: Reply("10.0.0.1", 4, False), 2: Reply("192.0.2.1", 9, False),
                                                           3: Reply(TARGET, 90, True)})
        hops = tracer.trace(line, TARGET).hops
        self.assertEqual([(h.address, h.ms) for h in hops], [("10.0.0.1", 4), ("192.0.2.1", 9), (TARGET, 32)])

    def test_a_late_answer_can_show_that_the_destination_is_nearer(self):
        line = Line({1: Reply("10.0.0.1", 1, False), 4: Reply(TARGET, 9, True)}, {3: Reply(TARGET, 8, True)})
        self.assertEqual([h.address for h in tracer.trace(line, TARGET).hops], ["10.0.0.1", None, TARGET])

    def test_a_router_that_refuses_ends_the_route_once(self):
        def wall(ttls):
            return {t: Reply("10.0.0.1", 1, False) if t == 1 else Reply("192.0.2.1", 5, False, True) for t in ttls}
        line = Line(wall(range(1, 9)), wall(range(1, 9)))
        route = tracer.trace(line, TARGET)
        self.assertEqual(([h.address for h in route.hops], route.reached), (["10.0.0.1", "192.0.2.1"], False))
        self.assertEqual(max(max(asked) for asked in line.asked), 8)

    def test_a_cancelled_trace_sends_nothing_more(self):
        line = Line(path("10.0.0.1", "192.0.2.1"), {})
        self.assertIsNone(tracer.trace(line, TARGET, going=lambda: not line.asked))
        self.assertEqual(len(line.asked), 1)

    def test_nothing_answers(self):
        route = tracer.trace(Line(), TARGET)
        self.assertEqual((route.hops, route.reached), ((), False))

    def test_only_public_destinations_are_traced(self):
        for address in ("10.0.0.1", "127.0.0.1", "169.254.1.1", "224.0.0.1", "100.64.0.1", "fe80::1", "::1", "*", "", None,
                        "example.com", "8.8.8.8%en0"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                tracer.destination(address)
        self.assertEqual(str(tracer.destination("::ffff:8.8.8.8")), "8.8.8.8")
        self.assertEqual(tracer.destination("2606:4700::1111").version, 6)


class NeighbourTests(unittest.TestCase):
    def test_network_identity_notices_both_families_and_new_adapters(self):
        own = {tracer.socket.AF_INET: "192.168.1.5"}
        links = [(1, "en0"), (2, "lo0")]
        with unittest.mock.patch.object(tracer, "_own", own.get), \
                unittest.mock.patch.object(tracer.socket, "if_nameindex", return_value=links):
            initial = tracer.network()
            links.reverse()
            self.assertEqual(initial, tracer.network())
            links.append((3, "utun1"))
            self.assertNotEqual(initial, tracer.network())
            second = tracer.network()
            own[tracer.socket.AF_INET6] = "2001:db8::1"
            self.assertNotEqual(second, tracer.network())
            own.clear()
            self.assertIsNone(tracer.network())

    def test_public_addresses_beside_this_computer_count_as_local(self):
        own = {tracer.socket.AF_INET: "192.168.1.5", tracer.socket.AF_INET6: "2606:4700:1:2::5"}
        with unittest.mock.patch.object(tracer, "_own", own.get):
            near = tracer.neighbours()
        self.assertTrue(tracer.beside("2606:4700:1:2:aaaa::9", near))
        self.assertFalse(tracer.beside("2606:4700:1:3::9", near))
        self.assertFalse(tracer.beside("8.8.8.8", near))
        self.assertFalse(tracer.beside("not an address", near))


if __name__ == "__main__":
    unittest.main()
