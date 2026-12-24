"""Every byte on a closed socket is credited once, whether or not a poll saw it."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import closures

KEY = (41, "TCP", "192.0.2.2", 5000, "198.51.100.1", 443)


def closed(rx, tx, opened=10, key=KEY):
    return closures.Closed(key, opened, rx, tx, {})


def polled(rx, tx):
    return {KEY: dict(rx=rx, tx=tx)}


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.ledger = closures.Ledger()

    def settle(self, events=(), live=None, since=0, baseline=0):
        return [(c.drx, c.dtx, c.row) for c in self.ledger.settle(events, live or {}, since, baseline)]

    def test_socket_between_polls_gets_its_full_total_once(self):
        self.assertEqual(self.settle([closed(900, 70)]), [(900, 70, None)])
        self.assertEqual(self.settle(), [])

    def test_polled_socket_gets_only_the_bytes_after_its_last_reading(self):
        self.settle(live=polled(500, 60))
        self.assertEqual(self.settle([closed(900, 70)]), [(400, 10, dict(rx=500, tx=60))])

    def test_event_waits_while_the_poll_still_lists_the_socket(self):
        self.settle(live=polled(500, 60))
        self.assertEqual(self.settle([closed(900, 70)], polled(700, 60)), [])
        self.assertEqual(self.settle(), [(200, 10, dict(rx=700, tx=60))])

    def test_poll_that_already_shows_the_final_total_leaves_nothing_to_credit(self):
        self.assertEqual(self.settle([closed(900, 70)], polled(900, 70)), [])
        self.assertEqual(self.settle(), [])

    def test_blank_counter_does_not_replay_earlier_bytes(self):
        self.settle(live=polled(500, 60))
        self.settle(live=polled(0, 0))
        self.assertEqual([c[:2] for c in self.settle([closed(900, 70)])], [(400, 10)])

    def test_one_blank_direction_keeps_its_last_reading(self):
        self.settle(live=polled(500, 60))
        self.settle(live=polled(0, 65))
        self.assertEqual([c[:2] for c in self.settle([closed(900, 70)])], [(400, 5)])

    def test_blank_first_reading_of_an_older_socket_is_not_a_baseline(self):
        self.settle(live=polled(0, 0), baseline=5)
        self.assertEqual(self.settle([closed(900, 70, opened=0)], since=5, baseline=5), [])

    def test_idle_socket_opened_this_session_counts_when_it_finally_transfers(self):
        for _ in range(5):
            self.settle(live=polled(0, 0), since=30, baseline=5)
        self.assertEqual([c[:2] for c in self.settle([closed(900, 70)], since=30, baseline=5)], [(900, 70)])

    def test_waiting_event_is_dropped_when_a_new_socket_takes_its_endpoints(self):
        self.settle(live=polled(500, 60))
        self.settle([closed(900, 70)], polled(500, 60))
        self.settle(live=polled(20, 5))
        self.assertEqual(self.settle(), [])

    def test_unpolled_socket_from_before_the_window_is_not_credited(self):
        self.assertEqual(self.settle([closed(900, 70, opened=4)], since=5), [])

    def test_late_event_still_counts_from_the_last_reading(self):
        self.settle(live=polled(500, 60))
        for _ in range(closures.KEEP - 1):
            self.settle()
        self.assertEqual([c[:2] for c in self.settle([closed(900, 70, opened=1)], since=5)], [(400, 10)])

    def test_forgotten_socket_is_never_credited_from_zero(self):
        self.settle(live=polled(500, 60))
        for _ in range(closures.KEEP + 1):
            self.settle(since=50)
        self.assertEqual(self.settle([closed(900, 70)], since=50), [])
        self.assertFalse(self.ledger.known)

    def test_empty_close_and_reset_add_nothing(self):
        self.assertEqual(self.settle([closed(0, 0)]), [])
        self.settle([closed(900, 70)], polled(500, 60))
        self.ledger.reset()
        self.assertEqual(self.settle(), [])


if __name__ == "__main__":
    unittest.main()
