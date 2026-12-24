"""Closed sockets add traffic and history without counting as open connections."""

import unittest

import test_engine
from test_engine import CLOCK, flow, process


def closed(**changes):
    row = flow(app="curl", pid=99, ip="1.1.1.1", delta=70)
    return dict(row, **dict(dict(state="CLOSED", closed=True, drx=900, rx=900, tx=70, rtt=0.0), **changes))


class ClosedSocketTests(test_engine.EngineTest):
    # Reuse the fixture without running the inherited tests a second time.
    def test_closed_socket_counts_bytes_once_but_not_as_a_current_peer(self):
        self.put(0)
        current = self.put(3, flows=[flow(), closed()])
        self.assertEqual(current["peers"], 1)
        self.assertEqual(current["online"], 1)
        app = self.e.apps["curl"]
        self.assertEqual((app["connections"], app["public"], app["down"]), (0, 0, 300))
        self.put(6)
        rows = {r["app"]: r for r in self.history()["rows"]}
        self.assertEqual((rows["curl"]["state"], rows["curl"]["rx"], rows["curl"]["tx"]), ("CLOSED", 900, 70))
        self.assertEqual(self.e.val("SELECT sum(rx) FROM socket_delta"), 2 * 300 + 900)
        self.assertEqual(self.e.val("SELECT rx FROM activity WHERE app='curl'"), 900)

    def test_short_connection_is_enough_for_a_first_contact_alert(self):
        self.put(0)
        self.put(3, flows=[flow(), closed()])
        alerts = self.history("signals")["rows"]
        self.assertEqual([(r["kind"], r["app"]) for r in alerts], [("first", "curl")])

    def test_last_bytes_extend_the_polled_connection(self):
        self.put(0)
        self.put(3)
        self.put(6, flows=[flow(delta=40) | dict(state="CLOSED", closed=True, drx=5)])
        (row,) = self.history()["rows"]
        self.assertEqual((row["state"], row["rx"], row["tx"], row["first"]), ("CLOSED", 305, 340, CLOCK))

    def test_late_close_event_continues_the_same_history_row(self):
        self.put(0)
        self.put(3)
        self.put(6, flows=[])
        self.put(9, flows=[flow(delta=40) | dict(state="CLOSED", closed=True, drx=5)])
        (row,) = self.history()["rows"]
        self.assertEqual((row["state"], row["rx"], row["tx"], row["first"]), ("CLOSED", 305, 340, CLOCK))
        self.put(12, flows=[])
        self.put(60, flows=[flow()])
        self.assertEqual(self.history()["total"], 2)

    def test_a_reused_pid_after_close_is_not_a_conflict(self):
        task = dict(process(app="curl", pid=99), lifetime="2")
        self.put(0)
        self.put(3, processes=[task], flows=[closed(lifetime="1")])
        self.assertFalse(self.e.task_conflicts)
        self.put(6, processes=[task], flows=[closed(lifetime="1") | dict(state="ESTABLISHED", closed=False)])
        self.assertTrue(self.e.task_conflicts)


for name in dir(test_engine.EngineTest):
    if name.startswith("test_"):
        setattr(ClosedSocketTests, name, None)


if __name__ == "__main__":
    unittest.main()
