"""Closed-socket events on macOS, using a scripted helper and synthetic polls."""

import json
from pathlib import Path
import sys
import textwrap
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import collector as c
from platforms import macos_events
from test_collector import HEADER, LINKS, PS, TCP


def line(**changes):
    return dict(dict(
        pid=54, name="Renderer (A)", ppid=47, started=0,
        path="/Applications/My Browser.app/Contents/Helpers/Renderer.app/Contents/MacOS/Renderer (A)",
        proto="TCP", local=["192.0.2.10", 40001], remote=["198.51.100.9", 443],
        interface="en0", rx=900, tx=70, retrans=3, opened=10.5,
    ), **changes)


class Feed:
    """Stand in for the helper. A closed or failed feed reports no coverage."""

    def __init__(self):
        self.rows, self.available, self.now, self.closed = [], True, 10.0, False

    def clock(self):
        return self.now

    def drain(self):
        rows, self.rows = self.rows, []
        return [macos_events.parse(json.dumps(r)) for r in rows], self.available

    def close(self):
        self.closed = True


class CollectorEventTests(unittest.TestCase):
    def setUp(self):
        self.table = {c._PS: PS, c._NETTOP: HEADER + TCP, c._NETSTAT: LINKS}
        self.when = 100
        for patcher in (
            patch.object(c, "_run", lambda cmd: self.table[cmd]),
            patch.object(c, "_Mach"),
            patch.object(c.time, "time", lambda: self.when),
            patch.object(c.time, "monotonic", lambda: self.when),
        ):
            mock = patcher.start()
            self.addCleanup(patcher.stop)
        c._Mach.return_value.ticks.return_value = (1, 2, 3, 4)
        self.feed = Feed()
        self.sampler = c.Collector(events=self.feed)

    def poll(self, *rows):
        self.when += 3
        self.feed.now += 3
        self.feed.rows = list(rows)
        return self.sampler.sample()

    def closed(self, sample):
        return [f for f in sample["flows"] if f.get("closed")]

    def test_short_connection_from_an_exited_process_keeps_its_owner_and_bytes(self):
        self.poll()
        sample = self.poll(line(pid=900, name="curl", ppid=66, started=77, path="/usr/bin/curl", opened=14))
        (flow,) = self.closed(sample)
        self.assertTrue(sample["sources"]["events"])
        self.assertEqual((flow["app"], flow["pid"], flow["ppid"], flow["started"]), ("curl", 900, 66, 77))
        self.assertEqual((flow["drx"], flow["dtx"], flow["rx"], flow["tx"], flow["dretrans"]), (900, 70, 900, 70, 3))
        self.assertEqual((flow["state"], flow["remote"], flow["rport"], flow["interface"]),
                         ("CLOSED", "198.51.100.9", 443, "en0"))
        self.assertNotIn("/usr/bin", json.dumps(sample["flows"]))
        self.assertEqual(self.closed(self.poll()), [])

    def test_live_owner_shares_the_polled_app_label(self):
        first = self.poll()
        started = next(p["started"] for p in first["processes"] if p["pid"] == 54)
        (flow,) = self.closed(self.poll(line(started=started, opened=14)))
        self.assertEqual((flow["app"], flow["name"]), ("My Browser", "Renderer (A)"))

    def test_polled_connection_ends_with_its_last_bytes_under_the_same_identity(self):
        before = self.poll()["flows"][0]
        self.table[c._NETTOP] = HEADER + "\n".join(row for row in TCP.splitlines() if "12345<->198" not in row) + "\n"
        (flow,) = self.closed(self.poll(line(
            local=["192.0.2.10", 12345], remote=["198.51.100.1", 443], rx=640, tx=300, opened=1,
        )))
        self.assertEqual((flow["id"], flow["interface"]), (before["id"], before["interface"]))
        self.assertEqual((flow["rx"], flow["drx"], flow["dtx"]), (640, 140, 0))

    def test_mapped_address_and_family_cannot_count_a_socket_twice(self):
        self.poll()
        self.table[c._NETTOP] = HEADER + "Renderer (A).54,,,0,0,0,,\n"
        (flow,) = self.closed(self.poll(line(
            local=["::ffff:192.0.2.10", 12345], remote=["::ffff:198.51.100.1", 443], rx=640, tx=300, opened=1,
        )))
        self.assertEqual(flow["drx"], 140)

    def test_blank_counters_on_the_first_poll_never_become_new_traffic(self):
        blank = HEADER + "Renderer (A).54,,,0,0,0,,\ntcp4 192.0.2.10:12345<->198.51.100.1:443,en0,TimeWait,,,,,\n"
        self.table[c._NETTOP] = blank
        self.poll()
        self.table[c._NETTOP] = HEADER + "Renderer (A).54,,,0,0,0,,\n"
        self.assertEqual(self.closed(self.poll(line(
            local=["192.0.2.10", 12345], remote=["198.51.100.1", 443], opened=0))), [])

    def test_baseline_gap_and_failed_poll_discard_events(self):
        self.assertEqual(self.closed(self.poll(line(opened=1))), [])
        self.when += 60
        self.feed.now += 60
        self.assertEqual(self.closed(self.poll(line(opened=14))), [])
        self.poll()
        self.table[c._NETTOP] = "bad"
        self.assertEqual(self.poll(line(opened=80))["flows"], [])
        self.table[c._NETTOP] = HEADER + TCP
        self.assertEqual(self.closed(self.poll()), [])

    def test_lost_helper_leaves_polling_in_place(self):
        self.poll()
        self.feed.available = False
        sample = self.poll()
        self.assertFalse(sample["sources"]["events"])
        self.assertTrue(sample["sources"]["networkRates"])
        self.assertEqual(sample["warnings"], [])
        self.sampler.close()
        self.assertTrue(self.feed.closed)
        self.assertFalse(c.Collector().sample()["sources"]["events"])


class HelperTests(unittest.TestCase):
    def start(self, body):
        feed = macos_events.Connections([sys.executable, "-IBc", textwrap.dedent(body)])
        self.addCleanup(feed.close)
        return feed

    def wait(self, check):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            value = check()
            if value:
                return value
            time.sleep(0.02)
        self.fail("The helper did not respond")

    def test_events_count_only_after_ready_and_the_helper_stops_with_its_reader(self):
        event = json.dumps(line())
        feed = self.start(f"""
            import sys
            print({event!r}, flush=True); print('{{"ready":true}}', flush=True)
            print({event!r}, flush=True); print('not json', flush=True); print('{{"pid":-1}}', flush=True)
            sys.stdin.read()
        """)
        rows = []

        def collected():
            events, available = feed.drain()
            rows.extend(events)
            return available and rows
        self.wait(collected)
        time.sleep(0.1)
        rows.extend(feed.drain()[0])
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["remote"], rows[0]["rport"]), ("198.51.100.9", 443))
        process = feed.process
        feed.close()
        feed.close()
        self.assertIsNotNone(process.poll())
        self.assertEqual(feed.drain(), ([], False))

    def test_missing_or_exited_helper_reports_no_coverage(self):
        self.assertEqual(macos_events.Connections(["/nonexistent/helper"]).drain(), ([], False))
        feed = self.start("print('{\"ready\":true}', flush=True)")
        feed.process.wait(10)
        self.wait(lambda: not feed.drain()[1])

    def test_overflow_drops_the_batch_instead_of_undercounting_silently(self):
        event = json.dumps(line())
        with patch.object(macos_events, "LIMIT", 2):
            feed = self.start(f"""
                import sys
                print('{{"ready":true}}', flush=True)
                for _ in range(5): print({event!r}, flush=True)
                sys.stdin.read()
            """)
            self.wait(lambda: feed.lost)
            time.sleep(0.2)
            self.assertEqual(feed.drain(), ([], False))
            self.assertEqual(feed.drain(), ([], True))

    def test_untrusted_fields_are_validated(self):
        for change in (dict(pid="54"), dict(rx=-1), dict(proto="ICMP"), dict(remote=["nowhere", 443]),
                       dict(remote=["*", 0]), dict(local=["192.0.2.1", 70000]), dict(opened="now"), dict(rx=True)):
            with self.subTest(change), self.assertRaises(ValueError):
                macos_events.parse(json.dumps(line(**change)))


if __name__ == "__main__":
    unittest.main()
