"""Synthetic response accounting. No real browser, profile or collector is used."""

from collections import deque
import json
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, engine, flow, process, sample
import browserlink
from platforms import replay
import tabtraffic
import transport


CHROME = "Google Chrome"
BRAVE = "Brave Browser"
P1, P2 = "a" * 24, "b" * 24
T1, T2 = "c" * 24, "d" * 24


def response(n=1, **changes):
    row = dict(
        t=CLOCK, profile=P1, tab=T1, request=f"{n:024x}",
        site="studio.example", host="assets.example", rx=100, protocol="h2",
    )
    return dict(row, **changes)


def wire(rows, app=CHROME):
    return json.dumps(dict(app=app, rows=rows), separators=(",", ":")).encode("ascii")


class MeasurementFixture:
    host = None

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="tabs-", dir="/tmp" if self.host is None else None)
        self.addCleanup(folder.cleanup)
        self.now = CLOCK
        for override in (
            patch.object(Path, "home", return_value=Path(folder.name)),
            patch.object(engine, "now", lambda: self.now),
            patch.object(browserlink, "time", SimpleNamespace(time=lambda: self.now)),
        ):
            override.start()
            self.addCleanup(override.stop)
        if self.host is None:
            from platforms import macos_browser

            receiver_time = patch.object(macos_browser, "time", browserlink.time)
            receiver_time.start()
            self.addCleanup(receiver_time.stop)
        self.e = engine.Engine(Path(folder.name) / "data", host=self.host)
        self.addCleanup(lambda: self.e.stop())
        self.link = self.e.browser
        self.link.enabled = True

    def report(self, **query):
        return self.e.handle(dict(action="tabTraffic", **query))

    def measured(self, **query):
        return self.e.handle(dict(action="siteTraffic", group="measured", **query))

    def add(self, *rows, app=CHROME):
        with self.e.db:
            tabtraffic.observe(self.e, self.now, [dict(row, app=app) for row in rows])


class ReceiverTests(MeasurementFixture, unittest.TestCase):
    def test_private_receiver_works_without_socket_samples(self):
        self.e.handle(dict(action="braveLink", enabled=True))
        self.now += 2
        row = response(t=self.now)
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
            sender.sendto(wire([row, row]), str(self.link.path))
        deadline = time.monotonic() + 2
        while self.link.last < self.now and time.monotonic() < deadline:
            time.sleep(.01)
        self.assertEqual(self.link.last, self.now)
        self.e.ingest(dict(sample(self.now, flows=[]), elapsed=0, sources={"network": False}))
        self.assertEqual(self.report()["summary"], dict(rx=100, requests=1, tabs=1, profiles=1))
        self.assertFalse(self.link.requests)
        self.assertFalse(self.e.val("SELECT count(*) FROM browser_events"))
        self.assertFalse(self.e.val("SELECT count(*) FROM transport_events"))
        self.assertFalse(self.e.handle({"action": "siteTraffic"})["summary"]["public"]["rx"])

    def test_overflow_preserves_each_lost_completion_second_across_pause_and_restart(self):
        self.link.requests = deque(maxlen=1)
        self.e.handle(dict(action="braveLink", enabled=True))
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
            for n in (3, 13):
                self.now = CLOCK + n
                packet = wire([response(1, t=self.now - 1), response(2, t=self.now - 1),
                               response(n, t=self.now)])
                sender.sendto(packet, str(self.link.path))
                deadline = time.monotonic() + 2
                while self.link.last < self.now and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertEqual(self.link.last, self.now)
                if n == 3:
                    self.e.ingest(sample(self.now, flows=[]))
                    self.assertEqual(self.e.val("SELECT t FROM tab_request_gaps"), self.now - 1)
        # Pause between receiving the second overflow and the next sampler tick.
        def check_intervals():
            for second in (2, 12):
                self.assertTrue(self.report(end=CLOCK + second, span=1)["limited"])
                self.assertTrue(self.measured(start=CLOCK + second, end=CLOCK + second)["limited"])
            self.assertFalse(self.report(end=CLOCK + 11, span=8)["limited"])
            self.assertFalse(self.measured(start=CLOCK + 13, end=CLOCK + 13)["limited"])
            self.assertFalse(self.report()["truncated"])
            self.assertEqual(self.report()["summary"]["requests"], 1)

        check_intervals()
        self.e.handle(dict(action="pause"))
        check_intervals()
        self.e.stop()
        self.e = engine.Engine(self.e.base)
        self.link = self.e.browser
        check_intervals()
        self.assertEqual(self.e.rows("SELECT t FROM tab_request_gaps ORDER BY t"),
                         [dict(t=CLOCK + 2), dict(t=CLOCK + 12)])


class MeasurementTests(MeasurementFixture, unittest.TestCase):
    host = replay

    def test_strict_wire_schema_and_opaque_tokens(self):
        for protocol in ("h2", "h3", "http/1.1", "other"):
            self.assertTrue(tabtraffic.valid(response(protocol=protocol, rx=1 << 40), CLOCK))
        for bad in (
            dict(t=CLOCK + 1), dict(t=CLOCK - 9), dict(t=False),
            dict(rx=True), dict(rx=0), dict(rx=-1), dict(rx=1.1), dict(rx=2 ** 40 + 1),
            dict(protocol=[]), dict(protocol="unknown"), dict(site="127.0.0.1"),
            dict(host="8.8.8.8"), dict(host="2606:4700:4700::1111"), dict(site="local.lan"),
            dict(host="localhost"), dict(host="app.local"), dict(host="assets.example/private"),
            dict(host="1.0xab"), dict(site="https://studio.example"), dict(host=None),
            dict(profile="Personal"), dict(profile="A" * 24), dict(tab=42), dict(tab=None),
            dict(request="a" * 25), dict(request=""), dict(tabId=77), dict(url="https://s.example"),
            dict(app=CHROME), dict(headers=[]), dict(title="Page title"), dict(tx=200),
        ):
            with self.subTest(bad=bad):
                row = response(**bad)
                self.assertFalse(tabtraffic.valid(row, CLOCK))
                self.assertEqual(browserlink.decode_packet(wire([row]), CLOCK, 0, self.link.requests),
                                 ([], []))
        stale = response(t=CLOCK - 2)
        self.assertFalse(tabtraffic.valid(stale, CLOCK, CLOCK - 1))
        self.assertFalse(self.link.requests)

    def test_unknown_origin_or_ambiguous_packet_never_becomes_a_measurement(self):
        packet = wire([response()])
        for raw in (
            wire([response()], app="Unknown"), wire([response()], app=""),
            json.dumps([response()]).encode(), packet.replace(b'"rx":100', b'"rx":0,"rx":100'),
            packet.replace(b'"app":', b'"app":"Chromium","app":'), packet + b" " * 2048,
        ):
            browserlink.decode_packet(raw, CLOCK, 0, self.link.requests)
        self.assertFalse(self.link.requests)
        tabtraffic.observe(self.e, CLOCK, [response(), dict(response(), app="Something")])
        self.assertEqual(self.report()["summary"]["rx"], 0)

    def test_pending_loss_survives_failed_save_disable_and_clear(self):
        self.link.request_gaps.add(CLOCK)
        self.e.db.execute("""CREATE TRIGGER fail_gap BEFORE INSERT ON tab_request_gaps BEGIN
                             SELECT raise(ABORT,'busy'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.e.flush()
        self.assertTrue(self.report()["limited"])
        self.e.db.execute("DROP TRIGGER fail_gap")
        self.add(response())
        self.e.db.execute("""CREATE TRIGGER fail_delete BEFORE DELETE ON tab_requests BEGIN
                             SELECT raise(ABORT,'busy'); END""")
        for action in (dict(action="braveLink", enabled=False), dict(action="clear")):
            with self.assertRaises(sqlite3.IntegrityError):
                self.e.handle(action)
            self.assertTrue(self.report()["limited"])
        self.e.db.execute("DROP TRIGGER fail_delete")
        self.e.flush()
        self.assertFalse(self.link.request_gaps)
        self.assertEqual(self.e.val("SELECT t FROM tab_request_gaps"), CLOCK)

    def test_stale_request_gap_uses_completion_time_and_expires_with_history(self):
        self.now += 20
        self.add(response(), response(2))
        self.assertTrue(self.measured(start=CLOCK, end=CLOCK)["limited"])
        self.assertFalse(self.report(span=1)["limited"])
        self.now = CLOCK + 3601
        self.e.handle(dict(action="retention", seconds=3600))
        self.e.handle(dict(action="retention", seconds=604800))
        self.assertFalse(self.e.val("SELECT count(*) FROM tab_request_gaps"))
        self.assertFalse(self.measured(start=CLOCK, end=CLOCK)["limited"])

    def test_rollback_after_draining_does_not_hide_lost_measurements(self):
        self.now += 3
        self.link.requests.append(dict(response(), app=CHROME))
        with patch.object(self.e, "write_tasks", side_effect=sqlite3.OperationalError("busy")):
            with self.assertRaises(sqlite3.OperationalError):
                self.e.ingest(sample(self.now, flows=[]))
        self.assertFalse(self.link.requests)
        self.assertEqual(self.e.val("SELECT count(*) FROM tab_requests"), 0)
        self.assertTrue(self.measured(start=CLOCK, end=CLOCK)["limited"])
        self.assertFalse(self.report(span=1)["limited"])

    def test_shared_socket_and_same_second_identical_requests_stay_separate(self):
        self.e.ingest(sample(self.now, processes=[process(CHROME)], flows=[flow(CHROME)]))
        self.now += 3
        first = response(t=self.now)
        ordinary = dict(t=self.now, ip="8.8.8.8", port=443, host=first["host"],
                        source=first["site"], kind="site")
        rows, signals = browserlink.decode_packet(
            wire([first, first, dict(first, request="f" * 24),
                  dict(first, tab=T2, rx=600), ordinary]),
            self.now, CLOCK, self.link.requests,
        )
        self.assertFalse(signals)
        self.link.pending.extend(rows)
        self.e.ingest(sample(self.now, processes=[process(CHROME)], flows=[flow(CHROME, delta=900)]))
        report = self.report()
        self.assertEqual(report["summary"], dict(rx=800, requests=3, tabs=2, profiles=1))
        self.assertEqual([(r["tab"], r["rx"]) for r in report["rows"]], [(T2, 600), (T1, 200)])
        self.assertNotIn(first["request"], json.dumps(report))
        self.assertNotIn("tx", report["summary"])
        socket_view = self.e.handle({"action": "siteTraffic"})["summary"]
        self.assertEqual(socket_view["assigned"], dict(traffic=1200, connections=1, rx=300, tx=900))
        self.assertEqual(socket_view["matches"], 1)

    def test_profile_and_browser_collisions_do_not_change_tab_details(self):
        self.add(response(), response(2, protocol="h3", rx=300), response(tab=T2, rx=200),
                 response(profile=P2, host="other-profile.example", rx=1000))
        self.add(response(host="other-browser.example", rx=2000), app=BRAVE)
        self.assertEqual(self.report()["summary"], dict(rx=3600, requests=5, profiles=3, tabs=4))
        self.assertEqual(self.report(browser=CHROME)["summary"]["rx"], 1600)
        scope = self.report(browser=CHROME, profile=P1)
        self.assertEqual(scope["summary"], dict(rx=600, requests=3, profiles=1, tabs=2))
        self.assertFalse(scope["destinations"])
        self.assertEqual([p["profile"] for p in scope["profiles"]], [P2, P1])
        selected = self.report(browser=CHROME, profile=P1, tab=T1)
        self.assertEqual(selected["summary"], dict(rx=400, requests=2, profiles=1, tabs=1))
        self.assertEqual(selected["rows"], scope["rows"])
        self.assertEqual(selected["profiles"], scope["profiles"])
        self.assertEqual([(r["host"], r["protocol"], r["rx"]) for r in selected["destinations"]],
                         [("assets.example", "h3", 300), ("assets.example", "h2", 100)])
        self.assertNotIn("other-", json.dumps(selected))

    def test_measured_sites_count_completions_without_socket_evidence(self):
        self.add(response(), response(), response(2, rx=300, protocol="h3"), response(tab=T2, rx=200),
                 response(profile=P2, host="other-profile.example", rx=1000))
        self.add(response(host="other-browser.example", rx=2000), app=BRAVE)
        # A session label reused for another site must not move its earlier responses.
        self.add(response(3, site="other.example", host="only-other.example", rx=30))
        r = self.measured()
        self.assertEqual(r["summary"], dict(rx=3630, requests=6, profiles=3, tabs=4,
                                            sites=2, destinations=4))
        self.assertEqual(r["selected"], dict(name="studio.example", key="site:studio.example",
                                             rx=3600, matches=5, peers=3, tabs=4, first=CLOCK, last=CLOCK))
        self.assertEqual(r["detailTotal"], 4)
        self.assertIsNone(r["selectedTab"])
        self.assertEqual(sum(h["rx"] for h in r["hosts"]), 3600)
        self.assertEqual(r["hosts"][-1], dict(name="assets.example", rx=600, matches=3, h3Rx=300, h3Requests=1))
        self.assertNotIn("timeline", r)
        self.assertNotIn(response()["request"], json.dumps(r))
        self.assertNotIn("tx", r["summary"])
        self.assertFalse(self.e.handle(dict(action="siteTraffic"))["summary"]["public"]["rx"])
        key = ":".join((CHROME, P1, T1))
        scoped = self.measured(select="site:studio.example", browser=CHROME, tabKey=key, search=" StU ")
        self.assertEqual((scoped["total"], scoped["filtered"]), (2, 1))
        self.assertEqual(scoped["summary"]["rx"], 1630)
        self.assertEqual(scoped["selected"]["rx"], 1600)
        self.assertEqual(scoped["detailTotal"], 3)
        self.assertEqual(scoped["selectedTab"], dict(key=key, app=CHROME, profile=P1, tab=T1,
                                                     matches=2, peers=1, first=CLOCK, last=CLOCK, rx=400))
        self.assertEqual(scoped["hosts"], [dict(name="assets.example", rx=400, matches=2, h3Rx=300, h3Requests=1)])
        self.assertNotIn("other-browser", json.dumps(scoped))
        self.assertNotIn("only-other", json.dumps(scoped))

    def test_measured_sites_preserve_missing_selection_and_inclusive_boundaries(self):
        self.add(response(t=CLOCK - 3), response(t=CLOCK - 2, tab=T2, rx=30),
                 response(t=CLOCK - 1, tab=T2, rx=20, request="f" * 24), response(4, rx=80))
        key = ":".join((CHROME, P1, T1))
        frozen = self.measured(start=CLOCK - 2, end=CLOCK - 1, tabKey=key)
        self.assertEqual(frozen["summary"]["rx"], 50)
        self.assertIsNone(frozen["selectedTab"])
        self.assertEqual(frozen["hosts"], [])
        self.assertEqual(frozen["hostTotal"], 0)
        self.assertNotIn(key, json.dumps(frozen))
        missing = self.measured(select="site:missing.example")
        self.assertIsNone(missing["selected"])
        self.assertFalse(missing["details"] or missing["hosts"])
        self.assertEqual(self.measured(tabKey="")["hosts"][0]["rx"], 230)
        self.assertEqual(self.measured(search="%")["rows"], [])
        self.assertFalse(self.measured()["limited"])
        self.link.request_gaps.add(CLOCK)
        self.assertTrue(self.measured()["limited"])
        self.link.enabled = False
        disabled = self.measured()
        self.assertFalse(disabled["limited"])
        self.assertEqual(disabled["summary"]["rx"], 0)
        self.assertNotIn("studio.example", json.dumps(disabled))

    def test_measured_site_tab_and_destination_pages_follow_stable_ids(self):
        size = tabtraffic.PAGE
        self.add(*(response(i, site=f"site{i:03}.example", rx=i + 1) for i in range(size + 1)))
        self.add(*(response(1000 + i, tab=f"{i:024x}", host=f"cdn{i:03}.example", rx=i + 1)
                   for i in range(size + 1)))
        for order in ("rx", "matches", "tabs", "peers", "last", "name"):
            ranked = self.measured(sort=order, desc=order != "name")
            self.assertTrue(ranked["hasMore"])
            self.assertEqual(len(ranked["rows"]), size)
        self.assertEqual(ranked["rows"][0]["name"], "site000.example")
        r = self.measured(hostOffset=size)
        self.assertEqual(r["selected"]["name"], "studio.example")
        self.assertTrue(r["detailHasMore"])
        self.assertEqual((r["hostOffset"], r["hostTotal"], r["hostHasMore"]), (size, size + 1, False))
        self.assertEqual(r["hosts"], [dict(name="cdn000.example", matches=1, rx=1, h3Rx=0, h3Requests=0)])
        site_key = "site:site000.example"
        selected = self.measured(select=site_key)
        self.assertEqual((selected["offset"], selected["selected"]["key"]), (size, site_key))
        key = ":".join((CHROME, P1, "0" * 24))
        tab = self.measured(tabKey=key)
        self.assertEqual((tab["detailOffset"], tab["selectedTab"]["key"]), (size, key))
        self.assertEqual(tab["hosts"], r["hosts"])
        self.add(response(2000, tab="0" * 24, rx=10000))
        moved = self.measured(tabKey=key, detailOffset=size, hostOffset=5 * size)
        self.assertEqual((moved["detailOffset"], moved["hostOffset"]), (0, 0))
        self.assertEqual(moved["selectedTab"]["rx"], 10001)
        self.assertEqual(sum(h["rx"] for h in moved["hosts"]), 10001)

    def test_measured_sites_reject_bad_queries_and_inexact_totals(self):
        for changes in (
            dict(select="destination:studio.example"), dict(select=[]), dict(select="site:localhost"),
            dict(tabKey=True), dict(tabKey="Chrome:profile:tab"), dict(tabKey=f"{CHROME}:{P1}"),
            dict(sort="rx;"), dict(sort=[]), dict(desc=1), dict(search=[]), dict(search="a" * 301),
            dict(offset=True), dict(detailOffset=-1), dict(hostOffset=1.5),
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.measured(**changes)
        with patch.object(tabtraffic, "CAP", 2):
            self.add(response(), response(2), response(3))
            self.assertTrue(self.measured()["limited"])
        self.e.db.execute("UPDATE tab_requests SET rx=?", (1 << 52,))
        with self.assertRaisesRegex(ValueError, "exact byte totals"):
            self.measured()

    def test_invalid_or_partial_scopes_are_rejected(self):
        for query in (
            dict(browser="Unrecognized"), dict(browser=None), dict(browser=[]),
            dict(profile=P1), dict(tab=T1), dict(browser=CHROME, tab=T1),
            dict(browser=CHROME, profile="short"), dict(browser=CHROME, profile=False),
            dict(browser=CHROME, profile=P1, tab=[]), dict(browser=CHROME, profile=P1, tab="id"),
            dict(span=0), dict(span=True), dict(span=604801), dict(end=True),
            dict(end=CLOCK + 1), dict(end=CLOCK - 604801),
        ):
            with self.subTest(query=query), self.assertRaises(ValueError):
                self.report(**query)

    def test_pause_discards_pending_and_disable_and_clear_erase_measurements(self):
        self.add(response())
        self.link.requests.append(dict(response(2), app=CHROME))
        self.link.request_gaps.add(CLOCK)
        self.e.handle(dict(action="pause"))
        self.assertFalse(self.link.requests)
        self.add(response(3))
        self.assertEqual(self.report()["summary"]["requests"], 1)
        self.e.handle(dict(action="braveLink", enabled=False))
        self.assertFalse(self.e.val("SELECT count(*) FROM tab_requests"))
        self.assertFalse(self.e.val("SELECT count(*) FROM tab_request_gaps"))
        self.e.handle(dict(action="resume"))
        self.add(response())
        self.assertFalse(self.e.val("SELECT count(*) FROM tab_requests"))
        self.link.enabled = True
        self.add(response())
        self.link.request_gaps.add(CLOCK)
        self.now += 10
        self.add(response(2))
        self.e.handle(dict(action="clear"))
        self.assertFalse(self.e.val("SELECT count(*) FROM tab_requests"))
        self.assertFalse(self.e.val("SELECT count(*) FROM tab_request_gaps"))
        self.assertFalse(self.link.request_gaps)

    def test_frozen_view_and_retention_cannot_restore_expired_measurements(self):
        self.add(response())
        self.now += 100
        self.add(response(2, t=self.now, site="new.example"))
        self.assertEqual(self.report()["rows"][0]["site"], "new.example")
        earlier = self.report(end=CLOCK)
        self.assertEqual(earlier["summary"]["requests"], 1)
        self.assertEqual(earlier["rows"][0]["site"], "studio.example")
        self.now = CLOCK + 3601
        self.e.handle(dict(action="retention", seconds=3600))
        self.assertEqual(self.report(span=604800)["summary"]["requests"], 1)
        self.assertEqual(self.report(end=CLOCK + 100)["start"], CLOCK + 1)
        self.e.handle(dict(action="retention", seconds=604800))
        self.assertEqual(self.e.val("SELECT count(*) FROM tab_requests"), 1)

    def test_bounded_storage_and_full_summary_even_when_lists_are_truncated(self):
        with patch.object(tabtraffic, "CAP", 3), patch.object(tabtraffic, "LIMIT", 1):
            self.add(response(), response(2, rx=20), response(3, rx=30, tab=T2),
                     response(4, rx=40, profile=P2))
            self.assertEqual(self.e.val("SELECT count(*) FROM tab_requests"), 3)
            report = self.report()
            self.assertTrue(report["truncated"])
            self.assertTrue(report["limited"])
            self.assertEqual(report["summary"], dict(rx=90, requests=3, profiles=2, tabs=3))
            self.assertEqual([p["rx"] for p in report["profiles"]], [50])
            self.assertEqual([r["rx"] for r in report["rows"]], [40])

    def test_existing_site_matches_never_become_tab_measurements(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(browserlink.SCHEMA + transport.SCHEMA)
        db.execute("INSERT INTO browser_events VALUES(?,?,?,?,?,?,?,?)",
                   (CLOCK, CLOCK, "8.8.8.8", 443, "assets.example", "site", "studio.example", CHROME))
        browserlink.initialize_schema(db)
        browserlink.initialize_schema(db)
        self.assertEqual(db.execute("SELECT count(*) FROM browser_events").fetchone()[0], 1)
        self.assertEqual(db.execute("SELECT count(*) FROM tab_requests").fetchone()[0], 0)
