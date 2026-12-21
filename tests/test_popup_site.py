"""Disposable, synthetic fixtures only. No browser, app, host process or real DB."""

import json
from pathlib import Path
import sqlite3
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import browserlink
import popup_site
import transport

NOW = 1800000000
BRAVE = "Brave Browser"
CHROME = "Google Chrome"
ACTIVE = "store.example"
DEST = "images.example"
IP = "8.8.8.8"

TABLES = """
CREATE TABLE prefs(key TEXT PRIMARY KEY, val INTEGER);
INSERT INTO prefs VALUES ('brave',1);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE readings(t INTEGER PRIMARY KEY);
CREATE TABLE detail_ticks(t INTEGER PRIMARY KEY);
CREATE TABLE connections(id TEXT PRIMARY KEY, app TEXT, scope TEXT, remote TEXT, rport INTEGER);
CREATE TABLE socket_delta(t INTEGER, session TEXT, rx INTEGER, tx INTEGER,
    PRIMARY KEY (t,session)) WITHOUT ROWID;
CREATE TABLE browser_events(tick INTEGER,t INTEGER,ip TEXT,port INTEGER,host TEXT,kind TEXT,source TEXT,
    app TEXT NOT NULL, PRIMARY KEY (tick,app,t,ip,port,host,kind,source)) WITHOUT ROWID;
CREATE TABLE transport_events(t INTEGER,tick INTEGER,host TEXT,port INTEGER,kind TEXT,source TEXT,
    signal TEXT,pattern TEXT,app TEXT NOT NULL);
"""


class PopupTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(TABLES)
        self.db.execute("PRAGMA trusted_schema=OFF")

    def query(self, host=ACTIVE, app=BRAVE):
        self.db.execute("PRAGMA query_only=ON")
        try:
            result = popup_site.read_site(self.db, host, NOW, app)
            self.assertEqual(result["host"], host)
            self.assertEqual((result["start"], result["end"]), (NOW - 299, NOW))
            self.assertEqual(len(result["series"]), 30)
            self.assertEqual(sum(result["series"]), result["rx"] + result["tx"])
            self.assertLessEqual(len(json.dumps(result, allow_nan=False)), 120 * 1024)
            if not result["truncated"]:
                for key in ("rx", "tx", "matches", "signals", "flags", "connections"):
                    self.assertEqual(sum(r[key] for r in result["rows"]), result[key])
            return result
        finally:
            self.db.execute("PRAGMA query_only=OFF")

    def sample(self, at=0, session="one", rx=120, tx=15, *, ip=IP, port=443,
               app=BRAVE, scope="Internet", detail=True):
        t = NOW + at
        if detail:
            self.db.execute("INSERT OR IGNORE INTO detail_ticks VALUES (?)", (t,))
        self.db.execute(
            "INSERT OR IGNORE INTO connections VALUES(?,?,?,?,?)", (session, app, scope, ip, port)
        )
        self.db.execute("INSERT INTO socket_delta VALUES(?,?,?,?)", (t, session, rx, tx))

    def event(self, at=0, host=DEST, source=ACTIVE, *, ip=IP, port=443, kind="site", age=0,
              app=BRAVE):
        t = NOW + at
        self.db.execute(
            "INSERT OR IGNORE INTO browser_events VALUES(?,?,?,?,?,?,?,?)",
            (t, t - age, ip, port, host, kind, source, app),
        )

    def signal(self, at=0, host=DEST, source=ACTIVE, *, port=443, kind="site",
               signal="ERR_CERT_DATE_INVALID", pattern="", app=BRAVE):
        t = NOW + at
        self.db.execute(
            "INSERT INTO transport_events VALUES(?,?,?,?,?,?,?,?,?)",
            (t, t, host, port, kind, source, signal, pattern, app),
        )

    def test_same_site_and_endpoint_in_two_browsers(self):
        self.sample()
        self.event()
        self.sample(session="chrome", rx=70, tx=2, app=CHROME)
        self.event(app=CHROME)
        self.signal(host="chrome.example", pattern="repeat", app=CHROME)
        brave = self.query()
        self.assertEqual((brave["matches"], brave["signals"], brave["flags"]), (1, 0, 0))
        self.assertEqual((brave["rx"], brave["tx"], brave["series"][-1]), (120, 15, 135))
        self.assertNotIn("chrome.example", json.dumps(brave))
        chrome = self.query(app=CHROME)
        self.assertEqual((chrome["matches"], chrome["signals"], chrome["flags"]), (1, 1, 1))
        self.assertEqual((chrome["rx"], chrome["tx"], chrome["series"][-1]), (70, 2, 72))
        self.event(source="competing.example", app=CHROME)
        self.assertEqual(self.query(), brave)
        shared = self.query(app=CHROME)
        self.assertEqual((shared["connections"], shared["sharedConnections"]), (0, 1))
        self.assertEqual(shared["series"], [0] * 30)
        self.assertNotIn("competing.example", json.dumps(shared))

    def test_clipped_endpoint_vetoes_only_its_own_browser_and_session(self):
        self.db.executescript(browserlink.SCHEMA)
        for app in (BRAVE, CHROME):
            for at in (-3, 0):
                self.sample(at, session=app, app=app)
                self.event(at, app=app)
        self.event(-3, source="old.example", age=1)
        browserlink.History.prune(self.db, NOW - 3)
        result = self.query()
        self.assertEqual((result["matches"], result["sharedConnections"], result["rx"]), (2, 1, 0))
        self.assertNotIn("old.example", json.dumps(result))
        self.assertEqual(self.query(app=CHROME)["rx"], 240)

    def test_no_fallback_to_another_browser(self):
        self.sample(app=CHROME)
        self.event()
        for app in (BRAVE, CHROME, "Unknown", "%"):
            with self.subTest(app=app):
                self.assertEqual(self.query(app=app)["rows"], [])
        self.sample(session="brave")
        self.signal()
        self.assertEqual(self.query(app=CHROME)["rows"], [])
        self.assertEqual(self.query(app="Unknown")["rows"], [])
        for app in ("", None, False, []):
            with self.subTest(app=app), self.assertRaises(ValueError):
                self.query(app=app)

    def test_only_exact_active_dns_and_opt_in(self):
        self.event()
        self.sample()
        self.signal(pattern="repeat")
        for bad in (
            "", None, 0, False, [], "store", "STORE.example", "store.example.", "store.example ",
            "x.local", "x.internal", "a.home.arpa", "x.lan", "127.0.0.1", "8.8.8.8",
            "2606:4700:4700::1111", "0x7f.0x1", "127.1", "*.example", ACTIVE + ":443",
            ACTIVE + "?key", "https://" + ACTIVE, "x@" + ACTIVE, "a" * 64 + ".example",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.query(bad)
        self.assertEqual(self.query("www." + ACTIVE)["total"], 0)
        self.db.execute("UPDATE prefs SET val=0")
        disabled = self.query()
        self.assertFalse(disabled["enabled"])
        self.assertEqual(disabled["rows"], [])
        self.assertEqual(disabled["signals"], 0)
        self.db.execute("DELETE FROM prefs")
        self.assertFalse(self.query()["enabled"])

    def test_buckets_use_poll_time_deltas_once_and_include_edges(self):
        for at in (-300, -299, -290, -289, -10, -9, 0, 1):
            self.sample(at, rx=10, tx=2)
            self.event(at)
        self.event(-289, age=1)
        self.event(-289, age=2)
        self.event(-289, age=2)
        self.sample(-3, rx=1000, tx=0)  # bytes without a matching response
        result = self.query()
        self.assertEqual((result["first"], result["last"]), (NOW - 299, NOW))
        self.assertEqual(result["matches"], 8)
        self.assertEqual((result["rx"], result["tx"], result["connections"]), (60, 12, 1))
        self.assertEqual(result["series"], [24, 12] + [0] * 26 + [12, 24])

    def test_no_cross_site_names_or_reused_session_attribution(self):
        self.event(-4)
        self.sample(-4)
        self.event(-2, "private.example", "other.example")
        self.sample(-2)
        self.event(0, ACTIVE, "other.example")
        self.event(0, "assets.example", "www." + ACTIVE)
        self.event(0, ACTIVE, "", kind="unknown")
        self.sample(0)
        self.signal(0, ACTIVE, "other.example", pattern="cluster")
        self.signal(0, "private.example", "other.example", pattern="interception")
        result = self.query()
        self.assertEqual(result["matches"], 1)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["sharedConnections"], 1)
        self.assertEqual((result["connections"], result["rx"], result["signals"]), (0, 0, 0))
        for name in ("other.example", "private.example", "assets.example", "www." + ACTIVE):
            self.assertNotIn(name, json.dumps(result))

    def test_navigation_and_active_initiator_only(self):
        self.event(-3, ACTIVE, "", kind="navigation")
        self.sample(-3)
        self.event(-2, ACTIVE, ACTIVE)
        self.sample(-2)
        self.event(0, "another.example", "", kind="navigation")
        self.sample(0, "other")
        self.signal(0, ACTIVE, "", kind="navigation", pattern="repeat")
        self.signal(0, "another.example", "", kind="navigation", pattern="cluster")
        result = self.query()
        self.assertEqual(result["navigations"], 1)
        self.assertEqual(result["flags"], 1)
        self.assertEqual(result["matches"], 2)
        self.assertEqual(result["connections"], 1)
        self.assertEqual((result["rx"], result["tx"]), (240, 30))
        self.assertNotIn("another.example", json.dumps(result))

    def test_parallel_sockets_and_multiple_destinations(self):
        self.sample(-3, "a")
        self.sample(-3, "b")
        self.event(-3)
        self.sample(0, "b")
        self.event(0)
        result = self.query()
        self.assertEqual(result["matches"], 2)
        self.assertEqual((result["connections"], result["sharedConnections"]), (1, 1))
        self.assertEqual((result["rx"], result["tx"]), (120, 15))
        self.event(0, "extra.example")
        result = self.query()
        self.assertEqual(result["matches"], 3)
        self.assertEqual((result["connections"], result["sharedConnections"]), (0, 2))
        self.assertEqual(result["tx"], 0)

    def test_only_positive_public_browser_deltas_with_details(self):
        for i, params in enumerate((
            {"ip": "1.1.1.1"}, {"app": "Other"}, {"scope": "Private"},
            {"rx": 0, "tx": 0}, {"detail": False}, {"port": 8443},
        )):
            self.sample(-i, str(i), **params)
            self.event(-i)
        self.assertFalse(self.query()["rows"])
        self.sample(-7, "ip4", ip="::ffff:8.8.8.8")
        self.event(-7)
        self.sample(-8, "ip6", ip="2606:4700:4700:0:0:0:0:1111")
        self.event(-8, ip="2606:4700:4700::1111")
        self.db.row_factory = None
        result = self.query()
        self.assertEqual(result["connections"], 2)
        self.assertEqual(result["rows"][0]["ips"], ["2606:4700:4700::1111", IP])

    def test_transport_history_bounds_settings_and_sampler(self):
        self.db.executemany("INSERT INTO readings VALUES(?)", [(NOW - 900,), (NOW - 4,), (NOW + 1,)])
        self.signal(-300)
        self.signal(-299, signal="ERR_CERT_REVOKED", pattern="revoked")
        for i in range(7):
            self.signal(-i, port=1230+i)
        self.signal(1)
        self.signal(signal="arbitrary text")
        self.signal(host="secret.example/path")
        self.signal(pattern="unknown custom rule")
        result = self.query()
        self.assertTrue(result["checks"])
        self.assertEqual(result["sampled"], NOW - 4)
        self.assertFalse(result["limitedChecks"])
        self.assertEqual(result["flags"], 1)
        self.assertEqual(result["signals"], 8)
        row = result["rows"][0]
        self.assertTrue(row["truncated"])
        self.assertEqual(row["ips"], [])
        self.assertEqual(len(row["ports"]), 5)
        self.assertEqual(len(row["events"]), 4)
        self.assertEqual(row["events"][0]["pattern"], "revoked")
        for saved, enabled, partial in (
            ('{"cert":false}', True, True), ('{"http":false}', True, False),
            ('{"enabled":false}', False, True), ('{"tls":"true"}', False, True),
            ('{"window":-1}', False, True), ('{', False, True),
        ):
            self.db.execute("INSERT OR REPLACE INTO settings VALUES('transport',?)", (saved,))
            result = self.query()
            self.assertEqual((result["checks"], result["limitedChecks"]), (enabled, partial))
            self.assertEqual(result["signals"], 8)

    def test_return_limits_and_full_totals(self):
        for i in range(78):
            dest = ("a" * 59 + ".") * 4 + str(i) + ".example"
            for j in range(6):
                ip = "2606:4700:4700::" + str(1000 + 10*i + j)
                self.sample(-j, f"{i}-{j}", ip=ip, port=8443-j)
                self.event(-j, dest, ip=ip, port=8443-j)
                self.signal(-j, dest, signal="ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN")
        self.signal(-7, "warning.example", pattern="pin", signal="ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN")
        result = self.query()
        self.assertTrue(result["truncated"])
        self.assertEqual(result["total"], 79)
        self.assertEqual(len(result["rows"]), 64)
        self.assertEqual(result["rows"][0]["host"], "warning.example")
        self.assertTrue(result["rows"][1]["truncated"])
        self.assertEqual(len(result["rows"][1]["ips"]), 5)
        self.assertEqual(result["rx"], 120 * 78 * 6)

    def test_signal_vocabulary_matches_engine(self):
        self.assertEqual(popup_site._SIGNALS, set(transport.SIGNALS))
        self.assertEqual(popup_site._PATTERNS, set(transport._ALERTS) | {""})


if __name__ == "__main__":
    unittest.main()
