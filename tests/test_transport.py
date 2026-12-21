"""Offline transport policy, classification and retention tests."""

import json
import sqlite3
import sys
import unittest
from collections import deque
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import browserlink
import transport

CLOCK = 1800000000
CERT = "ERR_CERT_DATE_INVALID"
TLS = "ERR_SSL_PROTOCOL_ERROR"
BRAVE = "Brave Browser"
CHROME = "Google Chrome"


def observation(seconds=0, signal=CERT, host="service.example", **kwargs):
    row = {
        "t": CLOCK + seconds,
        "signal": signal,
        "host": host,
        "port": 80 if signal == "HTTP_RESPONSE" else 443,
        "kind": "site",
        "source": "origin.example",
    }
    return dict(row, **kwargs)


class TransportTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        self.db.executescript(
            """
            CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE notes(id INTEGER PRIMARY KEY,t INTEGER,kind TEXT,app TEXT,title TEXT,body TEXT,level TEXT,reviewed INTEGER DEFAULT 0);
            """
            + transport.SCHEMA
        )
        self.live, self.retention = True, 604800
        self.browser = SimpleNamespace(
            enabled=True,
            signals=deque(),
            status=lambda: {"enabled": self.browser.enabled},
        )
        self.now = CLOCK

    def rows(self, sql, args=()):
        return [dict(r) for r in self.db.execute(sql, args)]

    def val(self, sql, args=()):
        r = self.db.execute(sql, args).fetchone()
        return r[0] if r else None

    def push(self, seconds, *rows):
        self.now = CLOCK + seconds
        # Simulate the receiver adding its trusted app after wire validation.
        attributed = [{"app": BRAVE, **r} if type(r) is dict else r for r in rows]
        with self.db:
            return transport.observe(self, self.now, attributed)

    def set_options(self, **settings):
        return transport.configure(self, {"settings": settings})["settings"]

    def report(self, **q):
        before = self.db.total_changes
        r = transport.report(self, self.now, q)
        json.dumps(r, allow_nan=False)
        self.assertEqual(before, self.db.total_changes)
        return r

    def notes(self):
        return self.rows("SELECT * FROM notes WHERE kind='transport' ORDER BY t,id")

    def test_validation_is_closed_and_strict(self):
        for signal in transport.SIGNALS:
            self.assertTrue(transport.valid(observation(signal=signal), CLOCK))
        self.assertTrue(
            transport.valid(observation(kind="extension", source="a" * 32), CLOCK)
        )
        self.assertTrue(
            transport.valid(observation(-8, kind="navigation", source=""), CLOCK)
        )
        self.assertTrue(transport.valid(observation(kind="unknown", source=""), CLOCK))
        self.assertFalse(transport.valid(observation(-1), CLOCK, CLOCK))
        invalid = [
            None,
            [],
            {},
            observation(1),
            observation(-9),
            observation(kind="extension", source=browserlink.EXT),
            observation(kind="extension", source="z" * 32),
            observation(kind="unknown"),
            observation(source="http://bad.example/a/b?c=secret"),
            observation(host="8.8.8.8"),
            observation(host="::1"),
            observation(host="192.168.0.1"),
            observation(host="intranet.local"),
            observation(host="https://a.example/path"),
            observation(host="www.a.example?key"),
            observation(host="www.a.example#fragment"),
            observation(source="8.8.4.4"),
            observation(port=False),
            observation(port=0),
            observation(port=65536),
            observation(port=443.1),
            observation(t=True),
            observation(t=1.0),
            observation(signal="ERR_CERT_UNRECOGNIZED"),
            observation(signal="net::" + TLS),
            observation(signal=[]),
            observation(kind={}),
            observation(source=None),
            observation(url="http://origin.example/"),
            observation(body="data"),
            observation(ip="8.8.8.8"),
        ]
        for row in invalid:
            with self.subTest(row=row):
                self.assertFalse(transport.valid(row, CLOCK))
        self.assertEqual(self.push(0, *invalid), 0)
        self.assertEqual(self.report()["total"], 0)

    def test_gating_controls_retain_evidence_and_clear_pending(self):
        self.browser.enabled = False
        self.assertEqual(self.push(0, observation()), 0)
        self.live = False
        self.browser.enabled = True
        self.assertEqual(self.push(0, observation()), 0)
        self.live = True
        self.assertEqual(
            self.push(0, observation(), observation(signal="HTTP_RESPONSE")), 1
        )
        self.browser.signals.append(observation())
        self.set_options(cert=False, tls=False, redirect=False)
        self.assertFalse(self.browser.signals)
        self.assertEqual(
            self.push(
                1, observation(1), observation(1, TLS), observation(1, "HTTP_REDIRECT")
            ),
            0,
        )
        self.assertEqual(self.report()["total"], 1)
        self.set_options(enabled=False, http=True)
        self.assertEqual(self.push(3, observation(3, "HTTP_RESPONSE")), 0)
        reset = transport.configure(self, {"reset": True})
        self.assertEqual(reset["settings"], transport.DEFAULTS)
        self.set_options(alerts=False)
        self.push(6, observation(6, "HTTP_REDIRECT"))
        self.assertEqual(self.report()["counts"]["flagged"], 1)
        self.assertEqual(self.notes(), [])

    def test_unknown_or_missing_browser_is_not_assumed_to_be_brave(self):
        self.assertFalse(transport.valid(observation(app=CHROME), CLOCK))
        self.assertEqual(transport.observe(self, CLOCK, [observation()]), 0)
        for app in (None, "", "Other browser", "Google Chrome Helper", [], 1):
            with self.subTest(app=app):
                self.assertEqual(self.push(0, observation(app=app)), 0)
                if app != "":
                    with self.assertRaises(ValueError):
                        self.report(browser=app)
        self.assertEqual(self.report()["total"], 0)

    def test_simultaneous_alerts_keep_distinct_browsers_and_cooldowns(self):
        redirect = observation(signal="HTTP_REDIRECT")
        chrome = dict(redirect, app=CHROME)
        self.assertEqual(self.push(0, redirect, redirect, chrome, chrome), 2)
        notes = {note["app"]: note for note in self.notes()}
        self.assertEqual(set(notes), {BRAVE, CHROME})
        self.assertEqual(self.report(browser="")["total"], 2)
        self.assertEqual(self.report()["selectedBrowser"], "")
        for app, note in notes.items():
            page = self.report(browser=app, filter="flagged")
            self.assertEqual(page["browsers"], list(browserlink.APPS))
            self.assertEqual(page["selectedBrowser"], app)
            self.assertEqual((page["total"], page["filteredTotal"]), (1, 1))
            self.assertEqual(page["counts"]["redirect"], 1)
            self.assertEqual(page["counts"]["flagged"], 1)
            (row,) = page["rows"]
            self.assertEqual((row["app"], row["note"]), (app, note["id"]))
            self.assertEqual(transport.evidence(self, note, self.now)["rows"], [row])
        self.push(
            1,
            observation(1, "ERR_CERT_REVOKED"),
            observation(1, "HTTP_REDIRECT", app=CHROME),
        )
        self.push(2, observation(2, "ERR_CERT_REVOKED", app=CHROME))
        self.assertEqual([r["app"] for r in self.notes()[2:]], [BRAVE, CHROME])
        self.assertEqual(self.report(browser=BRAVE)["total"], 2)
        self.assertEqual(self.report(browser=CHROME)["total"], 3)
        self.db.execute(
            "INSERT INTO notes(t,app,kind) VALUES(?,?,'cpu')", (self.now, CHROME)
        )
        transport.erase(self)
        self.assertEqual(self.report()["total"], 0)
        self.assertFalse(self.notes())
        self.assertEqual(self.val("SELECT COUNT(*) FROM notes"), 1)

    def test_repeat_cache_and_alert_evidence_are_browser_scoped(self):
        self.push(0, observation(0, TLS))
        self.push(1, observation(1, TLS), observation(1, TLS, app=CHROME))
        self.push(2, observation(2, TLS), observation(2, TLS, app=CHROME))
        (note,) = self.notes()
        self.assertEqual(note["app"], BRAVE)
        self.assertEqual(self.report(browser=CHROME)["counts"]["flagged"], 0)
        proof = transport.evidence(self, note, self.now)
        self.assertEqual(proof["total"], 3)
        self.assertTrue(all(r["app"] == BRAVE for r in proof["rows"]))
        other = dict(note, app=CHROME)
        self.assertEqual(transport.evidence(self, other, self.now)["total"], 0)
        context = transport.evidence(self, dict(other, kind="burst"), self.now)
        self.assertEqual(context["total"], 2)
        self.assertTrue(all(r["app"] == CHROME for r in context["rows"]))
        self.db.execute("UPDATE notes SET app=? WHERE id=?", (CHROME, note["id"]))
        self.assertIsNone(self.report(browser=BRAVE, filter="flagged")["rows"][0]["note"])

    def test_certificate_clusters_require_the_same_browser(self):
        self.push(0, observation(), observation(app=CHROME, host="second.example"))
        self.push(1, observation(1, host="third.example"))
        self.assertFalse(self.notes())
        self.push(
            2,
            observation(2, host="fourth.example"),
            observation(2, host="third.example", app=CHROME),
        )
        (note,) = self.notes()
        self.assertEqual(note["app"], BRAVE)
        proof = transport.evidence(self, note, self.now)
        self.assertEqual((proof["pattern"], proof["total"]), ("cluster", 3))
        self.assertTrue(all(r["app"] == BRAVE for r in proof["rows"]))

    def test_http_response_cannot_follow_a_different_browsers_failure(self):
        self.set_options(http=True)
        self.push(0, observation(0, TLS))
        self.push(1, observation(1, "HTTP_RESPONSE", app=CHROME))
        self.assertFalse(self.notes())
        self.push(2, observation(2, TLS, app=CHROME))
        self.push(3, observation(3, "HTTP_RESPONSE", app=CHROME))
        (note,) = self.notes()
        self.assertEqual(note["app"], CHROME)
        proof = transport.evidence(self, note, self.now)
        self.assertEqual((proof["pattern"], proof["total"]), ("fallback", 2))
        self.assertTrue(all(r["app"] == CHROME for r in proof["rows"]))

    def test_mixed_datagram_keeps_only_matching_fields_for_each_channel(self):
        companion = browserlink.Link(Path("unused"))
        ordinary = observation(ip="8.8.8.8")
        del ordinary["signal"]
        frame = [
            ordinary,
            observation(),
            observation(path="/"),
            observation(-2),
            observation(1),
        ]
        normal, signals = browserlink.decode_packet(
            json.dumps(dict(app=CHROME, rows=frame)).encode("ascii"), CLOCK + 1, CLOCK
        )
        companion.signals.extend(signals)
        self.assertEqual(
            normal,
            [(CLOCK, "8.8.8.8", 443, "service.example", "site", "origin.example", CHROME)],
        )
        self.assertEqual(companion.drain_signals(CLOCK), [observation(app=CHROME)])
        self.assertEqual(companion.drain_signals(CLOCK + 3), [observation(1, app=CHROME)])
        self.assertFalse(companion.signals)

    def test_invalid_options_and_corrupt_preferences_fail_closed(self):
        for values in [
            {"window": 29},
            {"hosts": 1},
            {"hosts": 21},
            {"repeat": 3.2},
            {"repeat": True},
            {"enabled": 1},
            {"http": "yes"},
            {"probe": True},
            {"tls": False, "window": 1801},
        ]:
            with self.assertRaises(ValueError):
                self.set_options(**values)
            self.assertEqual(transport.settings(self), transport.DEFAULTS)
        with self.db:
            self.db.execute("INSERT INTO settings VALUES('transport','broken')")
        self.assertFalse(transport.settings(self)["enabled"])
        self.assertEqual(self.push(0, observation()), 0)

    def test_repeat_by_distinct_seconds_window_host_and_category(self):
        self.set_options(window=30, repeat=3)
        self.assertEqual(
            self.push(
                0, observation(), observation(), observation(source="other.example")
            ),
            2,
        )
        self.push(1, observation(1, TLS))
        self.push(10, observation(10))
        self.push(30, observation(30))
        self.assertEqual(self.notes(), [])
        self.push(31, observation(31))
        (note,) = self.notes()
        self.assertNotIn("example", json.dumps(note))
        self.assertEqual(note["t"], CLOCK + 31)
        self.set_options(window=100, cert=False)
        proof = transport.evidence(self, note, self.now)
        self.assertEqual(proof["pattern"], "repeat")
        self.assertEqual(proof["window"], 30)
        self.assertEqual([r["t"] - CLOCK for r in proof["rows"]], [31, 30, 10])
        self.assertEqual(proof["rows"][0]["note"], note["id"])
        self.assertEqual(proof["rows"][0]["noteTime"], note["t"])

    def test_cluster_is_distinct_certificate_hostnames_only(self):
        self.push(0, observation())
        self.push(
            3,
            observation(3, CERT, "sub.service.example"),
            observation(3, TLS, "another.example"),
        )
        self.assertFalse(self.notes())
        self.push(6, observation(5, CERT, "second.example"))
        (note,) = self.notes()
        self.assertEqual(note["t"], CLOCK + 6)
        proof = transport.evidence(self, note, self.now)
        self.assertEqual(proof["pattern"], "cluster")
        self.assertEqual(proof["total"], 3)
        self.assertEqual(len({row["host"] for row in proof["rows"]}), 3)
        self.push(9, observation(4, CERT, "late.example"))
        self.assertEqual(transport.evidence(self, note, self.now), proof)

    def test_http_requires_opt_in_and_strictly_later_same_host_response(self):
        self.set_options(http=True, window=30)
        self.push(0, observation(0, TLS), observation(0, "HTTP_RESPONSE"))
        self.push(1, observation(1, "HTTP_RESPONSE", "other.example"))
        self.push(30, observation(30, "HTTP_RESPONSE"))
        self.assertEqual(self.notes(), [])
        self.push(33, observation(33, "HTTP_RESPONSE"), observation(32, CERT))
        (note,) = self.notes()
        proof = transport.evidence(self, note, self.now)
        self.assertEqual(proof["pattern"], "fallback")
        self.assertEqual([r["signal"] for r in proof["rows"]], ["HTTP_RESPONSE", CERT])
        self.assertNotIn("service.example", note["body"])

    def test_noisy_origin_cannot_hide_hosts_that_explain_cluster(self):
        self.push(0, observation(), observation(host="second.example"))
        noisy = [
            observation(3, CERT, "third.example", source=f"site{i}.example")
            for i in range(100)
        ]
        self.push(3, *noisy)
        (note,) = self.notes()
        self.set_options(window=900)
        proof = transport.evidence(self, note, self.now)
        self.assertEqual(proof["total"], 102)
        self.assertTrue(proof["truncated"])
        self.assertEqual(proof["rows"][0]["note"], note["id"])
        self.assertEqual(proof["rows"][0]["window"], 300)
        self.assertEqual(len({r["host"] for r in proof["rows"]}), 3)

    def test_direct_warnings_priority_and_independent_cooldown(self):
        self.push(0, observation(0, "HTTP_REDIRECT"))
        self.push(3, observation(3, "HTTP_REDIRECT"))
        self.assertEqual(len(self.notes()), 1)
        self.push(
            6,
            observation(6, "ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN"),
            observation(6, "ERR_CERT_REVOKED"),
        )
        self.assertEqual(len(self.notes()), 2)
        proof = transport.evidence(self, self.notes()[-1], self.now)
        self.assertEqual(proof["pattern"], "revoked")
        self.assertEqual(proof["total"], 1)
        self.push(9, observation(9, "ERR_CERT_KNOWN_INTERCEPTION_BLOCKED"))
        self.assertEqual(
            transport.evidence(self, self.notes()[-1], self.now)["pattern"],
            "interception",
        )
        self.push(1801, observation(1801, "HTTP_REDIRECT"))
        self.assertEqual(len(self.notes()), 4)

    def test_report_filters_counts_pagination_context_and_detached_note(self):
        self.push(0, *[observation(0, TLS, f"h{i}.example") for i in range(65)])
        self.push(2, observation(2, "HTTP_REDIRECT"))
        page = self.report()
        self.assertEqual(page["total"], 66)
        self.assertEqual(page["counts"]["flagged"], 1)
        self.assertTrue(page["hasMore"])
        self.assertEqual(len(page["rows"]), 60)
        self.assertEqual(len(self.report(offset=60)["rows"]), 6)
        self.assertEqual(self.report(filter="flagged")["filteredTotal"], 1)
        self.assertEqual(
            self.report(filter="tls", search="H9.Example")["filteredTotal"], 1
        )
        self.assertEqual(self.report(span=1)["total"], 1)
        self.assertEqual(self.report(search="' OR 1=1--")["filteredTotal"], 0)
        self.assertEqual(self.report(search="h9")["counts"]["tls"], 65)
        other = {"app": "Example", "kind": "spread", "t": self.now, "id": 7}
        self.assertIsNone(transport.evidence(self, other, self.now))
        nearby = transport.evidence(self, dict(other, app=BRAVE), self.now)
        self.assertEqual(nearby["window"], 60)
        self.assertEqual(nearby["total"], 66)
        self.assertTrue(nearby["truncated"])
        self.db.execute("DELETE FROM notes")
        self.db.execute(
            "INSERT INTO notes(t,kind,app) VALUES(?,'first','Example')", (self.now,)
        )
        self.assertIsNone(self.report()["rows"][0]["note"])

    def test_expiry_cap_and_companion_erase_keep_other_notes(self):
        self.push(0, observation(0, "HTTP_REDIRECT"))
        (note,) = self.notes()
        self.retention = 3600
        self.now = CLOCK + 3601
        self.assertEqual(self.report()["total"], 0)
        self.assertEqual(transport.evidence(self, note, self.now)["rows"], [])
        transport.cleanup(self, self.now - self.retention)
        self.assertEqual(self.val("SELECT COUNT(*) FROM transport_events"), 0)
        with patch.object(transport, "CAP", 2):
            self.push(3602, observation(3602), observation(3602, TLS))
            self.push(3603, observation(3603))
        self.assertEqual(self.report()["total"], 1)
        self.db.execute(
            "INSERT INTO notes(t,kind,app) VALUES(?,'cpu','Brave Browser')", (self.now,)
        )
        transport.erase(self)
        self.assertEqual(self.notes(), [])
        self.assertEqual(self.report()["total"], 0)
        self.assertEqual(self.val("SELECT COUNT(*) FROM notes"), 1)

    def test_batch_rollback_and_caller_transaction_integrity(self):
        self.db.execute("""CREATE TEMP TRIGGER reject BEFORE INSERT ON notes
             BEGIN SELECT RAISE(ABORT,'simulated storage failure'); END""")
        self.db.execute("BEGIN")
        self.db.execute("INSERT INTO settings VALUES('other','{}')")
        with self.assertRaises(sqlite3.IntegrityError):
            transport.observe(self, CLOCK, [observation(0, "HTTP_REDIRECT", app=BRAVE)])
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(self.val("SELECT COUNT(*) FROM transport_events"), 0)
        self.assertEqual(self.val("SELECT COUNT(*) FROM settings"), 1)
        self.db.rollback()


if __name__ == "__main__":
    unittest.main()
