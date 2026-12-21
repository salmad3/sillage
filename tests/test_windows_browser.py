"""Synthetic checks for the Windows host, including privacy and browser scope."""

from collections import deque
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import browserlink
from platforms.windows import browser, browsers, system


CHROME = "Google Chrome"
OTHER = "Microsoft Edge"
RELAY = r"C:\local\SiteInspector.exe"
ORIGIN = "chrome-extension://" + browserlink.EXT + "/"
SITE = "portal.example"


def event(now):
    return dict(t=now, kind="site", source=SITE, host="stream.example", ip="8.8.8.8", port=443)


def measurement(now):
    return dict(t=now, profile="a" * 24, tab="b" * 24, request="c" * 24, site=SITE,
                host="stream.example", rx=800, protocol="h3")


def history(base):
    now = int(time.time())
    db = sqlite3.connect(base / "history.sqlite")
    try:
        browserlink.initialize_schema(db)
        db.executescript("""
            CREATE TABLE prefs(key TEXT PRIMARY KEY, val INTEGER);
            INSERT INTO prefs VALUES('brave',1);
            CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE detail_ticks(t INTEGER PRIMARY KEY);
            CREATE TABLE connections(id TEXT PRIMARY KEY, app TEXT, scope TEXT, remote TEXT, rport INTEGER);
            CREATE TABLE socket_delta(t INTEGER, session TEXT, rx INTEGER, tx INTEGER,
                PRIMARY KEY (t,session)) WITHOUT ROWID;
        """)
        db.execute("INSERT INTO detail_ticks VALUES (?)", (now,))
        for i, (app, count) in enumerate(((CHROME, 503), (OTHER, 700))):
            db.execute("INSERT INTO connections VALUES(?,?,'Internet','8.8.8.8',443)", (str(i), app))
            db.execute("INSERT INTO socket_delta VALUES(?,?,?,2)", (now, str(i), count))
            db.execute("INSERT INTO browser_events VALUES(?,?,'8.8.8.8',443,?,'site',?,?)",
                       (now, now, f"stream{i}.example", SITE, app))
        db.commit()
    finally:
        db.close()


class Channel:
    pid = 123

    def __init__(self, *items):
        self.stop = threading.Event()
        self.messages = deque(items)
        self.answers = []

    def receive(self, _timeout):
        if not self.messages:
            raise EOFError
        msg = self.messages.popleft()
        return msg if type(msg) is bytes else json.dumps(msg).encode()

    def send(self, data):
        self.answers.append(json.loads(data))


@patch.dict(os.environ, {"ProgramFiles": r"C:\Programs", "SystemRoot": r"C:\Windows"})
class ProcessTests(unittest.TestCase):
    def test_match_install_paths_only(self):
        for name, label in browsers._IMAGES.items():
            path = "c:\\programs\\" + name
            self.assertEqual(browsers.browser_for_executable(path.upper()), label)
            self.assertIn(label, browserlink.APPS)
            self.assertIsNone(browsers.browser_for_executable(r"C:\Downloads" + "\\" + name))
            self.assertIsNone(browsers.browser_for_executable(path + ".copy.exe"))

    def test_parent_chain_and_pid_reuse(self):
        chain = {10: (RELAY, 5, 2), 2: (r"C:\Windows\System32\cmd.exe", 4, 3),
                 3: (r"C:\Programs\Google\Chrome\Application\chrome.exe", 3, 1)}
        with patch.object(system, "identity", side_effect=chain.get):
            self.assertEqual(browsers.launcher_app(10, RELAY), CHROME)
            self.assertIsNone(browsers.launcher_app(10, RELAY + ".exe"))
            chain[2] = r"C:\Users\test\cmd.exe", 4, 3
            self.assertIsNone(browsers.launcher_app(10, RELAY))
            chain[10] = RELAY, 5, 3
            self.assertEqual(browsers.launcher_app(10, RELAY), CHROME)
            chain[3] = chain[3][0], 6, 1
            self.assertIsNone(browsers.launcher_app(10, RELAY))
            chain.pop(3)
            self.assertIsNone(browsers.launcher_app(10, RELAY))


class SessionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.link = browser.Link(self.base)
        self.addCleanup(self.link.stop)
        self.now = int(time.time())
        self.link.since = self.now - 2
        app = patch.object(browsers, "launcher_app", return_value=CHROME)
        self.launcher = app.start()
        self.addCleanup(app.stop)

    def stream(self, *items):
        channel = Channel(*items)
        try:
            self.link._serve(channel)
        except EOFError:
            pass
        return channel.answers

    def test_setup_is_opt_in(self):
        self.link.start()
        self.assertFalse(self.link.listening)
        self.assertFalse(list(self.base.iterdir()))
        self.assertEqual(self.link.manifest()["allowed_origins"], [ORIGIN])
        if browser.SOURCE.is_file():
            self.assertIn(ORIGIN, browser.SOURCE.read_text(encoding="utf-8"))
        else:
            self.assertIn(ORIGIN.encode("utf-16-le"), browser.PACKAGED.read_bytes())
        self.launcher.return_value = None
        self.assertEqual(self.stream([event(self.now)]), [])

    def test_release_setup_uses_packaged_relay_without_a_compiler(self):
        packaged = self.base / "bundled"
        packaged.write_bytes(b"test helper")
        installed = self.base / "installed"
        with patch.object(browser, "PACKAGED", packaged), patch.object(browser, "_compile") as compile_host:
            browser._install_helper(installed)
            compile_host.assert_not_called()
            self.assertEqual(installed.read_bytes(), packaged.read_bytes())
            packaged.unlink()
            browser._install_helper(installed)
            compile_host.assert_called_once_with(installed)

    def test_ordinary_stream_only_retains_valid_evidence_from_its_browser(self):
        row = event(self.now)
        notice = dict(row, signal="ERR_CERT_DATE_INVALID")
        del notice["ip"]
        rows = [row, notice, dict(row, app=OTHER), dict(row, path="/secret"),
                dict(row, source="router.local"), dict(row, ip="::ffff:8.8.8.8"),
                dict(row, t=self.now - 3), measurement(self.now)]
        self.assertEqual(self.stream(rows), [True, True])
        self.assertEqual(list(self.link.pending), [
            (self.now, "8.8.8.8", 443, "stream.example", "site", SITE, CHROME)
        ])
        self.assertEqual(self.link.drain_signals(self.now), [dict(notice, app=CHROME)])
        self.assertFalse(self.link.requests)

    def test_a_missing_tcp_counter_cannot_transfer_ownership_to_udp(self):
        self.link.enabled = True
        udp = dict(proto="UDP", measured=True, app=CHROME, scope="Internet",
                   remote="8.8.8.8", rport=443, drx=867, dtx=41)
        tcp = dict(udp, proto="TCP", measured=False, drx=0, dtx=0)
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        browserlink.initialize_schema(db)
        for browser, count in ((CHROME, 0), (OTHER, 1)):
            self.link.pending.clear()
            self.link.recent.clear()
            self.stream([event(self.now)])
            browserlink.History.record(self.link, db, self.now, [udp, dict(tcp, app=browser)], True, 3)
            self.assertEqual(db.execute("SELECT count(*) FROM browser_events").fetchone()[0], count)

    def test_precision_is_a_separate_opt_in_with_atomic_batches_and_gap_tracking(self):
        row = measurement(self.now)
        self.link.requests = deque(maxlen=1)
        for invalid in (dict(row, url="https://portal.example/private"),
                        dict(row, t=self.now - 4), event(self.now), dict(row, rx=-1)):
            with self.assertRaises(ValueError):
                self.stream({"action": "measure"}, [row, invalid])
            self.assertFalse(self.link.requests)
        second = dict(row, request="d" * 24)
        self.assertEqual(self.stream({"action": "measure"}, [], [row, second]),
                         [True, {"measured": 0}, {"measured": 0}, {"measured": 2}])
        self.assertEqual(self.link.request_gaps, {self.now})
        self.assertEqual(self.link.drain_requests(self.now), [dict(second, app=CHROME)])

    def test_cannot_switch_an_established_stream_or_duplicate_fields(self):
        for message in ({"action": "measure"}, {"action": "site", "host": SITE},
                        b'[{"host":"example.com","host":"elsewhere.com"}]', [{}] * 65):
            with self.assertRaises(ValueError):
                self.stream([event(self.now)], message)

    def test_popup_is_read_only_and_cannot_query_other_browsers(self):
        history(self.base)
        path = self.base / "history.sqlite"
        initial = path.read_bytes()
        query = {"action": "site", "host": SITE}
        answer = self.stream(query)[1]["site"]
        self.assertEqual((answer["host"], answer["rx"], answer["tx"]), (SITE, 503, 2))
        self.assertNotIn("stream1.example", json.dumps(answer))
        self.assertEqual(path.read_bytes(), initial)
        for host in ("localhost", "8.8.8.8", "a.0xff", "example.com/private", "router.lan"):
            self.assertEqual(self.stream(dict(query, host=host)), [True, {"site": None}])
        self.assertEqual(self.stream(dict(query, app=OTHER)), [True, {"site": None}])
        db = sqlite3.connect(path)
        db.execute("UPDATE prefs SET val=0")
        db.commit()
        db.close()
        self.assertEqual(self.stream(query), [True, {"site": None}])
        path.unlink()
        self.assertEqual(self.stream(query), [True, {"site": None}])
        self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
