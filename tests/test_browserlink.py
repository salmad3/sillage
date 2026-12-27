"""End-to-end test of the optional Site Inspector link using only disposable fixtures.

The test home, application support tree, host registration, engine history and
UNIX socket are all temporary. No browser or collector is started.
"""

import json
import os
import plistlib
from pathlib import Path
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, engine, flow, process, sample
import browserlink as link

CHROME = "Google Chrome"


def response(t, **overrides):
    row = dict(t=t, ip="8.8.8.8", port=443, host="assets.example",
               source="editor.example", kind="site")
    row.update(overrides)
    return row


def encode(items):
    return json.dumps(items, separators=(",", ":")).encode("ascii")


class EnvelopeTests(unittest.TestCase):
    def test_delayed_writer_keeps_events_for_later_polls(self):
        b = link.History()
        b.enabled = True
        rows, _ = link.decode_packet(encode(dict(app=CHROME, rows=[response(CLOCK)])), CLOCK, 0)
        b.pending.extend(rows)
        for queue in (b.requests, b.signals):
            queue.extend([dict(t=CLOCK), dict(t=CLOCK + 30)])
        with patch.object(link.time, "time", return_value=CLOCK):
            for tick in (CLOCK - 30, CLOCK - 6):
                b.record(None, tick, [], tick == CLOCK - 6, 3)
                self.assertEqual(list(b.pending), rows)
                self.assertEqual(b.drain_requests(tick), [])
                self.assertEqual(b.drain_signals(tick), [])
            self.assertEqual(b.drain_requests(CLOCK), [dict(t=CLOCK)])
            self.assertEqual(b.drain_signals(CLOCK), [dict(t=CLOCK)])
            self.assertFalse(b.requests or b.signals)

    def test_browser_labels_survive_identical_response_batches(self):
        batch = [response(CLOCK)]
        for app in link.APPS:
            with self.subTest(app=app):
                packet = encode(dict(app=app, rows=batch))
                rows, _ = link.decode_packet(packet, CLOCK, CLOCK - 6)
                self.assertEqual([row[-1] for row in rows], [app])

    def test_untrusted_packets_and_response_fields(self):
        def parse(*items):
            return link.decode_packet(encode(dict(app=CHROME, rows=items)), CLOCK, CLOCK - 6)[0]

        for raw in (b"", b"\xff", b"x", b"{}", b"[]", b"[", b"[" * 2000,
                    b" " * 2049, encode(dict(app=CHROME, rows=[response(CLOCK)] * 65)),
                    encode([response(CLOCK)]), encode(dict(rows=[response(CLOCK)])),
                    encode(dict(app="Other", rows=[response(CLOCK)])),
                    encode(dict(app=CHROME, rows=[response(CLOCK)], extra=True))):
            self.assertEqual(link.decode_packet(raw, CLOCK, CLOCK - 6), ([], []))
        bad = [
            dict(t=CLOCK - 7), dict(t=CLOCK + 1), dict(t=False), dict(t=1.5),
            dict(ip="10.0.0.1"), dict(ip="::1"), dict(ip="::ffff:192.168.1.4"),
            dict(ip="fe80::5%en0"), dict(ip="ff02::1"), dict(ip="127.0.0.1"),
            dict(port=False), dict(port=-1), dict(port=65536), dict(port="80"),
            dict(host="x.local"), dict(host="intranet"), dict(host="127.0.0.1"),
            dict(host="x.home"), dict(source="x.localdomain"), dict(source="x.corp"),
            dict(source="https://user@example.org"), dict(source="foo.example/secret"),
            dict(host="user@example.org"), dict(host="foo.example?query=yes"),
            dict(source="192.168.1.4"), dict(host="x.y\n"), dict(source=None),
            dict(host="a" * 64 + ".com"), dict(kind="extension", source=link.EXT),
            dict(kind="extension", source="not-an-id"), dict(kind="navigation"),
            dict(kind="unknown"), dict(kind="bogus", source=""), dict(source=""),
            dict(app=CHROME), dict(path="/secret"), dict(headers=[]), dict(tabId=10),
        ]
        for changes in bad:
            with self.subTest(changes=changes):
                self.assertEqual(parse(dict(response(CLOCK), **changes)), [])
        good = [
            response(CLOCK - 6), response(CLOCK - 1, kind="extension", source="b" * 32),
            response(CLOCK, kind="navigation", source=""),
            response(CLOCK, ip="2606:4700:4700:0:0:0:0:1111", kind="unknown", source=""),
        ]
        rows = parse([], None, {}, False, *good)
        self.assertEqual([r[4] for r in rows], ["site", "extension", "navigation", "unknown"])
        self.assertEqual(rows[-1][1], "2606:4700:4700::1111")
        self.assertEqual(parse(response(CLOCK - 9)), [])

    def test_upgrade_preserves_history_once_and_allows_identical_browser_events(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript("""
            CREATE TABLE browser_events(tick,t,ip,port,host,kind,source,
                PRIMARY KEY(tick,t,ip,port,host,kind,source)) WITHOUT ROWID;
            INSERT INTO browser_events VALUES(5,4,'8.8.8.8',443,'assets.example','site','shop.example');
            CREATE TABLE transport_events(id INTEGER PRIMARY KEY,t,tick,host,port,kind,source,
                signal,category,pattern,window,note,noteTime, UNIQUE(t,host,port,kind,source,signal));
            CREATE INDEX transport_host ON transport_events(category,host,t);
            CREATE INDEX transport_note ON transport_events(note,noteTime);
            INSERT INTO transport_events VALUES(11,4,5,'assets.example',443,'site','shop.example',
                'ERR_CERT_DATE_INVALID','cert','repeat',300,7,5);
        """)
        link.initialize_schema(db)
        link.initialize_schema(db)
        self.assertEqual(db.execute("SELECT app,tick,t FROM browser_events").fetchall(),
                         [(link.LEGACY_APP, 5, 4)])
        self.assertEqual(db.execute("SELECT app,id,note,noteTime,pattern FROM transport_events").fetchall(),
                         [(link.LEGACY_APP, 11, 7, 5, "repeat")])
        db.execute("INSERT INTO browser_events SELECT tick,t,ip,port,host,kind,source,? FROM browser_events",
                   (CHROME,))
        db.execute("""INSERT INTO transport_events SELECT NULL,t,tick,host,port,kind,source,
                   signal,category,pattern,window,NULL,NULL,? FROM transport_events""", (CHROME,))
        for table in ("browser_events", "transport_events"):
            self.assertEqual(db.execute(f"SELECT count(DISTINCT app) FROM {table}").fetchone()[0], 2)
        self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_interrupted_upgrade_leaves_both_original_tables_intact(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript("""
            CREATE TABLE browser_events(tick,t,ip,port,host,kind,source);
            CREATE TABLE transport_events(t,category,host,note,noteTime);
        """)
        with self.assertRaises(sqlite3.Error):
            link.initialize_schema(db)
        for table in ("browser_events", "transport_events"):
            self.assertNotIn("app", {r[1] for r in db.execute(f"PRAGMA table_info({table})")})
        self.assertFalse(db.in_transaction)


class BrowserIdentityTests(unittest.TestCase):
    def test_browser_identity_requires_the_outer_bundle_and_main_executable(self):
        import browsers

        self.assertEqual(link.APPS, tuple(browsers.BROWSERS))
        with tempfile.TemporaryDirectory() as root:
            for app, (identifier, _) in browsers.BROWSERS.items():
                bundle = Path(root) / (app + ".app") / "Contents"
                bundle.mkdir(parents=True)
                executable = bundle / "MacOS" / app
                info = bundle / "Info.plist"
                info.write_bytes(plistlib.dumps(dict(CFBundleIdentifier=identifier, CFBundleExecutable=app)))
                self.assertEqual(browsers.browser_for_executable(executable), app)
                self.assertIsNone(browsers.browser_for_executable(executable.with_name("Helper")))
                info.write_bytes(plistlib.dumps(dict(CFBundleIdentifier="wrong", CFBundleExecutable=app)))
                self.assertIsNone(browsers.browser_for_executable(executable))
            self.assertIsNone(browsers.browser_for_executable("/usr/bin/python3"))


class BrowserLinkTests(unittest.TestCase):
    def setUp(self):
        from platforms import macos_browser

        self.native = macos_browser
        # A short home keeps the actual socket below Darwin's path limit.
        sandbox = tempfile.TemporaryDirectory(dir="/tmp", prefix="scope-link-")
        self.addCleanup(sandbox.cleanup)
        self.home = Path(sandbox.name)
        self.support = self.home / "Library/Application Support"
        self.base = self.support / "MacScope"
        self.now = CLOCK
        self.received = 0
        clock = SimpleNamespace(time=lambda: max(self.now, self.received))
        for swap in (
            patch.dict(os.environ, HOME=str(self.home)),
            patch.object(Path, "home", return_value=self.home),
            patch.object(engine, "now", lambda: self.now),
            patch.object(link, "time", clock),
            patch.object(self.native, "time", clock),
        ):
            swap.start()
            self.addCleanup(swap.stop)
        self.e = None
        self.addCleanup(self.shutdown)
        self.open_engine()

    def shutdown(self):
        if self.e is not None:
            self.e.stop()
            self.e = None

    def open_engine(self):
        self.shutdown()
        self.e = engine.Engine(self.base)
        self.b = self.e.browser
        # Check isolation before every setup, including app relaunch.
        self.assertEqual(self.b.registration, self.support /
                         "Google/Chrome/NativeMessagingHosts/local.macscope.brave.json")
        self.assertEqual(self.b.path, self.base / "brave.sock")

    def ask(self, action, **params):
        return self.e.handle(dict(action=action, **params))

    def enable(self):
        status = self.ask("braveLink", enabled=True)
        self.assertTrue(status["enabled"])
        self.assertEqual(status["listening"], self.e.live)
        self.assertFalse(status["error"])

    def tick(self, *flows, valid=True):
        self.now += 3
        data = sample(self.now, processes=[process(link.LEGACY_APP)], flows=list(flows))
        data["sources"] = {"network": valid}
        self.e.ingest(data)

    def queue(self, when, app=link.LEGACY_APP, **kwargs):
        rows, _ = link.decode_packet(encode(dict(app=app, rows=[response(when, **kwargs)])), when, 0)
        self.assertEqual(len(rows), 1)
        self.b.pending.extend(rows)

    def count(self):
        return self.e.val("SELECT COUNT(*) FROM browser_events")

    def first_note(self):
        return self.e.val("SELECT id FROM notes WHERE kind='first' AND app=?", (link.LEGACY_APP,))

    def test_default_registration_and_relaunch(self):
        self.assertFalse(self.ask("snapshot")["brave"]["enabled"])
        self.assertFalse(self.b.path.exists())
        self.assertFalse(self.b.folder.exists())
        self.assertFalse(self.b.registration.parent.exists())
        for invalid in (0, 1, None, "yes", [], {}):
            with self.assertRaises(ValueError):
                self.ask("braveLink", enabled=invalid)
        self.assertFalse(self.b.registration.exists())
        self.enable()
        self.assertTrue(self.b.registered())
        manifest = json.loads(self.b.registration.read_text())
        self.assertEqual(manifest["name"], "local.macscope.brave")
        self.assertEqual(manifest["description"], "Sillage · Site Inspector")
        self.assertEqual(json.loads((self.b.folder / "manifest.json").read_text())["name"],
                         manifest["description"])
        self.assertEqual(manifest["type"], "stdio")
        self.assertEqual(manifest["path"], str(self.native.ROOT / "brave_host"))
        self.assertEqual(manifest["allowed_origins"], ["chrome-extension://" + link.EXT + "/"])
        for name in self.native.FILES:
            self.assertEqual((self.b.folder / name).read_bytes(),
                             (self.native.ROOT / "BraveSource" / name).read_bytes())
        for path in (self.base, self.b.path, self.b.registration, self.b.folder,
                     self.b.folder / "worker.js", self.base / "history.sqlite"):
            self.assertFalse(stat.S_IMODE(path.stat().st_mode) & 0o077)
        self.assertTrue(self.b.path.is_socket())
        self.open_engine()
        self.assertTrue(self.b.status()["listening"])
        self.ask("braveLink", enabled=False)
        self.assertFalse(self.b.path.exists())
        self.assertFalse(self.b.registration.exists())
        self.open_engine()
        self.assertFalse(self.b.enabled)
        self.assertFalse(self.b.path.exists())

    def test_registration_follows_existing_browser_roots_and_preserves_unrelated_files(self):
        edge = self.support / "Microsoft Edge"
        edge.mkdir()
        file = edge / "NativeMessagingHosts" / (self.native.HOST + ".json")
        self.enable()
        self.assertEqual(file.read_bytes(), self.b.registration.read_bytes())
        self.assertFalse((self.support / "Chromium").exists())
        self.b.registration.unlink()
        self.open_engine()
        self.assertTrue(self.b.status()["listening"])
        self.ask("braveLink", enabled=False)
        self.assertFalse(file.exists())
        file.write_text("{}")
        with self.assertRaises(ValueError):
            self.enable()
        self.assertFalse(self.b.registration.exists())
        self.ask("braveLink", enabled=False)
        self.assertEqual(file.read_text(), "{}")
        (self.support / "Chromium").symlink_to(edge)
        file.unlink()
        with self.assertRaises(ValueError):
            self.enable()
        self.assertFalse(file.exists())

    def test_parallel_browser_transfers_and_alerts_match_only_their_own_app(self):
        self.enable()
        self.tick()
        for app, host in ((link.LEGACY_APP, "brave.example"), (CHROME, "chrome.example"),
                          ("Chromium", "no-socket.example")):
            self.queue(self.now + 2, app=app, host=host)
        self.tick(flow(link.LEGACY_APP), dict(flow(CHROME, pid=18, delta=700), lport=24025))
        self.assertEqual(self.count(), 2)
        self.assertEqual(self.ask("siteTraffic")["summary"]["assigned"]["traffic"], 1600)
        for app, host, total in ((link.LEGACY_APP, "brave.example", 600), (CHROME, "chrome.example", 1000)):
            source, = self.ask("transportReport", browser=app)["sources"]
            self.assertEqual((source["app"], source["host"]), (app, host))
            self.assertEqual(self.ask("siteTraffic", browser=app)["summary"]["assigned"]["traffic"], total)
            case = self.b.matches(self.e, dict(t=self.now, app=app), [
                dict(scope="Internet", remote="8.8.8.8", ports=[443], rx=300, tx=300)
            ])
            self.assertEqual([r["host"] for r in case["matches"]], [host])
        self.assertEqual(self.ask("transportReport", browser="Chromium")["sources"], [])

    def test_native_helper_to_case_and_privacy(self):
        # The real executable checks wall-clock freshness independently.
        self.now = int(time.time()) - 6
        self.enable()
        self.tick()
        row = response(self.now + 2)
        self.received = row["t"]
        payload = encode([row, row, response(self.now + 1, port=80, host="unmatched.example"),
                          response(self.now + 1, url="https://unused.example/private")])
        manifest = json.loads(self.b.registration.read_text())
        # This fixture runs under Python. Substitute only the browser lookup
        # in a disposable sibling module, leaving the host script unchanged.
        helper = self.home / "brave_host"
        helper.write_bytes(Path(manifest["path"]).read_bytes())
        helper.chmod(0o700)
        (self.home / "browsers.py").write_text(f"def parent_app(): return {link.LEGACY_APP!r}\n")
        result = subprocess.run(
            [str(helper), manifest["allowed_origins"][0]],
            cwd=self.home, env={"HOME": str(self.home), "PATH": "/usr/bin:/bin"},
            input=struct.pack("=I", len(payload)) + payload, capture_output=True, timeout=5,
        )
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        deadline = time.monotonic() + 2
        while self.b.last < row["t"] and time.monotonic() < deadline:
            time.sleep(.01)
        self.assertEqual(self.b.last, row["t"])
        self.tick(flow(link.LEGACY_APP))
        self.assertEqual(self.count(), 1)
        event = self.first_note()
        case = self.ask("eventDetail", note=event)
        match, = case["browser"]["matches"]
        self.assertEqual((match["source"], match["host"]), (row["source"], row["host"]))
        self.assertEqual((match["observations"], match["atEvent"]), (1, 1))
        self.assertEqual(match["last"], row["t"])
        self.assertFalse(self.e.val("SELECT reviewed FROM notes WHERE id=?", (event,)))
        columns = {r[1] for r in self.e.db.execute("PRAGMA table_info(browser_events)")}
        self.assertEqual(columns, {"tick", "t", "ip", "port", "host", "source", "kind", "app"})
        self.tick()
        self.assertFalse(self.b.pending)
        for action in ("snapshot", "triage", "history", "investigate"):
            encoded = json.dumps(self.ask(action))
            self.assertNotIn(row["source"], encoded)
            self.assertNotIn(row["host"], encoded)
        saved = (self.base / "history.sqlite").read_bytes()
        self.assertNotIn(b"unmatched.example", saved)
        self.assertNotIn(b"unused.example", saved)
        self.ask("braveLink", enabled=False)
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.first_note(), event)
        self.assertEqual(self.ask("eventDetail", note=event)["browser"]["matches"], [])
        self.assertNotIn(row["source"].encode(), (self.base / "history.sqlite").read_bytes())

    def test_pause_resume_clear_erase_and_unmatched_queue(self):
        self.ask("pause")
        self.enable()
        self.assertFalse(self.b.path.exists())
        self.ask("resume")
        self.tick()
        self.queue(self.now + 2)
        self.tick(flow(link.LEGACY_APP))
        self.assertEqual(self.count(), 1)
        event = self.first_note()
        self.queue(self.now + 1, host="before-pause.example")
        self.ask("pause")
        self.assertFalse(self.b.path.exists())
        self.assertFalse(self.b.pending)
        self.assertFalse(self.b.recent)
        self.assertEqual(self.b.last, 0)
        self.assertTrue(self.ask("eventDetail", note=event)["browser"]["matches"])
        self.ask("resume")
        self.assertTrue(self.b.path.is_socket())
        self.tick()
        self.tick(flow(link.LEGACY_APP))
        self.assertEqual(self.count(), 1)
        self.ask("clear")
        self.assertFalse(self.e.live)
        self.assertFalse(self.b.path.exists())
        self.assertEqual(self.count(), 0)
        self.assertIsNone(self.first_note())
        self.ask("resume")
        self.tick()
        self.queue(self.now + 1)
        self.tick(flow(link.LEGACY_APP))
        self.assertEqual(self.count(), 1)

    def test_only_transferring_brave_endpoint_and_corresponding_interval(self):
        self.enable()
        self.tick()
        self.queue(self.now + 2)
        self.tick(flow("Another app", pid=18), flow(link.LEGACY_APP, ip="1.1.1.1"),
                  flow(link.LEGACY_APP, port=8443), dict(flow(link.LEGACY_APP), drx=0, dtx=0))
        self.tick(flow(link.LEGACY_APP))
        self.assertEqual(self.count(), 0)
        # A reply arriving one poll late belongs to the earlier transfer.
        earlier = self.now
        self.queue(earlier - 1, kind="extension", source="p" * 32)
        self.tick()
        self.assertEqual(self.count(), 1)
        self.assertEqual(self.e.val("SELECT tick FROM browser_events"), earlier)
        peer = dict(remote="8.8.8.8", ports=[443], scope="Internet", rx=5, tx=0)
        note = dict(t=earlier, app=link.LEGACY_APP)
        def matches(at=earlier, **changes):
            return self.b.matches(self.e, dict(note, t=at), [dict(peer, **changes)])["matches"]
        self.assertTrue(matches())
        # Even a simultaneous socket match cannot explain a connection
        # warning. Only rows attached by transport.evidence can do that.
        self.assertEqual(
            self.b.matches(self.e, dict(note, kind="transport"), [peer])["matches"],
            [],
        )
        self.assertTrue(
            self.b.matches(self.e, dict(note, kind="spread"), [peer])["matches"]
        )
        self.assertFalse(matches(at=earlier - 1))
        self.assertFalse(matches(at=earlier + 60))
        self.assertFalse(matches(ports=[80]))
        self.assertFalse(matches(remote="1.1.1.1"))
        self.assertFalse(matches(scope="Private"))
        self.assertFalse(matches(rx=0))
        self.assertIsNone(self.b.matches(self.e, dict(note, app="Other"), [peer]))
        self.queue(self.now + 1)
        self.tick(flow(link.LEGACY_APP), valid=False)
        self.assertFalse(self.b.pending)
        self.assertFalse(self.b.recent)
        self.tick(flow(link.LEGACY_APP))
        self.assertEqual(self.count(), 1)

    def test_retention_never_resurrects_expired_hosts_and_cap_is_bounded(self):
        self.enable()
        self.tick()
        for i in range(4):
            self.queue(self.now + 1, host=f"h{i}.example")
            self.tick(flow(link.LEGACY_APP))
        self.assertEqual(self.count(), 4)
        with patch.object(link, "CAP", 2):
            self.e.clean(self.now)
        self.assertEqual(self.count(), 2)
        self.assertEqual(self.e.val("SELECT MIN(host) FROM browser_events"), "h2.example")
        self.now += 3605
        self.ask("retention", seconds=3600)
        self.assertEqual(self.count(), 0)
        self.ask("retention", seconds=engine.WEEK)
        self.assertEqual(self.count(), 0)

    def test_retention_keeps_surviving_observations_at_inclusive_cutoff(self):
        cutoff = self.now
        for tick, age, host, port, app in (
            (-1, 0, "old.example", 443, CHROME),
            (0, 0, "edge.example", 443, CHROME),
            (1, 2, "expired.example", 443, CHROME),
            (1, 0, "partial.example", 443, CHROME),
            (1, 1, "other-port.example", 80, CHROME),
            (1, 1, "other-browser.example", 443, link.LEGACY_APP),
        ):
            self.e.db.execute("INSERT INTO browser_events VALUES(?,?,?,?,?,?,?,?)", (
                cutoff + tick, cutoff + tick - age, "8.8.8.8", port, host, "site", host, app,
            ))
        self.b.prune(self.e.db, cutoff)
        self.assertEqual({r[0] for r in self.e.db.execute("SELECT host FROM browser_events")},
                         {"edge.example", "partial.example", "other-port.example", "other-browser.example"})
        clip, = self.e.db.execute("SELECT * FROM browser_clips")
        self.assertEqual(tuple(clip), (cutoff + 1, CHROME, "8.8.8.8", 443, "conflict", 1))
        self.b.prune(self.e.db, cutoff + 2)
        self.assertEqual(self.e.val("SELECT count(*) FROM browser_clips"), 0)

    def test_clipped_endpoint_flags_follow_cap_clear_and_disable(self):
        self.ask("pause")
        self.enable()
        for action in ("clear", "disable", "cap"):
            for tick, t in ((0, -1), (0, 0), (1, 1)):
                self.e.db.execute("INSERT INTO browser_events VALUES(?,?,?,?,?,?,?,?)", (
                    self.now + tick, self.now + t, "8.8.8.8", 443, "store.example", "site",
                    "old.example" if t < 0 else "store.example", CHROME,
                ))
            self.b.prune(self.e.db, self.now)
            self.assertEqual(self.e.val("SELECT count(*) FROM browser_clips"), 1)
            if action == "cap":
                with patch.object(link, "CAP", 1):
                    self.b.prune(self.e.db, self.now)
                self.assertEqual(self.count(), 1)
            elif action == "clear":
                self.ask("clear")
            else:
                self.ask("braveLink", enabled=False)
            self.assertEqual(self.e.val("SELECT count(*) FROM browser_clips"), 0)

    def test_unrelated_ports_cannot_displace_an_alert_endpoint(self):
        self.enable()
        self.tick()
        for i in range(401):
            self.queue(self.now + 2, host=f"h{i}.example", port=80)
        self.queue(self.now + 2, host="z.example")
        self.tick(flow(link.LEGACY_APP, port=80), dict(flow(link.LEGACY_APP), lport=12345))
        self.assertEqual(self.count(), 402)
        result = self.b.matches(self.e, dict(app=link.LEGACY_APP, t=self.now), [
            dict(remote="8.8.8.8", ports=[80], scope="Internet", rx=0, tx=0),
            dict(remote="::ffff:8.8.8.8", ports=[443], scope="Internet", rx=3, tx=0, arrived=True),
            dict(remote="8.8.8.8", ports=[8443], scope="Internet", rx=1, tx=0),
        ])
        self.assertEqual([(m["host"], m["appeared"]) for m in result["matches"]], [("z.example", True)])
        self.assertFalse(result["truncated"])

    def test_read_time_expiry_missing_detail_and_query_limits(self):
        self.enable()
        self.tick()
        for i in range(401):
            self.queue(self.now + 2, host=f"h{i}.example")
        self.tick(flow(link.LEGACY_APP))
        note = dict(t=self.now, app=link.LEGACY_APP)
        peer = dict(remote="8.8.8.8", ports=[443], scope="Internet", rx=3, tx=0, arrived=True)
        result = self.b.matches(self.e, note, [peer], now=self.now)
        self.assertEqual(len(result["matches"]), 100)
        self.assertTrue(result["truncated"])
        self.assertTrue(all(m["appeared"] for m in result["matches"]))
        filtered = self.b.matches(self.e, note, [dict(peer, ports=[80])], now=self.now)
        self.assertFalse(filtered["matches"])
        self.assertFalse(filtered["truncated"])
        # The note tick is still retained but the browser timestamp already
        # expired. The reader must protect this interval before the next prune.
        cutoff = self.now + self.e.retention
        self.assertFalse(self.b.matches(self.e, note, [peer], now=cutoff)["matches"])
        self.assertTrue(self.b.matches(self.e, note, [peer], now=cutoff - 1)["matches"])
        with self.e.db:
            self.e.db.execute("DELETE FROM detail_ticks WHERE t=?", (self.now,))
        self.assertFalse(self.b.matches(self.e, note, [peer], now=self.now)["matches"])

    def test_move_or_upgrade_only_matching_app_and_description(self):
        f = self.b.registration
        f.parent.mkdir(parents=True)
        for app, description in (
            ("Sillage.app", "Sillage · Site Inspector"),
            ("Wireglass.app", "Wireglass · Site Inspector"),
            ("MacScope.app", "MacScope · Brave Sources"),
        ):
            with self.subTest(app=app):
                previous = self.home / "old apps" / app / "Contents/Resources/brave_host"
                old = dict(self.b.manifest(), path=str(previous), description=description)
                f.write_text(json.dumps(old))
                self.assertFalse(self.b.registered())
                self.assertTrue(self.b.registered(moved=True))
                self.enable()
                self.assertEqual(json.loads(f.read_text()), self.b.manifest())
                self.assertTrue(self.b.registered())
                self.ask("braveLink", enabled=False)
                self.assertFalse(f.exists())

    def test_unrelated_or_mismatched_registration_cannot_be_replaced_or_removed(self):
        f = self.b.registration
        f.parent.mkdir(parents=True)
        path = "/archive/Wireglass.app/Contents/Resources/brave_host"
        old = dict(self.b.manifest(), path=path, description="Wireglass · Site Inspector")
        other = "chrome-extension://" + "b" * 32 + "/"
        for change in (
            dict(allowed_origins=[other]),
            dict(allowed_origins=old["allowed_origins"] + [other]),
            dict(name="another.host"), dict(type="other"), dict(extra=True),
            dict(description="Sillage · Site Inspector"),
            dict(description="MacScope · Brave Sources"),
            dict(path=path.replace("Wireglass", "MacScope")),
            dict(path=path.replace("Wireglass", "Sillage")),
            dict(path=path.replace("Wireglass", "NotWireglass")),
            dict(path=path[1:]), dict(path="/../" + path[1:]),
            dict(path="/bad\x00" + path), dict(path=path + ".old"), dict(path=None),
        ):
            with self.subTest(change=change):
                data = encode(dict(old, **change))
                f.write_bytes(data)
                self.assertFalse(self.b.registered(moved=True))
                with self.assertRaisesRegex(ValueError, "different native host"):
                    self.ask("braveLink", enabled=True)
                self.assertFalse(self.b.folder.exists())
                self.ask("braveLink", enabled=False)
                self.assertEqual(f.read_bytes(), data)

    def test_different_registration_and_unsafe_targets_untouched(self):
        f = self.b.registration
        f.parent.mkdir(parents=True)
        f.write_text('{"name":"another.host"}')
        with self.assertRaises(ValueError):
            self.ask("braveLink", enabled=True)
        self.assertEqual(json.loads(f.read_text()), {"name": "another.host"})
        self.assertFalse(self.b.enabled)
        self.assertFalse(self.b.path.exists())
        f.unlink()
        self.b.folder.mkdir()
        sentinel = self.home / "sentinel"
        sentinel.write_text("untouched")
        (self.b.folder / "worker.js").symlink_to(sentinel)
        with self.assertRaises(ValueError):
            self.ask("braveLink", enabled=True)
        self.assertEqual(sentinel.read_text(), "untouched")
        self.assertFalse(f.exists())
        self.assertFalse(self.b.enabled)

    def test_unavailable_receiver_and_failed_record_preserve_monitor(self):
        self.b.path.write_text("other")
        failed = self.ask("braveLink", enabled=True)
        self.assertFalse(failed["listening"])
        self.assertTrue(failed["error"])
        self.assertEqual(self.b.path.read_text(), "other")
        self.tick()
        self.b.path.unlink()
        self.enable()
        with patch.object(self.b, "record", side_effect=sqlite3.OperationalError("busy")):
            self.tick(flow(link.LEGACY_APP))
        self.assertTrue(self.b.error)
        self.assertEqual(self.count(), 0)
        self.assertTrue(self.first_note())
        self.assertEqual(self.e.val("SELECT COUNT(*) FROM readings"), 2)
        self.assertTrue(self.ask("snapshot")["live"])


if __name__ == "__main__":
    unittest.main()
