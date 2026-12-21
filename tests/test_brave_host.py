"""Test only local synthetic Chrome frames and a disposable receiver."""

import base64
import errno
import hashlib
import json
import os
from pathlib import Path
import runpy
import socket
import sqlite3
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, call, patch

DIR = Path(__file__).resolve().parents[1] / "scope"
HOST = DIR / "brave_host"
APP = "Brave Browser"
EXT = "mcfgfbcobllidefogjblgbkkjbemmnen"
ORIGIN = "chrome-extension://" + EXT + "/"
OK = struct.pack("=I", 4) + b"true"
NO_SITE = struct.pack("=I", 13) + b'{"site":null}'


def frame(payload):
    data = json.dumps(payload).encode()
    return struct.pack("=I", len(data)) + data


def event(**changes):
    item = dict(t=int(time.time()), ip="1.1.1.1", port=443, host="media.example",
                source="news.example", kind="site")
    item.update(changes)
    return item


def transport(**changes):
    item = event()
    del item["ip"]
    item["signal"] = "ERR_CERT_DATE_INVALID"
    item.update(changes)
    return item


class NativePortTests(unittest.TestCase):
    def setUp(self):
        # Keep AF_UNIX paths below Darwin's 104-byte limit.
        temporary = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        # A Python test process has no browser identity. Keep the stand-in
        # beside an unmodified copy of the helper, inside this test's bundle.
        bundle = self.home / "Resources"
        bundle.mkdir(mode=0o700)
        self.helper = bundle / HOST.name
        self.helper.write_bytes(HOST.read_bytes())
        self.helper.chmod(0o700)
        reader = bundle / "popup_site.py"
        reader.write_bytes((DIR / reader.name).read_bytes())
        reader.chmod(0o600)
        self.lookup = bundle / "browsers.py"
        self.lookup.write_text(f"def parent_app(): return {APP!r}\n")
        self.lookup.chmod(0o600)
        self.path = self.home / "Library/Application Support/MacScope/brave.sock"
        self.path.parent.mkdir(mode=0o700, parents=True)
        self.endpoint = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(self.endpoint.close)
        self.endpoint.settimeout(0.4)
        self.endpoint.bind(str(self.path))

    def launch(self, origin=ORIGIN):
        return subprocess.Popen(
            [str(self.helper), origin], cwd=self.home,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"HOME": str(self.home), "PATH": "/usr/bin:/bin"},
        )

    def invoke(self, data, origin=ORIGIN):
        with self.launch(origin) as proc:
            stdout, stderr = proc.communicate(data, timeout=4)
            self.assertEqual((proc.returncode, stderr), (0, b""))
            return stdout

    def receive(self):
        packet = self.endpoint.recv(4096)
        self.assertLessEqual(len(packet), 2000)
        envelope = json.loads(packet)
        self.assertEqual(set(envelope), {"app", "rows"})
        self.assertEqual(envelope["app"], APP)
        self.assertIsInstance(envelope["rows"], list)
        self.assertTrue(envelope["rows"])
        return envelope["rows"]

    def test_manifest(self):
        manifest = json.loads((DIR / "BraveSource/manifest.json").read_text())
        public = base64.b64decode(manifest["key"], validate=True)
        trans = str.maketrans("0123456789abcdef", "abcdefghijklmnop")
        self.assertEqual(hashlib.sha256(public).hexdigest()[:32].translate(trans), EXT)
        self.assertEqual(set(manifest["permissions"]), {"webRequest", "nativeMessaging"})
        self.assertEqual(set(manifest["host_permissions"]), {"https://*/*", "http://*/*"})
        self.assertEqual(manifest["incognito"], "not_allowed")
        self.assertEqual(manifest["version"], "1.5.1")
        self.assertIn("Sillage", manifest["name"])
        self.assertNotIn("content_scripts", manifest)
        self.assertTrue(os.access(HOST, os.X_OK))

    def test_real_helper_rejects_non_browser_parent(self):
        self.helper = HOST
        self.site_fixture()
        self.assertEqual(self.invoke(frame([event()])), b"")
        self.assertEqual(self.query(), b"")
        with self.assertRaises(socket.timeout):
            self.endpoint.recv(4096)

    def test_browser_lookup_must_be_a_trusted_sibling(self):
        self.lookup.chmod(0o666)
        self.assertEqual(self.invoke(frame([event()])), b"")
        outside = self.home / "browsers.py"
        self.lookup.rename(outside)
        outside.chmod(0o600)
        self.assertEqual(self.invoke(frame([event()])), b"")
        self.lookup.symlink_to(outside)
        self.assertEqual(self.invoke(frame([event()])), b"")
        with self.assertRaises(socket.timeout):
            self.endpoint.recv(4096)

    def test_unauthorized_or_missing_receiver(self):
        for origin in ("", "chrome-extension://" + "a" * 32 + "/", ORIGIN + "x"):
            self.assertEqual(self.invoke(frame([event()]), origin), b"")
        self.path.parent.chmod(0o755)
        self.assertEqual(self.invoke(frame([event()])), b"")
        self.path.parent.chmod(0o700)
        self.path.unlink()
        self.assertEqual(self.invoke(frame([event()])), b"")
        self.path.symlink_to("other.sock")
        self.assertEqual(self.invoke(frame([event()])), b"")
        with self.assertRaises(socket.timeout):
            self.endpoint.recv(4096)

    def test_measurement_port_is_explicit_bounded_and_keeps_only_finished_counts(self):
        row = dict(t=int(time.time()), profile="a"*24, tab="b"*24, request="c"*24,
                   site="store.example", host="assets.example", rx=1934, protocol="h2")
        start = frame({"action": "measure"})
        ready = frame({"measured": 0})
        self.assertEqual(self.invoke(frame([row])), OK * 2)
        self.assertEqual(self.invoke(start + frame([]) + frame([row])),
                         OK + ready * 2 + frame({"measured": 1}))
        self.assertEqual(self.receive(), [row])
        for bad in (dict(profile="work"), dict(tab=42), dict(request="X"*24),
                    dict(rx=True), dict(rx=0), dict(rx=2**40+1), dict(protocol="file"),
                    dict(site="router.local"), dict(host="1.1.1.1"), dict(host="x.example/path"),
                    dict(url="https://store.example/private"), dict(app="Google Chrome")):
            with self.subTest(bad=bad):
                self.assertEqual(self.invoke(start + frame([row, dict(row, **bad)])), OK + ready)
        with self.assertRaises(socket.timeout):
            self.endpoint.recv(4096)

    def test_measurement_heartbeat_cannot_follow_a_replaced_receiver(self):
        with self.launch() as proc:
            self.assertEqual(proc.stdout.read(len(OK)), OK)
            proc.stdin.write(frame({"action": "measure"}))
            proc.stdin.flush()
            reply = frame({"measured": 0})
            self.assertEqual(proc.stdout.read(len(reply)), reply)
            self.path.unlink()
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as other:
                other.bind(str(self.path))
                self.assertEqual(proc.communicate(frame([]), timeout=3), (b"", b""))

    def test_framing_and_repeated_batches(self):
        a = [event(), event(ip="2606:4700:4700::1111", source="a"*32, kind="extension")]
        b = [event(kind="unknown", source=""), event(kind="navigation", source="")]
        self.assertEqual(self.invoke(frame(a) + frame(b)), OK * 3)
        self.assertEqual(self.receive(), a)
        self.assertEqual(self.receive(), b)

    def test_untrusted_fields_and_no_metadata_leaks(self):
        bad = [
            event(app="Google Chrome"), event(app=APP),
            event(url="https://example.org/secret"), event(host="abc.example/path"),
            event(host="my.test?foo=secret"), event(source="me@foo.example"),
            event(kind="extension", source="wrong"), event(kind="unknown"), event(source=None),
            event(ip="10.0.0.1"), event(ip="::1"), event(ip="::ffff:127.0.0.1"),
            event(ip="224.1.2.3"), event(ip="fe80::1%en0"), event(host="localhost"),
            event(host="office.local"), event(host="10.1.2.3"), event(source="192.168.1.1"),
            event(host="127.1"), event(source="printer.lan"), event(host="company"),
            event(port=-1), event(port=True), event(port=65536), event(t=0), event(t=2**40),
        ]
        clean = event()
        self.assertEqual(self.invoke(frame(bad + [clean])), 2 * OK)
        self.assertEqual(self.receive(), [clean])

    def test_transport_allowlist_and_mixed_delivery(self):
        labels = [
            "ERR_CERT_COMMON_NAME_INVALID", "ERR_CERT_DATE_INVALID", "ERR_CERT_AUTHORITY_INVALID",
            "ERR_CERT_CONTAINS_ERRORS", "ERR_CERT_NO_REVOCATION_MECHANISM",
            "ERR_CERT_UNABLE_TO_CHECK_REVOCATION", "ERR_CERT_REVOKED", "ERR_CERT_INVALID",
            "ERR_CERT_WEAK_SIGNATURE_ALGORITHM", "ERR_CERT_WEAK_KEY",
            "ERR_CERT_NAME_CONSTRAINT_VIOLATION", "ERR_CERT_VALIDITY_TOO_LONG",
            "ERR_CERT_KNOWN_INTERCEPTION_BLOCKED", "ERR_SSL_PROTOCOL_ERROR",
            "ERR_SSL_VERSION_OR_CIPHER_MISMATCH", "ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN",
            "HTTP_RESPONSE", "HTTP_REDIRECT",
        ]
        rows = [transport(signal=signal) for signal in labels]
        rows.insert(2, event())
        rows.append(transport(source="a" * 32, kind="extension", port=8443))
        self.assertEqual(self.invoke(frame(rows)), 2 * OK)
        received = []
        while len(received) < len(rows):
            received.extend(self.receive())
        self.assertEqual(received, rows)

    def test_invalid_signals_and_raw_data_are_discarded(self):
        bad = [
            transport(signal=x) for x in (
                None, [], {}, 9000, "ok", "ERR_CERT_DATE_INVALID\n", "ERR_SSL_MADE_UP",
                "net::ERR_CERT_DATE_INVALID", "ERR_CERT_DATE_INVALID details",
                "HTTP_RESPONSE extra", "ERR_CERT_END", "ERR_CERT_SELF_SIGNED_LOCAL_NETWORK",
            )
        ] + [
            transport(app="Google Chrome"), transport(app=APP),
            transport(ip="1.1.1.1"), transport(host="1.1.1.1"), transport(source="2606:4700:4700::1111"),
            transport(host="test.local"), transport(host="192.168.1.1"),
            transport(host="test.example/sensitive"), transport(host="media.example?query"),
            transport(source="user@invalid.example"), transport(kind="unknown"),
            transport(redirectUrl="http://hidden.example/path"), transport(headers=["cookies"]),
            transport(statusCode=302), transport(error="secret"), transport(tabId=1),
        ]
        clean = transport(signal="HTTP_REDIRECT")
        self.assertEqual(self.invoke(frame(bad + [clean])), 2 * OK)
        self.assertEqual(self.receive(), [clean])

    def test_invalid_or_truncated_frames(self):
        for item in (b"\x02", struct.pack("=I", 65537), struct.pack("=I", 0),
                     struct.pack("=I", 2) + b"xx", frame([event()] * 65),
                     frame([]), frame([event()])[:-1]):
            self.assertEqual(self.invoke(item), OK)
        with self.assertRaises(socket.timeout):
            self.endpoint.recv(4096)

    def test_large_batch_under_datagram_limit(self):
        rows = [event(host=("q" * 56 + ".") * 4 + "example", port=i + 1) for i in range(64)]
        with self.launch() as proc:
            self.assertEqual(proc.stdout.read(len(OK)), OK)
            data = frame(rows)
            for chunk in (data[:1], data[1:5], data[5:]):
                proc.stdin.write(chunk)
                proc.stdin.flush()
            found = []
            while len(found) < len(rows):
                found.extend(self.receive())
            self.assertEqual(found, rows)
            self.assertEqual(proc.communicate(timeout=4), (OK, b""))

    def test_only_rejected_datagrams_retry_within_one_frame_deadline(self):
        deliver = runpy.run_path(str(HOST))["deliver"]
        relay = Mock()
        full = OSError(errno.ENOBUFS, "Receive queue full")
        relay.send.side_effect = [1, full, 1, 1]
        deliver(relay, [b"a", b"b", b"c"])
        self.assertEqual(relay.send.call_args_list, [call(b"a"), call(b"b"), call(b"b"), call(b"c")])

        relay.reset_mock()
        relay.send.side_effect = [full, 1, full]
        with patch.object(time, "monotonic", side_effect=[0, 0.01, 1]):
            with self.assertRaises(OSError) as caught:
                deliver(relay, [b"a", b"b", b"c"])
        self.assertEqual(caught.exception.errno, errno.ENOBUFS)
        self.assertEqual(relay.send.call_args_list, [call(b"a"), call(b"a"), call(b"b")])

        relay.reset_mock()
        relay.send.side_effect = [OSError(errno.ECONNREFUSED, "Receiver closed")]
        with self.assertRaises(OSError):
            deliver(relay, [b"a", b"b"])
        relay.send.assert_called_once_with(b"a")

    def test_closed_receiver(self):
        with self.launch() as proc:
            self.assertEqual(proc.stdout.read(len(OK)), OK)
            self.endpoint.close()
            self.assertEqual(proc.communicate(frame([event()]), timeout=4), (b"", b""))

    def site_fixture(self):
        # Disposable database with two independent sites sharing one IP.
        path = self.path.parent / "history.sqlite"
        db = sqlite3.connect(path)
        path.chmod(0o600)
        now = int(time.time()) - 1
        try:
            with db:
                db.executescript("""
                    CREATE TABLE prefs(key TEXT PRIMARY KEY,val INTEGER);
                    INSERT INTO prefs VALUES('brave',1),('retention',3600);
                    CREATE TABLE browser_events(tick,t,ip,port,host,kind,source,app);
                    CREATE TABLE connections(id,app,scope,remote,rport);
                    CREATE TABLE socket_delta(t,session,rx,tx);
                    CREATE TABLE detail_ticks(t);
                    CREATE TABLE readings(t);
                    CREATE TABLE settings(key,value);
                    CREATE TABLE transport_events(t,tick,host,port,kind,source,signal,pattern,app);
                    INSERT INTO connections VALUES('abc','Brave Browser','Internet','8.8.8.8',443);
                """)
                db.execute("INSERT INTO detail_ticks VALUES(?)", (now,))
                db.execute("INSERT INTO readings VALUES(?)", (now,))
                db.execute("INSERT INTO socket_delta VALUES(?,'abc',125,20)", (now,))
                db.executemany("INSERT INTO browser_events VALUES(?,?,'8.8.8.8',443,?,'site',?,?)", (
                    (now, now, "assets.example", "store.example", APP),
                    (now, now, "unrelated.example", "other.example", APP),
                    (now, now, "other-browser.example", "store.example", "Google Chrome"),
                ))
        finally:
            db.close()
        return path

    def query(self, host="store.example", **kwargs):
        request = dict(action="site", host=host)
        request.update(kwargs)
        return self.invoke(frame(request))

    def test_site_is_exact_one_shot_read_only_and_isolated(self):
        path = self.site_fixture()
        before = path.read_bytes()
        # The working directory of the process must not control imports.
        (self.home / "popup_site.py").write_text("raise RuntimeError('wrong module')\n")
        (self.home / "browsers.py").write_text("raise RuntimeError('wrong module')\n")
        request = frame(dict(action="site", host="store.example"))
        reply = self.invoke(request + frame([event()]))
        self.assertTrue(reply.startswith(OK))
        length, = struct.unpack_from("=I", reply, len(OK))
        body = reply[len(OK) + 4:]
        self.assertEqual(length, len(body))
        self.assertLessEqual(length, 128 * 1024)
        parsed = json.loads(body)
        self.assertEqual(set(parsed), {"site"})
        self.assertIsInstance(parsed["site"], dict)
        self.assertEqual(parsed["site"]["host"], "store.example")
        self.assertTrue(parsed["site"]["enabled"])
        self.assertIn(b"assets.example", body)
        self.assertNotIn(b"other-browser.example", body)
        self.assertNotIn(b"unrelated.example", body)
        self.assertNotIn(b"other.example", body)
        self.assertNotIn(str(self.home).encode(), body)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(list(path.parent.glob("history.sqlite-*")), [])
        with self.assertRaises(socket.timeout):
            self.endpoint.recv(4096)

    def test_reject_non_dns_or_unexpected_site_queries(self):
        self.site_fixture()
        null = OK + NO_SITE
        for host in (None, False, [], "localhost", "x.local", "127.0.0.1", "8.8.8.8",
                     "127.1", "0x7f.0x1", "2606:4700:4700::1111", "*", "A.com",
                     "store.example.", "a.example?q", "user@store.example", "https://store.example",
                     "store.example:443", "site.example\n", "a" * 64 + ".example"):
            with self.subTest(host=host):
                self.assertEqual(self.query(host), null)
        for unexpected in (dict(sql="SELECT 1"), dict(action="lookup"), dict(path="other.sqlite"),
                           dict(app="Google Chrome"), dict(app=APP)):
            self.assertEqual(self.query(**unexpected), null)
        duplicate = b'{"action":"site","host":"other.example","host":"store.example"}'
        self.assertEqual(self.invoke(struct.pack("=I", len(duplicate)) + duplicate), null)
        padded = b'{"action":"site","host":"store.example"}'.ljust(1025)
        self.assertEqual(self.invoke(struct.pack("=I", len(padded)) + padded), null)
        self.assertEqual(self.invoke(frame([event()]) + frame({"action":"site", "host":"store.example"})),
                         OK + null)

    def test_site_query_only_and_reply_size_boundary(self):
        self.site_fixture()
        module = self.helper.with_name("popup_site.py")
        module.write_text(
            "def read_site(db, host, now, app):\n"
            f"    assert app == {APP!r}\n"
            "    assert db.execute('PRAGMA query_only').fetchone()[0] == 1\n"
            "    assert db.in_transaction\n"
            "    return dict(enabled=True, host=host, data='x' * "
            "(130000 if host == 'store.example' else 132000))\n"
        )
        module.chmod(0o600)
        reply = self.query()
        length, = struct.unpack_from("=I", reply, len(OK))
        body = reply[len(OK) + 4:]
        self.assertEqual(length, len(body))
        self.assertEqual(len(json.loads(body)["site"]["data"]), 130000)
        self.assertEqual(self.query("large.example"), OK + NO_SITE)
        module.chmod(0o666)
        self.assertEqual(self.query(), OK + NO_SITE)
        target = self.home / "outside.py"
        module.rename(target)
        target.chmod(0o600)
        module.symlink_to(target)
        self.assertEqual(self.query(), OK + NO_SITE)

    def test_disabled_or_insecure_history_is_unavailable(self):
        null = OK + NO_SITE
        self.assertEqual(self.query(), null)
        path = self.site_fixture()
        path.chmod(0o644)
        self.assertEqual(self.query(), null)
        path.chmod(0o600)
        journal = path.with_name(path.name + "-journal")
        journal.symlink_to(self.home / "missing")
        self.assertEqual(self.query(), null)
        journal.unlink()
        private = self.home / "private.sqlite"
        path.rename(private)
        path.symlink_to(private)
        self.assertEqual(self.query(), null)
        path.unlink()
        private.rename(path)
        db = sqlite3.connect(path)
        try:
            db.execute("BEGIN EXCLUSIVE")
            self.assertEqual(self.query(), null)
            db.rollback()
            with db:
                db.execute("UPDATE prefs SET val=0 WHERE key='brave'")
        finally:
            db.close()
        self.assertEqual(self.query(), null)
        path.write_bytes(b"corrupted")
        self.assertEqual(self.query(), null)

    def test_stopped_receiver_after_ready_cannot_return_history(self):
        self.site_fixture()
        with self.launch() as proc:
            self.assertEqual(proc.stdout.read(len(OK)), OK)
            self.endpoint.close()
            stdout, stderr = proc.communicate(frame({"action":"site", "host":"store.example"}), timeout=4)
            self.assertEqual(stderr, b"")
            self.assertEqual(stdout, NO_SITE)


if __name__ == "__main__":
    unittest.main()
