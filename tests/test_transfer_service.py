"""Synthetic endpoint evidence only. No browser, capture or name lookup."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, replay_engine
import browserlink
import evidence
import transfer_service


APP = "Google Chrome"
IP = "8.8.8.8"
HOST = "sync.example"


class TransferServiceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="transfer-service-")
        self.addCleanup(folder.cleanup)
        self.e = replay_engine(folder.name)
        self.addCleanup(self.e.stop)
        self.e.browser.enabled = True
        self.db = self.e.db
        self.now = CLOCK + 120

    def send(self, at, *, ip=IP, app=APP, port=443, tx=25, elapsed=3):
        tick = CLOCK + at
        self.db.execute("INSERT OR IGNORE INTO readings(t,elapsed) VALUES(?,?)", (tick, elapsed))
        self.db.execute("INSERT OR IGNORE INTO detail_ticks VALUES(?)", (tick,))
        session = str(self.db.total_changes)
        self.db.execute(
            """INSERT INTO connections(id,first,last,pid,name,app,remote,rport,proto,scope)
               VALUES(?,?,?,17,'Worker',?,?,?,'TCP','Internet')""",
            (session, tick, tick, app, ip, port),
        )
        self.db.execute("INSERT INTO socket_delta VALUES(?,?,5,?)", (tick, session, tx))

    def event(self, at, host=HOST, *, ip=IP, port=443, app=APP, age=0):
        self.db.execute(
            """INSERT INTO browser_events(tick,t,ip,port,host,kind,source,app)
               VALUES(?,?,?,?,?,'site','source.example',?)""",
            (CLOCK + at, CLOCK + at - age, ip, port, host, app),
        )

    def service(self, app=APP, *, tx=None, end=None):
        ident = self.db.execute(
            "INSERT INTO notes(t,kind,app) VALUES(?,'upload',?)", (CLOCK, app)
        ).lastrowid
        with self.e.lock:
            report = evidence.investigation(self.e, self.now, {"id": ident})
            report["asOf"] = self.now
            peer = dict(report["peers"][0], route={"name": "Example Network"})
            if tx is not None:
                peer["tx"] = tx
            if end is not None:
                report["follow"]["end"] = end
            before = self.db.total_changes
            result = transfer_service.describe(self.e, report, peer)
            self.assertEqual(before, self.db.total_changes)
        self.assertFalse(result["uploadAttributed"])
        self.assertEqual(result["operator"], "Example Network")
        return result

    def test_periods_are_independent_and_never_assign_uploads_to_requests(self):
        for at, host in ((-60, "before.example"), (-57, HOST), (0, HOST),
                         (3, "storage.example"), (120, "storage.example"), (123, "later.example")):
            self.send(at, ip="::ffff:" + IP)
            self.event(at, host)
        result = self.service()
        for key, host in (("during", HOST), ("follow", "storage.example")):
            part = result[key]
            self.assertEqual((part["state"], part["hosts"]), ("observed", [host]))
            self.assertEqual((part["matchedTicks"], part["totalTicks"]), (2, 2))
        self.assertNotIn("source.example", json.dumps(result))

    def test_requires_same_family_ip_port_and_transmit_poll(self):
        self.send(-6, tx=0)
        self.event(-6)
        self.send(0)
        self.event(-3)
        self.event(0, app=browserlink.LEGACY_APP)
        self.event(0, ip="1.1.1.1")
        self.event(0, port=8443)
        self.event(0, IP)
        self.event(0, "bad/name")
        self.event(0, "future.example", age=-1)
        token = "a" * 24
        self.db.execute(
            "INSERT INTO tab_requests VALUES(?,?,?,?,?,'source.example',?,777,'h2')",
            (APP, token, token, token, CLOCK, HOST),
        )
        part = self.service()["during"]
        self.assertEqual((part["state"], part["hosts"]), ("none", []))
        self.assertEqual((part["matchedTicks"], part["totalTicks"]), (0, 1))

    def test_no_browser_evidence_for_native_apps_or_when_inspector_is_off(self):
        self.send(0)
        self.event(0)
        self.send(0, app="Native")
        self.assertEqual(self.service("Native")["during"]["state"], "unsupported")
        self.e.browser.enabled = False
        result = self.service()
        self.assertEqual(result["during"]["state"], "disabled")
        self.assertNotIn(HOST, json.dumps(result))

    def test_parallel_sockets_multiple_hosts_and_pruned_competitors(self):
        self.send(0)
        self.event(0)
        self.send(0, tx=0)
        self.assertEqual(self.service()["during"]["state"], "shared")
        self.event(0, "another.example")
        part = self.service()["during"]
        self.assertEqual(set(part["hosts"]), {HOST, "another.example"})
        self.assertEqual((part["matchedTicks"], part["totalTicks"]), (1, 1))
        self.send(3)
        self.event(3)
        self.db.execute("INSERT INTO browser_clips VALUES(?,?,?,?, '',1)", (CLOCK + 3, APP, IP, 443))
        self.assertEqual(self.service()["follow"]["state"], "shared")

    def test_missing_detail_and_unmatched_sends_cannot_strengthen_a_match(self):
        self.send(-6)
        self.event(-6, "invalid.example")
        self.db.execute("DELETE FROM detail_ticks WHERE t=?", (CLOCK - 6,))
        self.send(-3)
        self.send(0)
        self.event(0)
        part = self.service()["during"]
        self.assertEqual((part["state"], part["hosts"]), ("partial", [HOST]))
        self.assertEqual((part["matchedTicks"], part["totalTicks"]), (1, 2))

    def test_time_gaps_and_missing_port_matches_surface_as_partial(self):
        self.send(-9, elapsed=12)
        self.event(-9, "stale.example")
        self.send(-6)
        self.event(-6, "old.example", age=4)
        self.send(0)
        self.send(0, port=8443)
        self.event(0)
        part = self.service()["during"]
        self.assertEqual((part["state"], part["hosts"]), ("partial", [HOST]))
        self.assertEqual((part["matchedTicks"], part["totalTicks"]), (1, 3))

    def test_discard_observations_when_bytes_change_or_endpoint_limit_is_hit(self):
        for at in (-3, 0):
            self.send(at)
            self.event(at)
        part = self.service(tx=75)["during"]
        self.assertEqual((part["state"], part["hosts"]), ("partial", []))
        with patch.object(transfer_service, "MAX_DELTAS", 1):
            part = self.service()["during"]
        self.assertEqual((part["state"], part["hosts"]), ("partial", []))
        self.assertTrue(part["truncated"])

    def test_malformed_followup_cannot_expand_the_case(self):
        self.send(0)
        self.send(3)
        self.event(3)
        self.assertNotIn(HOST, json.dumps(self.service(end=self.now + 1)))

    def test_large_socket_counters_are_not_rounded_or_summed_in_sqlite(self):
        self.send(0, tx=2**62)
        self.send(0, tx=2**62)
        self.event(0)
        self.assertEqual(self.service()["during"]["state"], "shared")

    def test_do_not_disclose_names_before_retention_or_across_case_boundaries(self):
        self.e.retention = self.now - (CLOCK - 3)
        self.send(-3)
        self.event(-3, "expired.example", age=1)
        self.event(-3)
        self.send(3)
        self.event(3, "previous.example", age=3)
        result = self.service()
        self.assertNotIn("expired.example", json.dumps(result))
        self.assertNotIn("previous.example", json.dumps(result))
        self.assertNotEqual(result["during"]["state"], "observed")

    def test_capping_host_display_never_makes_a_shared_endpoint_unique(self):
        self.send(0)
        for index in range(12):
            self.event(0, f"host-{index}.example")
        part = self.service()["during"]
        self.assertEqual(part["state"], "shared")
        self.assertEqual(len(part["hosts"]), transfer_service.HOST_LIMIT)
        self.assertTrue(part["truncated"])
