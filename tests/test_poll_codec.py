"""Only measurements needed for history can cross a sampler restart."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import CLOCK, engine, flow, process, replay_engine, sample
import poll_codec


class PollCodecTests(unittest.TestCase):
    def test_replay_uses_the_original_socket_interval_for_app_rates(self):
        event = sample(CLOCK, flows=[flow(delta=300)])
        event.update(elapsed=4.2, socketElapsed=3, sources=dict(physicalRates=True))
        restored = poll_codec.unpack(poll_codec.pack(event))
        self.assertEqual(engine.aggregate(restored)["Example"]["up"], 100)
        self.assertEqual(engine.graph_point(restored)["coverage"], 4.2)
        event["socketElapsed"] = -1
        with self.assertRaises(ValueError):
            poll_codec.pack(event)

    def test_replay_preserves_history_without_keeping_live_fields(self):
        private = "not-for-history"
        task = dict(process(), lifetime="133000000000000001", path=private, command=private)
        socket = dict(flow(), lifetime=task["lifetime"], id="tcp1", rtt=None, tx=984499338, path=private)
        event = sample(CLOCK + 3, [task], [socket], [private])
        event.update(browser=private, sources=dict(networkRates=True, physicalRates=True, extra=private))
        event["system"]["extra"] = event["interfaces"][0]["name"] = private
        packed = poll_codec.pack(event)
        for excluded in (private, str(socket["tx"])):
            self.assertNotIn(excluded.encode(), zlib.decompress(packed))
        restored = poll_codec.unpack(packed)
        self.assertEqual(engine.graph_point(restored), engine.graph_point(event))
        self.assertEqual(engine.keyproc(restored["processes"][0]), engine.keyproc(task))
        self.assertEqual(engine.keyflow(restored["flows"][0]), engine.keyflow(socket))
        with tempfile.TemporaryDirectory() as base, patch.object(engine, "now", return_value=CLOCK + 3):
            e = replay_engine(base)
            try:
                e.ingest(sample(CLOCK))
                e.ingest(restored)
                self.assertEqual(e.rows("SELECT rx,tx,ram FROM readings WHERE t=?", (CLOCK + 3,)),
                                 [dict(rx=3300, tx=1650, ram=1024)])
                self.assertEqual(e.val("SELECT SUM(tx) FROM socket_delta"), socket["dtx"])
                self.assertEqual(e.val("SELECT SUM(rx) FROM activity"), socket["drx"])
            finally:
                e.stop()

    def test_process_names_may_contain_nonbreaking_spaces(self):
        app = "Example\u00a0Helper"
        event = sample(CLOCK, [process(app)], [flow(app)])
        restored = poll_codec.unpack(poll_codec.pack(event))
        self.assertEqual(restored["processes"][0]["name"], app)
        self.assertEqual(restored["flows"][0]["app"], app)

    def test_unavailable_and_closed_are_not_measured_idle_or_open(self):
        event = sample(CLOCK, flows=[dict(flow(), closed=True)])
        event.update(sources=dict(physicalRates=False, networkRates=False, gap=True))
        event["system"]["usedRam"] = None
        restored = poll_codec.unpack(poll_codec.pack(event))
        self.assertEqual(restored["sources"], event["sources"])
        self.assertTrue(restored["flows"][0]["closed"])
        self.assertIsNone(restored["system"]["usedRam"])

    def test_invalid_fields_and_damaged_or_unbounded_payloads(self):
        event = sample(CLOCK)
        good = poll_codec.pack(event)
        for data in (b"", good[:-1], good + good, zlib.compress(b"{}"), zlib.compress(b"null")):
            with self.assertRaises(ValueError):
                poll_codec.unpack(data)
        with patch.object(poll_codec, "MAX_RAW", 64):
            with self.assertRaises(ValueError):
                poll_codec.unpack(good)
            with self.assertRaises(ValueError):
                poll_codec.pack(event)
        for field, bad in (("dtx", -1), ("remote", {"path": "hidden"}), ("pid", True), ("rtt", float("nan"))):
            event = sample(CLOCK)
            event["flows"][0][field] = bad
            with self.subTest(field=field), self.assertRaises(ValueError):
                poll_codec.pack(event)
        data = json.loads(zlib.decompress(good))
        data["flows"][0]["dtx"] = -1
        with self.assertRaises(ValueError):
            poll_codec.unpack(zlib.compress(json.dumps(data).encode()))
