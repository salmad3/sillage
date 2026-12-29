"""Saved run records, their limits and their comparison."""

import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import weakref

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scope"), str(ROOT / "tests")]
import addresses
import run_compare
import runs
from run_samples import START, connection, summary

OPERATORS = {"8.8.8.8": dict(asn=1, name="One"), "8.8.4.4": dict(asn=1, name="One"),
             "9.9.9.9": dict(asn=2, name="Two"), "1.1.1.1": dict(asn=3, name="Three")}


class StoreCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = runs.Store(folder.name)
        for name, value in (("runs.time.time", lambda: START + 9000), ("run_compare.routing.lookup", OPERATORS.get)):
            patcher = patch(name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def path(self, record):
        return self.store.folder / (record["id"] + ".jsonl")


class StoreTests(StoreCase):
    def test_round_trip_is_private_and_newest_first(self):
        for index in (2, 1, 3):
            self.store.save(summary(index), [connection()])
        self.assertEqual([run["started"] - START for run in self.store.summaries()], [300, 200, 100])
        saved, rows = self.store.load(summary(2)["id"])
        self.assertEqual(rows, [connection()])
        self.assertEqual(saved["totals"], dict(connections=1, rx=100, tx=10))
        self.assertTrue(runs.complete(saved))
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(self.path(saved).stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(self.store.folder.stat().st_mode), 0o700)
        self.assertEqual(sorted(p.suffix for p in self.store.folder.iterdir()), [".jsonl"] * 3)

    def test_runs_in_the_same_second_keep_their_order(self):
        for index, suffix in ((1, "ffffff"), (2, "000000"), (3, "888888")):
            self.store.save(summary(index, id="20270115-080000-" + suffix, started=START + index / 10), [])
        self.assertEqual([run["id"][-6:] for run in self.store.summaries()], ["888888", "000000", "ffffff"])

    def test_ids_cannot_leave_the_folder(self):
        for value in ("../key", "", None, 7, "20270115-080001-000001/../../x", "20270115-080001-000001\n"):
            for action in (self.store.load, self.store.remove):
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "Unknown run"):
                    action(value)

    def test_damaged_records_are_skipped_in_lists_and_refused_when_opened(self):
        self.store.save(summary(1), [])
        good = self.store.save(summary(2), [connection()])
        lines = self.path(good).read_text().splitlines()
        damage = {
            "not json": "{", "wrong version": lines[0].replace('"version":1', '"version":2'),
            "bad status": lines[0].replace("finished", "odd"), "nan": lines[0].replace('"exit":0', '"exit":NaN'),
            "missing": "{}", "wrong type": "[]", "deep": "[" * 100000,
            "huge time": lines[0].replace('"trace":null', '"trace":null,"started":1' + "0" * 400),
        }
        for name, first in damage.items():
            with self.subTest(name):
                self.path(good).write_text(first + "\n" + lines[1] + "\n")
                self.assertEqual([run["id"] for run in self.store.summaries()], [summary(1)["id"]])
                with self.assertRaises(ValueError):
                    self.store.load(good["id"])
        for row in (connection(rx=-1), connection(proto="ICMP"), connection(opened=None), connection(rport=1.5),
                    dict(connection(), parents="sh"), {}):
            with self.subTest(row=row):
                self.path(good).write_text(lines[0] + "\n" + json.dumps([row]) + "\n")
                with self.assertRaises(ValueError):
                    self.store.load(good["id"])

    def test_oversized_and_linked_records_are_refused(self):
        saved = self.store.save(summary(), [connection()])
        with patch.object(runs, "MAX_BYTES", 10):
            self.assertEqual(self.store.summaries(), [])
        if os.name != "nt":
            target = self.store.folder / "target"
            self.path(saved).rename(target)
            self.path(saved).symlink_to(target)
            self.assertEqual(self.store.summaries(), [])

    def test_a_long_list_is_cut_but_totals_keep_every_connection(self):
        with patch.object(runs, "MAX_CONNECTIONS", 2):
            saved = self.store.save(summary(), [connection()] * 5)
        self.assertEqual(saved["totals"], dict(connections=5, rx=500, tx=50))
        loaded, rows = self.store.load(saved["id"])
        self.assertEqual((len(rows), loaded["coverage"]["truncated"], runs.complete(loaded)), (2, True, False))

    def test_a_deep_process_chain_stays_readable(self):
        chain = [f"make{index}" for index in range(90)]
        saved = self.store.save(summary(), [connection(parents=chain)])
        self.assertEqual(self.store.load(saved["id"])[1][0]["parents"], chain[-runs.MAX_PARENTS:])

    def test_a_record_never_outgrows_what_can_be_read(self):
        with patch.object(runs, "MAX_BYTES", 65536 + 900):
            saved = self.store.save(summary(), [connection()] * 50)
            loaded, rows = self.store.load(saved["id"])
        self.assertTrue(0 < len(rows) < 50 and loaded["coverage"]["truncated"])
        self.assertEqual(loaded["totals"]["connections"], 50)

    def test_a_busy_file_is_retried_on_windows(self):
        busy = Mock(side_effect=[PermissionError, PermissionError, "done"])
        with patch.object(runs.os, "name", "nt"), patch.object(runs.time, "sleep"):
            self.assertEqual(runs._patiently(busy), "done")
        with patch.object(runs.os, "name", "posix"), self.assertRaises(PermissionError):
            runs._patiently(Mock(side_effect=PermissionError))

    def test_a_run_without_checkpoints_counts_as_interrupted(self):
        now = START + 9000
        self.store.save(summary(1, status="running", exit=None, ended=None, updated=now - 5), [])
        self.store.save(summary(2, status="running", exit=None, ended=None, updated=now - 500), [])
        self.assertEqual([run["status"] for run in self.store.summaries()], ["interrupted", "running"])

    def test_signature_hides_the_command(self):
        first = self.store.signature(["deploy", "--token", "hunter2"], "/work")
        self.assertEqual(first, self.store.signature(["deploy", "--token", "hunter2"], "/work"))
        self.assertNotEqual(first, self.store.signature(["deploy", "--token", "hunter2"], "/other"))
        self.assertNotEqual(first, self.store.signature(["deploy", "--token hunter2"], "/work"))
        self.assertNotIn(b"hunter2", b"".join(p.read_bytes() for p in self.store.folder.iterdir()))
        with tempfile.TemporaryDirectory() as other:
            self.assertNotEqual(first, runs.Store(other).signature(["deploy", "--token", "hunter2"], "/work"))

    def test_resolve_accepts_short_names(self):
        with self.assertRaises(ValueError):
            self.store.resolve("last")
        for index in (1, 2):
            self.store.save(summary(index), [])
        self.assertEqual(self.store.resolve("last"), summary(2)["id"])
        self.assertEqual(self.store.resolve("000001"), summary(1)["id"])
        for text, message in (("", "No saved run"), ("zz", "No saved run")):
            with self.assertRaisesRegex(ValueError, message):
                self.store.resolve(text)
        self.store.save(summary(3, id="20270115-090000-000001"), [])
        with self.assertRaisesRegex(ValueError, "More than one"):
            self.store.resolve("000001")

    def test_prune_and_clear(self):
        self.store.clear()
        key = self.store.signature(["a"], "")
        for index in range(1, 5):
            self.store.save(summary(index), [])
        with patch.object(runs, "MAX_RUNS", 3):
            self.store.prune()
        self.assertEqual([run["id"] for run in self.store.summaries()], [summary(i)["id"] for i in (4, 3, 2)])
        self.store.clear()
        self.assertEqual(self.store.listing()["runs"], [])
        self.assertEqual(self.store.signature(["a"], ""), key)

    def test_prune_spares_the_current_run_and_runs_in_progress(self):
        self.store.save(summary(1), [])
        self.store.save(summary(2, status="running", updated=START + 8999), [])
        for index in (3, 4, 5):
            self.store.save(summary(index), [])
        with patch.object(runs, "MAX_RUNS", 1):
            self.store.prune(keep=summary(1)["id"])
        self.assertEqual([run["id"] for run in self.store.summaries()], [summary(i)["id"] for i in (5, 2, 1)])

    def test_partial_files_from_a_killed_write_are_deleted(self):
        saved = self.store.save(summary(), [])
        old, fresh = (self.store.folder / f".{saved['id']}.jsonl.{suffix}" for suffix in ("00000000", "11111111"))
        for path, when in ((old, START), (fresh, START + 9000)):
            path.write_text("192.0.2.1")
            os.utime(path, (when, when))
        self.store.clear()
        self.assertEqual([path for path in (old, fresh) if path.exists()], [fresh])

    def test_a_failed_write_keeps_the_last_record(self):
        saved = self.store.save(summary(), [connection()])
        with patch("runs.os.replace", side_effect=OSError), self.assertRaises(OSError):
            self.store.save(summary(), [])
        self.assertEqual(self.store.load(saved["id"])[1], [connection()])
        self.assertEqual(len(list(self.store.folder.iterdir())), 1)

    def test_labels_cannot_carry_control_characters(self):
        self.assertEqual(runs.label("a\x1b[31m\n b\u202e"), "a [31m b")
        self.assertEqual(len(runs.label("x" * 500)), 80)


class CompareTests(StoreCase):
    def report(self, current, *earlier, against=None):
        for index, rows in enumerate(earlier, 1):
            self.store.save(summary(index), rows)
        last = self.store.save(summary(50), current)
        return run_compare.load(self.store, last["id"], against)

    def test_another_address_of_a_known_network_is_not_new(self):
        report = self.report([connection("8.8.4.4"), connection("9.9.9.9")], [connection("8.8.8.8")])
        self.assertEqual([(row["name"], row["new"], row["seen"]) for row in report["rows"]],
                         [("Two", True, 0), ("One", False, 1)])
        self.assertEqual(report["new"], 1)

    def test_a_different_port_or_protocol_is_new(self):
        report = self.report([connection(port=22), connection(proto="UDP")], [connection()])
        self.assertEqual(report["new"], 2)
        report = self.report([connection(port=50001)], [connection(port=60002)])
        self.assertEqual(report["new"], 0)

    def test_the_first_run_has_nothing_to_be_new_against(self):
        report = self.report([connection()])
        self.assertEqual((report["new"], report["earlier"], report["rows"][0]["usualRx"]), (0, [], None))

    def test_a_new_program_at_a_known_destination_stands_out(self):
        report = self.report([connection(process="python", parents=["node", "sh"])], [connection()])
        self.assertEqual(report["rows"][0]["newPrograms"], ["python"])
        self.assertEqual(report["rows"][0]["processes"], ["node › sh › python"])
        self.assertFalse(report["rows"][0]["new"])

    def test_typical_bytes_and_absent_destinations(self):
        past = [[connection(rx=n), connection("9.9.9.9")] for n in (10, 30, 500)]
        past[0].append(connection("1.1.1.1"))
        report = self.report([connection()], *past)
        self.assertEqual(report["rows"][0]["usualRx"], 30)
        self.assertEqual([(row["name"], row["seen"]) for row in report["absent"]], [("Two", 3)])

    def test_local_and_unmapped_addresses_stay_separate(self):
        report = self.report([connection("127.0.0.1"), connection("::1"), connection("192.168.1.5"),
                              connection("192.168.1.6"), connection("7.7.7.7")])
        self.assertEqual(sorted((row["name"], row["connections"]) for row in report["rows"]),
                         [("192.168.1.5", 1), ("192.168.1.6", 1), ("7.7.7.7", 1), ("This computer", 2)])

    def test_one_chosen_run(self):
        self.store.save(summary(1), [connection()])
        self.store.save(summary(2), [connection("9.9.9.9")])
        last = self.store.save(summary(50), [connection("9.9.9.9")])
        report = run_compare.load(self.store, last["id"], summary(1)["id"])
        self.assertEqual((report["new"], len(report["earlier"])), (1, 1))
        with self.assertRaisesRegex(ValueError, "no longer saved"):
            run_compare.load(self.store, last["id"], summary(9)["id"])

    def test_only_earlier_finished_runs_of_the_same_command_count(self):
        self.store.save(summary(1, key="other"), [])
        self.store.save(summary(2, status="running", updated=START + 8999), [])
        self.store.save(summary(60), [])
        self.store.save(summary(3, status="interrupted"), [])
        self.store.save(summary(4, coverage=dict(summary()["coverage"], lost=True)), [])
        self.assertEqual(self.report([connection()])["earlier"], [])

    def test_saved_comparisons_follow_a_changed_record(self):
        self.store.save(summary(1), [connection("9.9.9.9")])
        self.assertEqual(self.report([connection()])["new"], 1)
        self.store.save(summary(1, updated=START + 700), [connection()])
        self.assertEqual(self.report([connection()])["new"], 0)

    def cached_name(self):
        # Observe the actual lifetime of a destination name, even if the
        # deleted run can no longer be queried through the public API.
        class Name(str):
            pass

        names = []

        def lookup(address):
            name = Name("Example")
            names.append(weakref.ref(name))
            return dict(asn=1, name=name)

        self.store.save(summary(1), [connection()])
        last = self.store.save(summary(2), [])
        with patch.object(run_compare.routing, "lookup", lookup):
            for _ in range(2):
                run_compare.load(self.store, last["id"])
        self.assertEqual(len(names), 1)
        self.assertIsNotNone(names[0]())
        return names[0]

    def test_removal_pruning_and_clear_release_cached_destinations(self):
        for action in ("remove", "prune", "clear"):
            with self.subTest(action=action), patch.object(runs, "MAX_RUNS", 1):
                cached = self.cached_name()
                if action == "remove":
                    self.store.remove(summary(1)["id"])
                else:
                    getattr(self.store, action)()
                self.assertIsNone(cached())

    def test_listing_drops_comparisons_removed_or_replaced_by_the_cli(self):
        other = runs.Store(self.store.folder.parent)
        cached = self.cached_name()
        other.save(summary(1), [connection("9.9.9.9")])
        self.store.listing()
        self.assertIsNone(cached())
        cached = self.cached_name()
        other.remove(summary(1)["id"])
        self.store.listing()
        self.assertIsNone(cached())

    def test_cached_comparisons_are_bounded_and_removal_is_selective(self):
        first, second, third, last = [self.store.save(summary(i), [connection()])["id"] for i in range(1, 5)]
        with patch.object(runs, "MAX_COMPARISONS", 2):
            for earlier in (first, second, first, third):
                run_compare.load(self.store, last, earlier)
            self.assertEqual(list(self.store._comparisons), [first, third])
            self.store.remove(first)
            self.assertEqual(list(self.store._comparisons), [third])

    def test_a_late_comparison_cannot_return_or_cache_a_removed_run(self):
        old, last = summary(1)["id"], summary(2)["id"]
        report = run_compare.report

        def finish(*args):
            result = report(*args)
            self.store.remove(old)
            return result

        for warm in (False, True):
            with self.subTest(warm=warm):
                self.store.save(summary(1), [connection()])
                self.store.save(summary(2), [])
                if warm:
                    run_compare.load(self.store, last, old)
                with patch.object(run_compare, "report", finish), self.assertRaisesRegex(ValueError, "no longer saved"):
                    run_compare.load(self.store, last, old)
                self.assertNotIn(old, self.store._comparisons)

    def test_clearing_the_current_run_during_a_report_discards_its_result(self):
        last = self.store.save(summary(1), [connection()])
        report = run_compare.report

        def finish(*args):
            result = report(*args)
            self.store.clear()
            return result

        with patch.object(run_compare, "report", finish), self.assertRaisesRegex(ValueError, "no longer saved"):
            run_compare.load(self.store, last["id"])

    def test_a_concurrent_checkpoint_invalidates_a_warm_comparison(self):
        old, last = summary(1)["id"], summary(2)["id"]
        cached = self.cached_name()
        report = run_compare.report

        def finish(*args):
            result = report(*args)
            runs.Store(self.store.folder.parent).save(summary(1), [connection("9.9.9.9")])
            return result

        with patch.object(run_compare, "report", finish), self.assertRaisesRegex(ValueError, "changed"):
            run_compare.load(self.store, last, old)
        self.assertIsNone(cached())
        self.assertEqual(run_compare.load(self.store, last, old)["absent"][0]["name"], "Two")

    def test_comparison_addresses_do_not_enter_the_shared_classifier_cache(self):
        before = addresses.classify.cache_info()
        self.report([connection("192.168.1.5")], [connection("192.168.1.7")])
        self.assertEqual(addresses.classify.cache_info(), before)

    def test_unanswered_and_unmeasured_connections(self):
        report = self.report([connection(rx=0, tx=0), connection(rx=0, tx=0, measured=False, closed=None)])
        row = report["rows"][0]
        self.assertEqual((row["unanswered"], row["unmeasured"], row["connections"]), (1, 1, 2))
        self.assertEqual([span[1] for span in row["spans"]], [0, None])


if __name__ == "__main__":
    unittest.main()
