"""Check when an app's version is read, without reading any app."""

from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import versions


def process(pid=1, app="Notes", started=100, **more):
    return dict(pid=pid, app=app, started=started, **more)


def sample(*processes, online=("Notes",)):
    return dict(processes=list(processes), flows=[dict(app=app, peer=True) for app in online] + [dict(app="Other", peer=False)])


class ReaderTests(unittest.TestCase):
    def setUp(self):
        self.reader = versions.Reader(Mock(return_value=("example.notes", "1.2")))

    def test_only_connected_apps_are_read_and_each_process_once(self):
        first, other = process(), process(2, "Other")
        self.assertEqual(self.reader.pending(sample(first, other)), [first])
        self.assertEqual(self.reader.pending(sample(first, other)), [])
        self.assertEqual(self.reader.pending(sample(first, other, online=("Notes", "Other"))), [other])

    def test_a_reused_id_is_a_new_process(self):
        for again in (process(started=200), process(started=200, lifetime="9")):
            self.reader.pending(sample(process()))
            self.assertEqual(self.reader.pending(sample(again)), [again])

    def test_many_processes_are_read_over_several_samples(self):
        everything = sample(*(process(pid) for pid in range(1, 2 * versions.LIMIT)))
        self.assertEqual([len(self.reader.pending(everything)) for _ in range(3)], [versions.LIMIT, versions.LIMIT - 1, 0])

    def test_an_unknown_version_is_left_out(self):
        self.assertEqual(self.reader.read([process(), process(started=0)]), [(100, "Notes", "example.notes", "1.2")])
        for failure in (OSError(), ValueError(), [None], [("", "1.2")], [("example.notes", "")]):
            with self.subTest(failure=failure):
                read = Mock(side_effect=failure)
                self.assertEqual(versions.Reader(read).read([process()]), [])


if __name__ == "__main__":
    unittest.main()
