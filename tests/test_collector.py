"""Synthetic parser tests. Optional direct Mac smoke test keeps samples in RAM only."""

import json
import os
import subprocess
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import collector as c
import procnames

PS = """
  47   1    15.2  2560 Sun Dec 20 15:48:42 2026 /Applications/My Browser.app/Contents/MacOS/My Browser
  54  47   125.4  1000 Sun Dec 20 15:48:45 2026 /Applications/My Browser.app/Contents/Helpers/Renderer.app/Contents/MacOS/Renderer (A)
  66  47    10.0    32 Sun Dec 20 15:49:25 2026 /usr/local/bin/other-process
"""
HEADER = ",interface,state,bytes_in,bytes_out,re-tx,rtt_avg,\n"
TCP = """Renderer (A).54,,,530,400,20,,
tcp4 192.0.2.10:12345<->198.51.100.1:443,en0,Established,500,300,20,15.43 ms,
tcp6 2001:db8::1.12345<->2001:db8::2.443,en0,TimeWait,30,100,0,100 us,
"""
UDP = """other-process.66,,,121,232,0,,
quic6 fe80::123%en0.21784<->fe80::456%en0.443,en0,,100,200,0,9.1 ms,
udp6 fe80::123%en0.21784<->fe80::456%en0.443,en0,,100,200,,,
udp4 *:5600<->*:*,en0,,10,10,,,
udp4 *:5600<->*:*,en0,,11,22,,,
udp4 *:*<->*:*,lo0,,0,0,,,
tcp6 *.5600<->*.*,,Listen,,,,,
"""
LINKS = """
Name      Mtu Network     Address               Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
en0      1500 <Link#21>   02:00:00:00:00:00     20   0     8000   40     1    9900   0
en0      1500 192.0.2     192.0.2.10            20   -     8000   40     -    9900   -
lo0     16384 <Link#1>                           2   0     1200    2     0    1200   0
utun0*   1380 <Link#22>                          1   0       90    0     0       0   0
"""


class FakeMach:
    ram = 1024

    def owners(self, previous):
        raise OSError("Kernel snapshot unavailable")

    def ticks(self):
        return 1, 2, 3, 4

    def used_memory(self):
        return 500


class ScriptedCollector(c.Collector):
    """Give all sources in one poll the same simulated clock."""

    def __init__(self, times):
        super().__init__()
        self.times = iter(times)

    def sample(self):
        t = next(self.times)
        with patch.object(c.time, "time", return_value=t + 100), \
                patch.object(c.time, "monotonic", return_value=t):
            return super().sample()


class PollTests(unittest.TestCase):
    def setUp(self):
        self.data = {c._PS: PS, c._NETTOP: HEADER + TCP, c._NETSTAT: LINKS}
        with patch.object(c, "_Mach", FakeMach):
            self.sampler = c.Collector()
        self.addCleanup(self.sampler.close)

    def test_reads_overlap_and_timestamp_the_interface_counter(self):
        # Delay process lookup until the physical counter has been timestamped.
        # A serial reader would both miss the rendezvous and stretch the rate.
        ready = threading.Barrier(3, timeout=2)
        measured = threading.Event()
        source = threading.local()

        def read(cmd):
            source.cmd = cmd
            ready.wait()
            if cmd == c._PS:
                measured.wait(2)
            return self.data[cmd]

        def stamp():
            if getattr(source, "cmd", None) == c._NETSTAT:
                measured.set()
                return 100
            return 101

        with patch.object(c, "_run", read), patch.object(c.time, "time", stamp):
            sample = self.sampler.sample()
        self.assertEqual(sample["ts"], 100)
        self.assertFalse(sample["warnings"])
        self.assertEqual(sample["flows"][0]["app"], "My Browser")
        self.assertTrue(measured.is_set())

    def test_slow_or_missing_interface_does_not_create_a_socket_spike(self):
        from engine import aggregate

        source = threading.local()

        def read(cmd):
            source.cmd = cmd
            if cmd == c._NETSTAT and tick == 2:
                raise subprocess.TimeoutExpired(cmd, 2)
            return self.data[cmd]

        def stamp():
            late = getattr(source, "cmd", None) != c._NETTOP and tick in (1, 2)
            return 100 + tick * 3 + (1.2 if late else 0)

        with patch.object(c, "_run", read), patch.object(c.time, "time", stamp), \
                patch.object(c.time, "monotonic", stamp):
            for tick, expected in enumerate((100, 104.2, 106, 109)):
                self.data[c._NETTOP] = HEADER + TCP.replace("500,300,20", f"500,{300 + tick * 300},20")
                sample = self.sampler.sample()
                self.assertEqual(sample["ts"], expected)
                self.assertEqual(aggregate(sample)["My Browser"]["up"], 100 if tick else 0)

    def test_close_interrupts_wait_and_discards_late_process_lookup(self):
        started, release = threading.Event(), threading.Event()
        workers = []

        def read(cmd):
            if cmd == c._PS:
                workers.append(threading.current_thread())
                started.set()
                release.wait(5)
            return self.data[cmd]

        with patch.object(c, "_run", read), patch.object(c, "_processes") as parse, \
                ThreadPoolExecutor(max_workers=1) as pool:
            poll = pool.submit(self.sampler.sample)
            try:
                self.assertTrue(started.wait(2))
                self.sampler.close()
                with self.assertRaises(RuntimeError):
                    poll.result(timeout=.5)
            finally:
                release.set()
            workers[0].join(2)
            self.assertFalse(workers[0].is_alive())
            parse.assert_not_called()

    def test_stalled_reads_are_bounded_and_cannot_supply_later_polls(self):
        release = threading.Event()
        workers = []

        def stall(cmd):
            if cmd != c._NETSTAT:
                workers.append(threading.current_thread())
                release.wait(6)
            return self.data[cmd]

        with patch.object(c, "_run", self.data.__getitem__):
            self.sampler.sample()
        self.data[c._NETSTAT] = LINKS.replace("8000", "8300")
        with ThreadPoolExecutor(max_workers=1) as pool, patch.object(c, "_run", stall):
            try:
                first = pool.submit(self.sampler.sample).result(timeout=1.5)
                second = pool.submit(self.sampler.sample).result(timeout=1.5)
                self.assertEqual(len(workers), 2, "queued more work behind stalled commands")
                for reading in first, second:
                    self.assertFalse(reading["sources"]["networkRates"])
                    self.assertFalse(reading["processes"])
                    self.assertTrue(reading["sources"]["physicalRates"])
                self.assertEqual(first["interfaces"][0]["drx"], 300)
                self.assertEqual(second["interfaces"][0]["drx"], 0)
            finally:
                release.set()
        for worker in workers:
            worker.join(2)
        with patch.object(c, "_run", self.data.__getitem__):
            self.data[c._NETTOP] = HEADER + TCP.replace("500,300,20", "950,600,20")
            baseline = self.sampler.sample()
            self.assertFalse(baseline["sources"]["networkRates"])
            self.assertEqual(baseline["flows"][0]["rx"], 950)
            self.assertEqual(baseline["flows"][0]["drx"], 0)
            self.data[c._NETTOP] = HEADER + TCP.replace("500,300,20", "970,600,20")
            self.assertEqual(self.sampler.sample()["flows"][0]["drx"], 20)

    def test_late_interface_does_not_block_socket_deltas_or_replay_bytes(self):
        release = threading.Event()
        workers = []

        def read(cmd):
            if cmd == c._NETSTAT:
                workers.append(threading.current_thread())
                release.wait(5)
            return self.data[cmd]

        with patch.object(c, "_run", self.data.__getitem__):
            self.sampler.sample()
        self.data[c._NETTOP] = HEADER + TCP.replace("500,300,20", "550,300,20")
        try:
            with patch.object(c, "_run", read):
                start = time.perf_counter()
                sample = self.sampler.sample()
                self.assertLess(time.perf_counter() - start, 1.5)
        finally:
            release.set()
        for worker in workers:
            worker.join(2)
        self.assertFalse(sample["sources"]["interfaces"])
        self.assertTrue(sample["sources"]["networkRates"])
        self.assertEqual(sample["flows"][0]["drx"], 50)
        with patch.object(c, "_run", self.data.__getitem__):
            self.data[c._NETSTAT] = LINKS.replace("8000", "8400")
            self.assertFalse(self.sampler.sample()["sources"]["physicalRates"])
            self.data[c._NETSTAT] = LINKS.replace("8000", "8410")
            self.assertEqual(self.sampler.sample()["interfaces"][0]["drx"], 10)

    def test_stalled_process_listing_uses_fresh_accounting_rows_within_the_same_deadline(self):
        with patch.object(c, "_run", self.data.__getitem__):
            self.sampler.sample()
        workers = []
        release = threading.Event()
        short = "54 47 9.1 3200 Sun Dec 20 15:48:45 2026 Renderer (A)\n"
        self.data[c._NETTOP] = HEADER + TCP.replace("500,300,20", "550,300,20")

        def read(cmd):
            if cmd == c._PS:
                workers.append(threading.current_thread())
                release.wait(5)
            if cmd == c._ACCOUNTING:
                return short
            return self.data[cmd]

        try:
            with patch.object(c, "_run", read):
                start = time.perf_counter()
                poll = self.sampler.sample()
                self.assertLess(time.perf_counter() - start, 1.5)
                self.assertTrue(poll["sources"]["networkRates"])
                self.assertEqual(poll["flows"][0]["drx"], 50)
                self.assertEqual(poll["flows"][0]["app"], "My Browser")
                self.assertEqual(poll["processes"][0]["rss"], 3200 * 1024)
                self.assertIsNone(poll["processes"][0]["system"])
                self.assertTrue(poll["warnings"])
                short = short.replace("15:48:45", "15:48:55")
                self.data[c._NETTOP] = HEADER + TCP.replace("500,300,20", "650,300,20")
                reused = self.sampler.sample()
                self.assertEqual(reused["flows"][0]["app"], "Renderer (A)")
                self.assertEqual(reused["flows"][0]["drx"], 0)
        finally:
            release.set()
            for worker in workers:
                worker.join(2)
        self.assertEqual(len(workers), 1)
        self.assertEqual(self.sampler._processes[54]["app"], "Renderer (A)")

    def test_unavailable_accounting_rows_do_not_reuse_the_previous_process_table(self):
        with patch.object(c, "_run", self.data.__getitem__):
            self.sampler.sample()

        def read(cmd):
            if cmd[0] == "/bin/ps":
                raise OSError("unavailable")
            return self.data[cmd]

        with patch.object(c, "_run", read):
            missing = self.sampler.sample()
        self.assertFalse(missing["processes"])
        self.assertFalse(missing["sources"]["networkRates"])
        self.assertTrue(missing["sources"]["physicalRates"])

    def test_accounting_labels_require_the_same_lifetime_and_kernel_name(self):
        row = "54 47 0 32 Sun Dec 20 15:48:45 2026 "
        name = "Browser Renderer Helper"
        previous = c._processes(row + "worker --argument", pending={})
        previous[54].update(procnames.resolved("/A.app/bin/" + name, False))
        for shown in (name, name[:16]):
            current = c._processes(row + shown, previous, accounting=True)
            self.assertEqual(current[54]["app"], "A")
            self.assertIsNone(current[54]["system"])
            restored = c._processes(row + "worker --argument", current, pending={})
            self.assertEqual(restored[54]["name"], name)
        for shown in (name[:15], "another process"):
            current = c._processes(row + shown, previous, accounting=True)
            self.assertEqual(current[54]["app"], shown)
        changed = row.replace("15:48:45", "15:48:46")
        self.assertEqual(c._processes(changed + name[:16], previous, accounting=True)[54]["app"], name[:16])

    def test_full_process_listing_wins_while_accounting_read_is_in_flight(self):
        started, release = threading.Event(), threading.Event()
        workers = []

        def read(cmd):
            if cmd == c._PS:
                started.wait(3)
            if cmd == c._ACCOUNTING:
                workers.append(threading.current_thread())
                started.set()
                release.wait(3)
                return "54 47 0 32 Sun Dec 20 15:48:45 2026 Renderer"
            return self.data[cmd]

        try:
            with patch.object(c, "_run", read):
                poll = self.sampler.sample()
                self.assertTrue(started.is_set())
                self.assertFalse(poll["warnings"])
        finally:
            release.set()
            for worker in workers:
                worker.join(2)
        self.assertEqual(poll["flows"][0]["app"], "My Browser")
        self.assertEqual(self.sampler._processes[54]["app"], "My Browser")

    def test_kernel_owners_are_ready_even_when_socket_read_is_late_and_both_listings_stall(self):
        with patch.object(c, "_run", self.data.__getitem__):
            self.sampler.sample()
        release, ready = threading.Event(), threading.Event()
        workers = []
        self.data[c._NETTOP] = HEADER + TCP.replace("500,300,20", "575,300,20")

        def owners(previous):
            row = dict(previous[54], rss=0, rssKnown=False, cpu=0, cpuKnown=False, system=None)
            ready.set()
            return {54: row}

        def read(cmd):
            if cmd in (c._PS, c._ACCOUNTING):
                workers.append(threading.current_thread())
                release.wait(4)
                raise TimeoutError()
            if cmd == c._NETTOP:
                ready.wait(2)
            return self.data[cmd]

        try:
            with patch.object(self.sampler._mach, "owners", owners, create=True), patch.object(c, "_run", read):
                start = time.perf_counter()
                poll = self.sampler.sample()
                self.assertLess(time.perf_counter() - start, 1.5)
                self.assertTrue(ready.is_set())
                self.assertTrue(poll["sources"]["networkRates"])
                self.assertEqual(poll["flows"][0]["drx"], 75)
                self.assertFalse(poll["processes"][0]["cpuKnown"])
                self.assertFalse(poll["processes"][0]["rssKnown"])
                self.assertIn("memory", " ".join(poll["warnings"]))
        finally:
            release.set()
            ready.set()
            for worker in workers:
                worker.join(2)

    def test_kernel_table_checks_layout_and_excludes_our_own_tools(self):
        import struct

        def row(pid, ppid, started, name):
            record = bytearray(648)
            struct.pack_into("=q", record, 0, started)
            struct.pack_into("=i", record, 40, pid)
            struct.pack_into("=17s", record, 243, name)
            struct.pack_into("=i", record, 560, ppid)
            return record

        previous = c._processes(PS)
        owner = row(54, 47, previous[54]["started"], b"Renderer (A)")
        listing = row(os.getpid(), os.getppid(), 500, b"Python") + row(9, os.getpid(), 600, b"ps") + owner
        current = c._kernel_owners(listing, previous)
        self.assertEqual(set(current), {os.getpid(), 54})
        self.assertEqual(current[54]["app"], "My Browser")
        self.assertIsNone(current[54]["system"])
        self.assertFalse(current[54]["cpuKnown"])
        self.assertFalse(current[54]["rssKnown"])
        for bad in (b"", owner, listing[:-1], listing + owner, listing + row(88, -1, 601, b"bad")):
            with self.assertRaises(ValueError):
                c._kernel_owners(bad, previous)

    def test_stalled_executable_lookup_keeps_fresh_processes_and_socket_rates(self):
        release = threading.Event()
        workers, lookups = [], []
        service = "77 1 0 32 Sun Dec 20 15:49:25 2026 /usr/libexec/exampled\n"
        renamed = "88 1 0 32 Sun Dec 20 15:49:25 2026 worker --private argument\n"

        def executable(pid):
            lookups.append(pid)
            if pid == 77:
                if not release.is_set():
                    workers.append(threading.current_thread())
                    release.wait(5)
                    return "/usr/libexec/exampled"
                return "/Users/Shared/exampled"
            return "/opt/node/bin/node"

        with patch.object(c, "_run", self.data.__getitem__), patch.object(procnames, "executable", executable):
            self.sampler.sample()
            stalled = []
            try:
                for tick in (1, 2):
                    self.data[c._PS] = service + renamed + PS.replace("125.4", str(tick))
                    self.data[c._NETTOP] = HEADER + TCP.replace("500,300,20", f"{500 + 50 * tick},300,20")
                    start = time.perf_counter()
                    stalled.append(self.sampler.sample())
                    self.assertLess(time.perf_counter() - start, 1.5)
            finally:
                release.set()
                for worker in workers:
                    worker.join(2)
                    self.assertFalse(worker.is_alive())
            self.assertEqual(lookups, [77], "queued work behind a stalled lookup")
            for tick, reading in enumerate(stalled, 1):
                self.assertTrue(reading["sources"]["processes"])
                self.assertTrue(reading["sources"]["networkRates"])
                self.assertEqual(reading["flows"][0]["drx"], 50)
                owners = {row["pid"]: row for row in reading["processes"]}
                self.assertEqual(owners[54]["cpu"], tick)
                self.assertIsNone(owners[77]["system"])
                self.assertEqual(owners[88]["name"], "worker")
                self.assertNotIn("argument", str(reading))
            recovered = {row["pid"]: row for row in self.sampler.sample()["processes"]}
            self.assertIs(recovered[77]["system"], False)
            self.assertEqual(recovered[88]["name"], "node")
            self.assertEqual(lookups, [77, 77, 88])

    def test_lookup_failure_does_not_split_a_renamed_socket_owner(self):
        shown = "54 47 0 32 Sun Dec 20 15:48:45 2026 worker --private argument"
        self.data[c._PS] = shown
        paths = ("/opt/node/bin/node", OSError(), "/opt/node/bin/node", None, None)
        with patch.object(c, "_run", self.data.__getitem__), patch.object(procnames, "executable", side_effect=paths):
            first = self.sampler.sample()["flows"][0]
            self.assertEqual(first["name"], "node")
            for rx in (550, 600):
                self.data[c._NETTOP] = HEADER + TCP.replace("500,300,20", f"{rx},300,20")
                sample = self.sampler.sample()
                flow = sample["flows"][0]
                self.assertEqual((flow["name"], flow["id"], flow["drx"]), ("node", first["id"], 50))
                self.assertNotIn("worker", str(sample))
                self.assertNotIn("argument", str(sample))
            self.data[c._PS] = shown.replace("15:48", "16:48")
            self.assertEqual(self.sampler.sample()["flows"][0]["name"], "worker")
            self.data[c._PS] = self.data[c._PS].replace("worker", "other")
            self.assertEqual(self.sampler.sample()["flows"][0]["name"], "other")

    def test_one_unreadable_path_does_not_drop_other_names(self):
        self.data[c._PS] = PS + (
            "77 1 0 32 Sun Dec 20 15:49:25 2026 /usr/libexec/exampled\n"
            "78 1 0 32 Sun Dec 20 15:49:25 2026 /usr/libexec/otherd\n"
            "88 1 0 32 Sun Dec 20 15:49:25 2026 worker --private argument\n")
        paths = (OSError(), "/usr/libexec/otherd", "/opt/node/bin/node")
        with patch.object(c, "_run", self.data.__getitem__), patch.object(procnames, "executable", side_effect=paths):
            sample = self.sampler.sample()
        owners = {row["pid"]: row for row in sample["processes"]}
        self.assertIsNone(owners[77]["system"])
        self.assertIs(owners[78]["system"], True)
        self.assertEqual(owners[88]["name"], "node")
        self.assertNotIn("argument", str(sample))

    def test_close_interrupts_executable_lookup_and_skips_remaining_paths(self):
        started, release = threading.Event(), threading.Event()
        workers = []
        self.data[c._PS] = PS + (
            "77 1 0 32 Sun Dec 20 15:49:25 2026 /usr/libexec/exampled\n"
            "78 1 0 32 Sun Dec 20 15:49:25 2026 /usr/libexec/otherd\n")

        def executable(pid):
            workers.append(threading.current_thread())
            started.set()
            release.wait(5)
            return "/usr/libexec/exampled"

        with patch.object(c, "_run", self.data.__getitem__), patch.object(procnames, "executable", executable), \
                ThreadPoolExecutor(max_workers=1) as pool:
            poll = pool.submit(self.sampler.sample)
            try:
                self.assertTrue(started.wait(2))
                self.sampler.close()
                with self.assertRaises(RuntimeError):
                    poll.result(timeout=.5)
            finally:
                release.set()
            workers[0].join(2)
            self.assertFalse(workers[0].is_alive())
            self.assertEqual(len(workers), 1)

    def test_process_snapshot_omits_only_our_own_counter_tools(self):
        rows = "".join(f"{pid} {parent} 0 0 Sun Dec 20 15:48:45 2026 {cmd[0]}\n"
                       for parent in (os.getpid(), os.getpid() + 1)
                       for pid, cmd in enumerate((c._PS, c._NETTOP, c._NETSTAT), start=parent * 3))
        self.assertEqual([r["ppid"] for r in c._processes(rows).values()], [os.getpid() + 1] * 3)


class Parsers(unittest.TestCase):
    def test_process_grouping(self):
        ps = c._processes(PS)
        self.assertEqual(set(ps), {47, 54, 66})
        self.assertEqual(ps[54]["app"], ps[47]["app"])
        self.assertEqual(ps[54]["name"], "Renderer (A)")
        self.assertEqual(ps[47]["app"], "My Browser")
        self.assertEqual(ps[66]["app"], "other-process")
        self.assertEqual(ps[54]["rss"], 1024000)
        self.assertEqual(ps[54]["cpu"], 125.4)
        self.assertNotIn("/Applications", str(ps))
        self.assertGreater(ps[54]["started"], 0)
        with self.assertRaises(ValueError):
            c._processes("malformed")

    def named(self, comm, real=None, previous=None, pid=66):
        line = f"{pid} 47 0.0 32 Sun Dec 20 15:49:25 2026 {comm}"
        return c._processes(line, previous or {}, lambda pid: real)[pid]

    def test_a_program_that_renames_itself_keeps_its_own_name(self):
        node = "/opt/node/bin/node"
        for comm, real, expected in (
            ("npm exec @example/tool@1.2 --token=secret", node, "node"),
            ("Contents/Helpers/Sky.app/Contents/MacOS/Sky", "/Applications/Kite.app/Contents/Helpers/Sky.app/Contents/MacOS/Sky", "Kite"),
            # Some tools are installed under their version number.
            ("agent --resume secret", "/opt/agent/versions/2.1.30", "agent"),
            ("postgres: writer secret", None, "postgres"),
            ("example-server", node, "example-server"),
            ("/usr/local/bin/other tool", node, "other tool"),
        ):
            with self.subTest(comm=comm):
                found = self.named(comm, real)
                self.assertEqual(found["app"], expected)
                self.assertNotIn("secret", str(found))

    def test_a_closing_program_keeps_the_name_it_had(self):
        browser = c._processes(PS)
        for comm in ("(Renderer (A))", "<defunct>"):
            line = PS.replace("/Applications/My Browser.app/Contents/Helpers/Renderer.app/Contents/MacOS/Renderer (A)", comm)
            closing = c._processes(line, browser)[54]
            self.assertEqual((closing["app"], closing["name"]), ("My Browser", "Renderer (A)"))
            # A process that reuses the number is another program.
            reused = c._processes(line.replace("15:48:45", "15:58:45"), browser)[54]
            self.assertEqual(reused["app"], comm)

    def test_only_a_confirmed_system_path_makes_a_service(self):
        agent = "/System/Library/PrivateFrameworks/Example.framework/exampled"
        for comm, real, expected in (
            (agent, agent, True), ("/usr/libexec/exampled", "/usr/libexec/exampled", True),
            ("/Library/Apple/System/Library/exampled", "/Library/Apple/System/Library/exampled", True),
            (agent, "/System/Volumes/Preboot/Cryptexes/OS/System/Library/exampled", True),
            # Any program can claim a path. Only macOS knows where it runs from.
            ("/usr/libexec/exampled", "/Users/Shared/exampled", False),
            ("/usr/bin/curl", "/usr/bin/curl", False),
            ("/System/Applications/Mail.app/Contents/MacOS/Mail", "/System/Applications/Mail.app/Contents/MacOS/Mail", False),
            ("/System/Library/../../Users/Shared/exampled", "/System/Library/../../Users/Shared/exampled", False),
            (agent, None, None),
        ):
            with self.subTest(comm=comm, real=real):
                self.assertIs(self.named(comm, real)["system"], expected)
        known = {66: self.named(agent, agent)}
        self.assertIs(self.named("(exampled)", None, known)["system"], True)

    @unittest.skipUnless(sys.platform == "darwin", "Needs macOS")
    def test_macos_reports_the_program_behind_a_process(self):
        with subprocess.Popen(["renamed --token=secret", "9"], executable="/bin/sleep") as child:
            self.addCleanup(child.wait)
            self.addCleanup(child.kill)
            self.assertEqual(procnames.executable(child.pid), "/bin/sleep")
            child.kill()
        self.assertIsNone(procnames.executable(2**31 - 1))

    def test_mixed_sockets_and_no_double_counting(self):
        warnings = []
        flows = c._flows(HEADER + TCP + UDP, c._processes(PS), warnings)
        self.assertEqual(warnings, [])
        self.assertEqual(len(flows), len(set(f["id"] for f in flows)))
        self.assertEqual(sum(f["rx"] for f in flows), 651)
        self.assertEqual(sum(f["tx"] for f in flows), 632)
        t4, t6, quic, bound, unbound, listen = flows
        self.assertEqual(
            (t4["proto"], t4["local"], t4["rport"], t4["state"]),
            ("TCP", "192.0.2.10", 443, "ESTABLISHED"),
        )
        self.assertEqual(t4["app"], "My Browser")
        self.assertEqual(t4["rtt"], 15.43)
        self.assertEqual(t6["remote"], "2001:db8::2")
        self.assertEqual(t6["state"], "TIME_WAIT")
        self.assertEqual(t6["rtt"], 0.1)
        self.assertEqual(quic["service"], "QUIC")
        self.assertEqual(quic["proto"], "UDP")
        self.assertEqual(quic["remote"], "fe80::456%en0")
        self.assertEqual((bound["remote"], bound["state"], bound["sockets"]), ("*", "BOUND", 2))
        self.assertEqual(unbound["state"], "UNBOUND")
        self.assertEqual((listen["lport"], listen["rport"], listen["state"]), (5600, 0, "LISTEN"))

    def test_unknown_process_and_columns(self):
        lines = (
            "time,,state,interface,bytes_out,bytes_in,\n"
            "03:01:01.000,Some, Process.21,,,31,28,\n"
            "03:01:01.000,tcp6 [::1]:1245<->[::1]:1304,Established,lo0,31,28,\n"
            "03:01:01.000,malformed.process,,,0,0,\n"
            "03:01:01.000,tcp4 192.0.2.1:322<->192.0.2.10:333,Established,en0,31,28,\n"
        )
        warnings = []
        (f,) = c._flows(lines, {}, warnings)
        self.assertEqual(
            (f["pid"], f["name"], f["remote"], f["rx"]), (21, "Some, Process", "::1", 28)
        )
        self.assertTrue(warnings)
        with self.assertRaises(ValueError):
            c._flows("bad input", {}, [])
        with self.assertRaises(ValueError):
            c._flows(HEADER, {}, [])
        with self.assertRaises(ValueError):
            c._endpoint("192.0.2.12:70000", 4)

    def test_process_name_delimiters_cannot_leak_prior_owner(self):
        raw = HEADER + TCP + UDP.replace("other-process.66", "a<->b.66")
        parsed = c._flows(raw, c._processes(PS), [])
        self.assertEqual({f["pid"] for f in parsed[2:]}, {66})

    def test_mapped_ipv4_and_native_peer_share_an_address(self):
        self.assertEqual(
            c._endpoint("::ffff:192.0.2.10.443", 6), c._endpoint("192.0.2.10:443", 4)
        )

    def test_interfaces_exclude_address_rows(self):
        physical, loop, tun = c._interfaces(LINKS)
        self.assertEqual((physical["rx"], physical["tx"], physical["txErrors"]), (8000, 9900, 1))
        self.assertEqual(physical["kind"], "physical")
        self.assertEqual(loop["kind"], "loopback")
        self.assertEqual((tun["name"], tun["kind"], tun["up"]), ("utun0", "tunnel", False))
        with self.assertRaises(ValueError):
            c._interfaces("no data")

    def test_counter_resets_and_new_rows(self):
        first = c._flows(HEADER + TCP, c._processes(PS), [])
        prev = c._deltas(first, {}, "id", False)
        self.assertEqual(sum(f["drx"] for f in first), 0)
        second = c._flows(
            HEADER + TCP.replace("500,300,20", "550,7,26") + UDP, c._processes(PS), []
        )
        c._deltas(second, prev, "id", True)
        f = second[0]
        self.assertEqual((f["drx"], f["dtx"], f["dretrans"]), (50, 0, 6))
        self.assertEqual(second[2]["drx"], 100)
        other = c._flows(HEADER + TCP, c._processes(PS.replace("15:48:45", "15:58:45")), [])
        self.assertNotEqual(first[0]["id"], other[0]["id"])

    def test_zero_counter_recovery_does_not_replay_prior_bytes(self):
        previous = {}
        for n, delta in [(5000, 0), (0, 0), (0, 0), (6000, 0), (6030, 30)]:
            row = dict(name="en0", rx=n, tx=10)
            previous = c._deltas([row], previous, "name", False)
            self.assertEqual(row["drx"], delta)

    def test_missing_owner_reappearing_socket_and_source_independence(self):
        table = {c._PS: PS, c._NETTOP: HEADER + TCP, c._NETSTAT: LINKS}
        with (
            patch.object(c, "_run", lambda cmd: table[cmd]),
            patch.object(c, "_Mach") as mach,
        ):
            mach.return_value.ticks.return_value = (1, 2, 3, 4)
            sampler = ScriptedCollector(range(0, 40, 3))
            start = sampler.sample()
            self.assertFalse(start["sources"]["physicalRates"])
            self.assertFalse(start["sources"]["networkRates"])
            # A single missing process changes both label and start time.
            table[c._PS] = "\n".join(row for row in PS.splitlines() if "54  47" not in row)
            fallback = sampler.sample()["flows"][0]
            self.assertEqual((fallback["started"], fallback["drx"], fallback["dtx"]), (0, 0, 0))
            table[c._PS] = PS
            self.assertEqual(sampler.sample()["flows"][0]["drx"], 0)
            table[c._NETTOP] = HEADER + UDP
            table[c._NETSTAT] = ""
            idle = sampler.sample()
            self.assertFalse(idle["sources"]["physicalRates"])
            self.assertTrue(idle["sources"]["networkRates"])
            self.assertEqual(idle["flows"][0]["drx"], 100)
            table[c._NETSTAT] = LINKS
            table[c._NETTOP] = HEADER + TCP
            returned = sampler.sample()
            self.assertFalse(returned["sources"]["physicalRates"])
            self.assertEqual(returned["flows"][0]["drx"], 0)
            table[c._NETTOP] = HEADER + TCP.replace("500,300,20", "550,355,24")
            next_poll = sampler.sample()
            self.assertTrue(next_poll["sources"]["physicalRates"])
            self.assertEqual(next_poll["flows"][0]["drx"], 50)
            # A partially parsed poll cannot establish a valid delta baseline.
            table[c._NETTOP] = HEADER + TCP.replace("100,0,100 us", "NaN,0,100 us")
            partial = sampler.sample()
            self.assertFalse(partial["sources"]["networkRates"])
            self.assertEqual(partial["flows"][0]["rx"], 500)
            self.assertEqual(partial["flows"][0]["drx"], 0)
            table[c._NETTOP] = HEADER + TCP
            self.assertFalse(sampler.sample()["sources"]["networkRates"])
            self.assertTrue(sampler.sample()["sources"]["networkRates"])
            table[c._NETSTAT] = LINKS.replace("8000", "0")
            self.assertFalse(sampler.sample()["sources"]["physicalRates"])
            table[c._NETSTAT] = LINKS
            self.assertFalse(sampler.sample()["sources"]["physicalRates"])
            self.assertTrue(sampler.sample()["sources"]["physicalRates"])

    def test_a_closing_program_keeps_its_name_in_the_next_sample(self):
        closing = PS.replace("/usr/local/bin/other-process", "(other-process)")
        listed = iter((PS, closing, PS.replace("  66 ", "  67 "), closing))
        table = {c._NETTOP: HEADER + UDP, c._NETSTAT: LINKS}
        run = patch.object(c, "_run", lambda cmd: next(listed) if cmd == c._PS else table[cmd])
        with run, patch.object(c, "_Mach", FakeMach):
            sampler = c.Collector()
            names = [{flow["app"] for flow in sampler.sample()["flows"]} for _ in range(4)]
        # Once it is gone, a process with this number is no longer known.
        self.assertEqual(names, [{"other-process"}] * 3 + [{"(other-process)"}])

    def test_wake_and_missing_sample(self):
        data = {c._PS: PS, c._NETTOP: HEADER + TCP, c._NETSTAT: LINKS}

        def run(cmd):
            if not data[cmd]:
                raise subprocess.TimeoutExpired(cmd, 2)
            return data[cmd]

        with patch.object(c, "_run", run), patch.object(c, "_Mach", FakeMach):
            sampler = ScriptedCollector([1, 4, 7, 50, 53])
            s1 = sampler.sample()
            self.assertFalse(s1["warnings"])
            data[c._NETTOP] = None
            s2 = sampler.sample()
            self.assertTrue(s2["warnings"])
            self.assertEqual(s2["flows"], [])
            data[c._NETTOP] = HEADER + TCP.replace("500,300,20", "570,300,20")
            s3 = sampler.sample()
            self.assertEqual(s3["flows"][0]["drx"], 0)
            data[c._NETTOP] = HEADER + TCP.replace("500,300,20", "970,300,20")
            s4 = sampler.sample()
            self.assertTrue(s4["warnings"])
            self.assertTrue(s4["sources"]["gap"])
            self.assertFalse(s4["sources"]["physicalRates"])
            self.assertEqual(s4["elapsed"], 0)
            self.assertEqual(s4["flows"][0]["drx"], 0)
            data[c._NETTOP] = HEADER + TCP.replace("500,300,20", "990,300,20")
            s5 = sampler.sample()
            self.assertFalse(s5["warnings"])
            self.assertEqual(s5["flows"][0]["drx"], 20)

    @unittest.skipUnless(
        os.getenv("MAC_COLLECTOR_SMOKE") == "1", "Live local smoke test requires opt-in"
    )
    def test_mac(self):
        sample = c.Collector().sample()
        self.assertFalse(sample["warnings"])
        self.assertGreater(len(sample["processes"]), 0)
        self.assertGreater(len(sample["interfaces"]), 0)
        self.assertTrue(all(not (r["drx"] or r["dtx"]) for r in sample["flows"]))
        self.assertTrue(0 <= sample["system"]["cpu"] <= 100)
        self.assertTrue(0 < sample["system"]["usedRam"] <= sample["system"]["ram"])
        self.assertTrue(json.dumps(sample, allow_nan=False))


if __name__ == "__main__":
    unittest.main()
