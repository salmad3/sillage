"""Decode Windows connection summaries and credit them once, without native calls."""

import ctypes as c
from ipaddress import ip_address
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import closures
from platforms.windows import closed, collector, process, tcp_etw, tcp_events, udp_etw
from platforms.windows.process import Process

TICKS = 10_000_000
NOW = 134_000_000_000_000_000
SHELL = Process(20, NOW - 90 * TICKS, "pwsh.exe", "shell")


def sockaddr(host, port):
    address = ip_address(host)
    if address.version == 4:
        return struct.pack("<H", 2) + struct.pack("!H", port) + address.packed + bytes(8)
    return struct.pack("<H", 23) + struct.pack("!H", port) + bytes(4) + address.packed + bytes(4)


def started(pid, created, path=r"\Device\HarddiskVolume3\Windows\System32\curl.exe", ppid=20, version=3):
    name = path.encode("utf-16-le") + bytes(2)
    if version < 3:
        head = struct.pack("<IQII", pid, created, ppid, 1) + (struct.pack("<I", 0) if version else b"")
        return head + name + bytes(8 * version)
    sid = struct.pack("<BB6sI", 1, 1, bytes(5) + b"\x10", 8192)
    return struct.pack("<IQQIQIIII", pid, 5, created, ppid, 6, 1, 0, 1, 0) + sid + name + bytes(12)


def connected(pid, tcb, local="192.0.2.2", lport=5000, remote="198.51.100.1", rport=443, status=0, version=1):
    left, right = sockaddr(local, lport), sockaddr(remote, rport)
    return (struct.pack("<I", len(left)) + left + struct.pack("<I", len(right)) + right
            + struct.pack("<IIIQ", status, pid, 1, tcb) + bytes(8 * version))


def summary(tcb, rx, tx, retrans=0):
    return struct.pack("<7Q4I", tcb, tx, rx, 1, 1, 2, 2, 0, 0, 0, retrans) + bytes(160)


class DecodeTests(unittest.TestCase):
    def setUp(self):
        self.session = Mock()
        self.session.losses.return_value = (0, 0, 0)
        self.lookup = Mock(return_value=None)
        self.source = tcp_events.Connections(
            session=lambda sink: self.session, lookup=self.lookup,
            drives=lambda: {r"\Device\HarddiskVolume3": "C:"},
        )
        self.addCleanup(self.source.close)

    def feed(self, *events):
        for event, version, stamp, data in events:
            self.source._record(event, version, stamp, data)

    def test_owner_survives_a_process_that_exits_before_the_event_arrives(self):
        for version in range(5):
            with self.subTest(version):
                self.feed((1, version, NOW, started(41, NOW, version=version)),
                          (1033, 1, NOW + 5, connected(41, 7)), (1477, 1, NOW + 9, summary(7, 900, 70, 3)))
                (row,), available = self.source.drain()
                self.assertTrue(available)
                self.assertEqual(row, dict(
                    pid=41, created=NOW, name="curl.exe", ppid=20,
                    image_id=process.image_id(r"C:\Windows\System32\curl.exe"),
                    opened=NOW + 5, opening="connected", closed=NOW + 9, family=4, local="192.0.2.2", lport=5000,
                    remote="198.51.100.1", rport=443, rx=900, tx=70, retrans=3,
                ))
        self.lookup.assert_not_called()

    def test_running_owner_ipv6_accept_and_both_summary_events(self):
        self.lookup.return_value = SHELL
        self.feed((1017, 0, NOW, connected(20, 7, "2001:db8::1", 80, "2001:db8::2", 5000, version=0)),
                  (1352, 0, NOW + 1, summary(7, 10, 20)), (1477, 1, NOW + 1, summary(7, 10, 20)))
        rows, _ = self.source.drain()
        self.assertEqual([(r["name"], r["family"], r["local"], r["lport"], r["opening"], r["rx"], r["tx"])
                          for r in rows], [("pwsh.exe", 6, "2001:db8::1", 80, "accepted", 10, 20)])

    def test_only_the_opening_event_distinguishes_the_two_roles(self):
        self.lookup.return_value = SHELL
        for event, role in ((1017, "accepted"), (1033, "connected")):
            with self.subTest(event=event):
                # Identical addresses, ports and reply-heavy byte counts.
                self.feed((event, 1, NOW, connected(20, 7)), (1477, 1, NOW + 1, summary(7, 10, 900)))
                (row,), _ = self.source.drain()
                self.assertEqual((row["opening"], row["rx"], row["tx"]), (role, 10, 900))

    def test_reused_block_does_not_give_a_late_close_the_new_opening(self):
        self.lookup.return_value = SHELL
        self.feed((1017, 1, NOW, connected(20, 7)), (1033, 1, NOW + 2, connected(20, 7, lport=5001)),
                  (1017, 1, NOW, connected(20, 7)),
                  (1477, 1, NOW + 1, summary(7, 10, 900)), (1477, 1, NOW + 3, summary(7, 11, 800)))
        (row,), _ = self.source.drain()
        self.assertEqual((row["opening"], row["lport"], row["rx"], row["tx"]), ("connected", 5001, 11, 800))

    def test_conflicting_openings_leave_the_role_unknown(self):
        self.lookup.return_value = SHELL
        self.feed((1017, 1, NOW, connected(20, 7)), (1033, 1, NOW, connected(20, 7)),
                  (1477, 1, NOW + 1, summary(7, 10, 900)))
        (row,), _ = self.source.drain()
        self.assertEqual((row.get("opening"), row["rx"], row["tx"]), (None, 10, 900))

    def test_unknown_opening_failed_attempt_and_unverified_owner_are_left_out(self):
        self.feed((1477, 1, NOW, summary(1, 10, 20)),
                  (1033, 1, NOW, connected(41, 2, status=0xC0000236)), (1477, 1, NOW, summary(2, 10, 20)),
                  (1033, 1, NOW, connected(41, 3)), (1477, 1, NOW, summary(3, 10, 20)))
        self.lookup.return_value = Process(41, NOW + 50, "later.exe", "x")
        self.feed((1033, 1, NOW, connected(41, 4)), (1477, 1, NOW, summary(4, 10, 20)))
        self.assertEqual(self.source.drain()[0], [])

    def test_coverage_starts_with_the_first_matched_summary(self):
        self.assertEqual(self.source.drain(), ([], False))
        self.lookup.return_value = SHELL
        self.feed((1033, 1, NOW, connected(20, 7)), (1477, 1, NOW, summary(7, 1, 1)))
        self.assertEqual(len(self.source.drain()[0]), 1)
        self.assertEqual(self.source.drain(), ([], True))

    def test_loss_discards_the_interval_and_every_open_connection(self):
        self.lookup.return_value = SHELL
        self.feed((1033, 1, NOW, connected(20, 7)), (1033, 1, NOW, connected(20, 8)),
                  (1477, 1, NOW, summary(7, 1, 1)))
        self.session.losses.return_value = (1, 0, 0)
        self.assertEqual(self.source.drain(), ([], False))
        self.feed((1477, 1, NOW, summary(8, 1, 1)))
        self.assertEqual(self.source.drain(), ([], True))
        self.feed((1017, 1, NOW, connected(20, 9)))
        self.session.losses.side_effect = OSError("stopped")
        self.assertEqual(self.source.drain(), ([], False))
        self.session.losses.side_effect = None
        self.feed((1477, 1, NOW + 1, summary(9, 1, 1)))
        self.assertEqual(self.source.drain()[0], [])

    def test_denied_session_and_malformed_events(self):
        denied = tcp_events.Connections(session=Mock(side_effect=OSError(5, "denied")), drives=dict)
        self.assertEqual(denied.drain(), ([], False))
        denied.close()
        for event, data in ((1033, connected(20, 7)[:30]), (1477, summary(7, 1, 1)[:60]), (1, started(4, 5)[:50])):
            with self.subTest(event), self.assertRaises((ValueError, struct.error)):
                self.source._record(event, 3 if event == 1 else 1, NOW, data)


class SessionTests(unittest.TestCase):
    def test_only_summary_connection_and_process_start_events_are_enabled(self):
        enabled = []

        def enable(handle, provider, control, level, keywords, everything, timeout, params):
            params = c.cast(params, c.POINTER(udp_etw._Parameters)).contents
            desc = params.EnableFilterDesc.contents
            raw = c.string_at(desc.Ptr, desc.Size)
            count = struct.unpack_from("<H", raw, 2)[0]
            enabled.append((bytes(c.cast(provider, c.POINTER(udp_etw._GUID)).contents), level, keywords,
                            struct.unpack_from(f"<{count}H", raw, 4)))
            return 0

        session = tcp_etw.Session.__new__(tcp_etw.Session)
        session._api, session._trace = Mock(), udp_etw._U64(888)
        session._api.EnableTraceEx2.side_effect = enable
        session._enable()
        self.assertEqual(enabled, [
            (tcp_etw.PROCESS, 4, 0x10, (1,)),
            (tcp_etw.TCPIP, 0xFF, 0x200400000000, (1017, 1033, 1352, 1477)),
        ])

    def test_full_payload_with_version_and_newer_layouts_rejected(self):
        session = tcp_etw.Session.__new__(tcp_etw.Session)
        session._sink, session._invalid = Mock(), 0
        data = summary(7, 900, 70)
        raw = c.create_string_buffer(data, len(data))
        record = udp_etw._Record(Id=1477, Version=1, TimeStamp=NOW, UserDataLength=len(data),
                                 UserData=c.addressof(raw))
        record.ProviderId[:] = tcp_etw.TCPIP
        session._event(c.pointer(record))
        session._sink.assert_called_once_with(1477, 1, NOW, data)
        record.Version = 9
        session._event(c.pointer(record))
        self.assertEqual(session._invalid, 1)


def event(**changes):
    return dict(dict(SHELL._asdict(), ppid=1, opened=NOW + TICKS, closed=NOW + 2 * TICKS, family=4,
                     local="192.0.2.2", lport=5000, remote="198.51.100.1", rport=443,
                     rx=900, tx=70, retrans=3), **changes)


def polled(rx, tx, **changes):
    return dict(dict(pid=20, proto="TCP", local="192.0.2.2", lport=5000, remote="198.51.100.1",
                     rport=443, state="ESTABLISHED", id="a", rx=rx, tx=tx, drx=rx, dtx=tx,
                     retrans=None, dretrans=None), **changes)


class TrackerTests(unittest.TestCase):
    def setUp(self):
        self.tracker = closed.Tracker()
        self.at = NOW
        self.settle(rates=False)

    def settle(self, rows=(), flows=(), rates=True):
        credits = self.tracker.settle(rows, flows, self.at, rates)
        self.at += 3 * TICKS
        return [(credit.drx, credit.dtx) for credit in credits]

    def test_unpolled_connection_and_bytes_before_the_first_counter(self):
        self.assertEqual(self.settle([event()]), [(900, 70)])
        self.setUp()
        self.settle(flows=[polled(0, 0)])
        self.settle(flows=[polled(300, 0)])
        self.assertEqual(self.settle([event()]), [(600, 70)])

    def test_missed_snapshot_does_not_forget_bytes_already_counted(self):
        self.settle(flows=[polled(300, 0)])
        self.settle()
        self.settle(flows=[polled(0, 0)])
        self.settle(flows=[polled(100, 20)])  # The running total restarted.
        self.assertEqual(self.settle([event()]), [(500, 50)])

    def test_new_socket_on_the_same_endpoints_starts_from_zero(self):
        self.settle(flows=[polled(300, 0)])
        self.settle(flows=[polled(100, 20, id="b")])
        self.assertEqual(self.settle([event()]), [(800, 50)])

    def test_connection_from_before_the_baseline_never_adds_earlier_bytes(self):
        self.settle(flows=[polled(300, 0)])
        self.assertEqual(self.settle([event(opened=NOW - 1)]), [])

    def test_long_connection_keeps_its_polled_total(self):
        self.settle(flows=[polled(300, 0)])
        self.assertEqual(self.settle([event(closed=NOW + 120 * TICKS)]), [])

    def test_mapped_and_scoped_addresses_match_the_poll(self):
        for table, trace in (("::ffff:192.0.2.2", "192.0.2.2"), ("fe80::1%7", "fe80::1%7"), ("fe80::1%7", "fe80::1")):
            with self.subTest(table):
                self.setUp()
                self.settle(flows=[polled(300, 0, local=table)])
                self.assertEqual(self.settle([event(local=trace)]), [(600, 70)])

    def test_late_summary_counts_every_byte_once(self):
        """Windows can deliver a summary several polls after the connection closed."""
        for polls in range(4):
            for delay in range(1, closures.KEEP):
                with self.subTest(polls=polls, delay=delay):
                    self.setUp()
                    self.settle()
                    opened = self.at - TICKS
                    total = 0
                    for index in range(polls):
                        self.settle(flows=[polled(100 * index, 0, drx=100 if index else 0)])
                        total += 100 if index else 0
                    summary = event(opened=opened, closed=self.at - TICKS // 2)
                    for _ in range(delay - 1):
                        self.settle()
                    total += sum(rx for rx, _ in self.settle([summary]))
                    self.assertEqual(total, 900)

    def test_summary_later_than_the_ledger_remembers_is_left_out(self):
        self.settle(flows=[polled(300, 0)])
        for _ in range(closures.KEEP):
            self.settle()
        # It opened just before the only poll that saw it.
        self.assertEqual(self.settle([event(opened=NOW + 3 * TICKS - 1)]), [])

    def test_gap_starts_a_new_window(self):
        self.settle(rates=False)
        self.assertEqual(self.settle([event()]), [])


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.when = (NOW // TICKS) - 11_644_473_600
        self.monitor, self.events, self.host = Mock(), Mock(), Mock()
        self.monitor.sample.return_value = dict(processes=[], elapsed=3, warnings=[])
        self.events.drain.return_value = ([], True)
        self.host.processes.return_value = [dict(SHELL._asdict(), ticks=1, rss=1, ppid=1)]
        self.host.memory.return_value, self.host.cpu.return_value = (1000, 450), (1, 2)
        self.host.interfaces.return_value = {}
        self.sample = collector.Collector(None, connections=self.events, monitor=self.monitor,
                                          sources=self.host, wall=lambda: self.when, clock=lambda: self.when)

    def poll(self, *rows):
        self.when += 3
        self.events.drain.return_value = (list(rows), True)
        return self.sample.sample()

    def test_exited_command_becomes_a_measured_closed_flow(self):
        self.poll()
        row = event(pid=41, name="curl.exe", image_id="curl", ppid=20,
                    opened=NOW + 4 * TICKS, closed=NOW + 5 * TICKS)
        result = self.poll(row)
        self.assertTrue(result["sources"]["events"])
        self.assertTrue(result["sources"]["tcpRates"])
        (flow,) = result["flows"]
        self.assertIsNone(flow.get("opening"))
        self.assertEqual({key: flow[key] for key in ("app", "name", "pid", "ppid", "state", "closed", "measured",
                                                     "drx", "dtx", "rx", "tx", "dretrans", "rtt")},
                         dict(app="curl.exe", name="curl.exe", pid=41, ppid=20, state="CLOSED", closed=True,
                              measured=True, drx=900, dtx=70, rx=900, tx=70, dretrans=3, rtt=None))
        self.assertEqual(self.poll()["flows"], [])

    def test_opening_is_independent_of_polling_and_transfer_direction(self):
        self.poll()
        row = event(opened=NOW + 4 * TICKS, closed=NOW + 7 * TICKS, rx=50, tx=900)
        endpoint = dict(row, created=row["opened"], state="ESTABLISHED", status="measured", rtt=None, rx=20, tx=800)
        self.monitor.sample.return_value["processes"] = [dict(SHELL._asdict(), connections=[endpoint])]
        (live,) = self.poll()["flows"]
        self.assertIsNone(live.get("opening"))
        self.monitor.sample.return_value["processes"] = []
        (closed_row, short) = self.poll(dict(row, opening="accepted"), dict(row, lport=5001, opening="connected"))["flows"]
        self.assertEqual((closed_row["opening"], closed_row["drx"], closed_row["dtx"]), ("accepted", 30, 100))
        self.assertEqual((short["opening"], short["drx"], short["dtx"]), ("connected", 50, 900))
        self.assertEqual(self.poll()["flows"], [])

    def test_opening_does_not_cross_process_lifetimes(self):
        row = event(opening="accepted")
        before = polled(100, 30, lifetime=str(SHELL.created - TICKS))
        observed = closures.Closed((), row["opened"], row["rx"], row["tx"], row)
        credit = closures.Credit(observed, 800, 40, before)
        self.assertIsNone(collector._closed_flow(credit)["opening"])

    def test_close_stops_events_and_absence_reports_no_coverage(self):
        self.sample.close()
        self.sample.close()
        self.events.close.assert_called_once()
        self.assertFalse(self.poll()["sources"]["events"])


if __name__ == "__main__":
    unittest.main()
