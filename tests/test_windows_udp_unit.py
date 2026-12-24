"""Prove datagram decoding, lifetime boundaries, and failure handling offline."""

import ctypes as c
from ipaddress import ip_address
from pathlib import Path
import struct
import sys
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
from platforms.windows import udp, udp_etw
from platforms.windows.process import Process

_OWNER = Process(41, 133000000000000007, "example.exe", "image-a")


def event(size, pid=41, local="192.0.2.1", remote="198.51.100.8", port=443, receive=False):
    left, right = ip_address(local).packed, ip_address(remote).packed
    src, dest = (left, 31002), (right, port)
    if receive:
        src, dest = dest, src
    return (struct.pack("<II", pid, size) + dest[0] + src[0] + struct.pack("!HH", dest[1], src[1]))


class AttributionTests(unittest.TestCase):
    def setUp(self):
        self.session = Mock()
        self.session.losses.return_value = (0, 0, 0)
        self.lookup = Mock(return_value=_OWNER)
        self.source = udp.Datagrams(session=lambda sink: self.session, lookup=self.lookup)
        self.addCleanup(self.source.close)

    def test_interval_directions_endpoints_and_idle(self):
        self.source._record(42, _OWNER.created, event(301))
        self.source._record(43, _OWNER.created, event(502, receive=True))
        self.source._record(42, _OWNER.created, event(74))
        self.source._record(42, _OWNER.created, event(645, port=8443))
        rows, warnings, valid = self.source.sample()
        self.lookup.assert_called_once_with(41)
        self.assertTrue(valid)
        self.assertFalse(warnings)
        self.assertEqual(rows, [
            dict(_OWNER._asdict(), family=4, local="192.0.2.1", lport=31002,
                 remote="198.51.100.8", rport=443, rx=502, tx=375),
            dict(_OWNER._asdict(), family=4, local="192.0.2.1", lport=31002,
                 remote="198.51.100.8", rport=8443, rx=0, tx=645),
        ])
        self.assertEqual(self.source.sample(), ([], [], True))

    def test_ipv6_order_and_shared_remote(self):
        owners = {41: _OWNER, 42: _OWNER._replace(pid=42, image_id="image-b")}
        self.lookup.side_effect = owners.get
        for pid in owners:
            self.source._record(58, _OWNER.created, event(pid, pid, "2001:db8::1", "2001:db8::a"))
            self.source._record(59, _OWNER.created, event(17, pid, "2001:db8::1", "2001:db8::a", receive=True))
        rows, _, valid = self.source.sample()
        self.assertTrue(valid)
        self.assertEqual([r["pid"] for r in rows], [41, 42])
        for row in rows:
            self.assertEqual(row, dict(owners[row["pid"]]._asdict(), local="2001:db8::1", lport=31002,
                                       remote="2001:db8::a", rport=443, family=6, rx=17, tx=row["pid"]))

    def test_pid_reuse_out_of_order_and_exited_process(self):
        self.source._record(42, _OWNER.created + 100, event(20))
        self.source._record(43, _OWNER.created - 1, event(13, receive=True))
        self.source._record(42, _OWNER.created, event(7, pid=4))
        self.lookup.side_effect = {41: _OWNER}.get
        rows, warnings, _ = self.source.sample()
        self.assertFalse(rows)
        self.assertTrue(warnings)

    def test_counter_changes_overflow_and_consumer_failure_discard_intervals(self):
        for counts in [(3, 0, 0), (3, 1, 0), (3, 1, 1)]:
            self.session.losses.return_value = counts
            self.source._record(42, _OWNER.created, event(80))
            self.assert_invalid()
            self.assertEqual(self.source.sample(), ([], [], True))
        with patch.object(udp, "_MAX_FLOWS", 1):
            self.source._record(42, _OWNER.created, event(200))
            self.source._record(42, _OWNER.created, event(10, port=5048))
            self.assertEqual(len(self.source._flows), 1)
            self.assert_invalid()
        self.session.losses.side_effect = OSError("consumer stopped")
        self.assert_invalid()

    def assert_invalid(self):
        rows, warnings, valid = self.source.sample()
        self.assertFalse(valid)
        self.assertFalse(rows)
        self.assertTrue(warnings)

    def test_denial_and_duplicate_close(self):
        denied = udp.Datagrams(session=Mock(side_effect=OSError(5, "access denied")))
        self.assertIn("administrator", denied.sample()[1][0])
        self.assertFalse(denied.sample()[2])
        denied.close()
        self.source.close()
        self.source.close()
        self.session.close.assert_called_once_with()
        self.assert_invalid()


class TraceTests(unittest.TestCase):
    def test_x64_arm64_layout(self):
        self.assertEqual((c.sizeof(udp_etw._Properties), c.sizeof(udp_etw._Record),
                          c.sizeof(udp_etw._Logfile)), (120, 112, 448))
        self.assertEqual(udp_etw._Logfile.EventRecordCallback.offset, 424)
        self.assertEqual(udp_etw._Record.UserDataLength.offset, 86)
        self.assertEqual(udp_etw._Record.UserData.offset, 96)
        self.assertEqual(udp_etw._Parameters.EnableFilterDesc.offset, 32)

    def test_start_failure_never_controls_an_existing_trace(self):
        api = Mock()
        api.StartTraceW.return_value = 183  # ERROR_ALREADY_EXISTS
        with patch.object(udp_etw, "_api", return_value=api):
            with self.assertRaises(OSError):
                udp_etw.Session(Mock())
        api.OpenTraceW.assert_not_called()
        api.ControlTraceW.assert_not_called()
        api.CloseTrace.assert_not_called()

    def test_only_sessions_of_a_process_that_is_gone_are_stopped(self):
        mine, gone, other = (f"Sillage-{kind}-{pid}-134-{'a' * 32}" for kind, pid in (("TCP", 7), ("UDP", 8), ("DNS", 8)))
        names = [mine, gone, other, "Sillage-TCP-8-" + "a" * 32, gone + "x", "NT Kernel Logger"]
        self.assertEqual(udp_etw.abandoned(names, lambda *owner: owner == (8, 134)), [gone])
        api = Mock()

        def query(found, size, count):
            for props, name in zip(found, names):
                data = (name + "\0").encode("utf-16-le" if c.sizeof(c.c_wchar) == 2 else "utf-32-le")
                c.memmove(c.addressof(props.contents) + props.contents.LoggerNameOffset, data, len(data))
            c.cast(count, c.POINTER(c.c_uint32))[0] = len(names)
            return 0

        api.QueryAllTracesW.side_effect = query
        with patch.object(udp_etw.process, "ended", lambda *owner: owner == (8, 134)):
            udp_etw._sweep(api)
        self.assertEqual([call.args[1] for call in api.ControlTraceW.call_args_list], [gone])
        api.QueryAllTracesW.side_effect, api.QueryAllTracesW.return_value = None, 5
        self.assertEqual(udp_etw._names(api), [])

    def test_udp_only_no_log_file_and_cleanup_on_enable_failure(self):
        for enable_status in (0, 5):
            api = Mock()
            stopped = threading.Event()
            controls = []

            def start(handle, name, props):
                self.assertTrue(name.startswith("Sillage-UDP-"))
                options = c.cast(props, c.POINTER(udp_etw._Properties)).contents
                self.assertEqual((options.LogFileMode, options.LogFileNameOffset), (0x100, 0))
                c.cast(handle, c.POINTER(c.c_uint64))[0] = 888
                return 0

            def enable(handle, provider, control, level, keywords, all_keywords, timeout, params):
                self.assertEqual((handle.value, control, keywords), (888, 1, 0x30))
                params = c.cast(params, c.POINTER(udp_etw._Parameters)).contents
                self.assertEqual((params.Version, params.FilterDescCount), (2, 1))
                desc = params.EnableFilterDesc.contents
                self.assertEqual((desc.Type, desc.Size), (0x80000200, 12))
                self.assertEqual(struct.unpack("<BBH4H", c.string_at(desc.Ptr, desc.Size)),
                                 (1, 0, 4, 42, 43, 58, 59))
                return enable_status

            def control(handle, name, props, command):
                controls.append((handle.value, name, command))
                options = c.cast(props, c.POINTER(udp_etw._Properties)).contents
                options.EventsLost, options.RealTimeBuffersLost = 9, 3
                return 0

            api.StartTraceW.side_effect = start
            api.OpenTraceW.return_value = 123
            api.EnableTraceEx2.side_effect = enable
            api.ProcessTrace.side_effect = lambda *_: stopped.wait(5)
            api.ControlTraceW.side_effect = control
            api.CloseTrace.side_effect = lambda _: stopped.set()
            with patch.object(udp_etw, "_api", return_value=api):
                if enable_status:
                    with self.assertRaises(OSError):
                        udp_etw.Session(Mock())
                else:
                    session = udp_etw.Session(Mock())
                    try:
                        self.assertEqual(session.losses(), (9, 3, 0))
                        self.assertEqual(controls.pop(), (888, None, 0))
                    finally:
                        session.close()
                    session.close()
                    self.assertFalse(session._thread.is_alive())
                    with self.assertRaises(OSError):
                        session.losses()
            self.assertEqual(controls, [(888, None, 1)])
            api.CloseTrace.assert_called_once()
            self.assertEqual(api.CloseTrace.call_args.args[0].value, 123)

    def test_skip_unrelated_providers_and_reject_malformed_records(self):
        session = udp_etw.Session.__new__(udp_etw.Session)
        session._sink = Mock()
        session._invalid = 0
        record = udp_etw._Record()
        record.Id = 43
        record.TimeStamp = _OWNER.created
        pointer = c.pointer(record)
        session._event(pointer)
        record.ProviderId[:] = udp_etw._PROVIDER
        record.Id = 11  # TCP
        session._event(pointer)
        self.assertEqual(session._invalid, 0)
        record.Id = 43
        session._event(pointer)
        prefix = event(100, receive=True)
        raw = c.create_string_buffer(prefix + bytes(12))
        record.UserData = c.addressof(raw)
        record.UserDataLength = len(prefix) - 1
        session._event(pointer)
        record.UserDataLength = c.sizeof(raw)
        record.Version = 1
        session._event(pointer)
        self.assertEqual(session._invalid, 3)
        session._sink.assert_not_called()
        record.Version = 0
        session._event(pointer)
        session._sink.assert_called_once_with(43, _OWNER.created, prefix)


if __name__ == "__main__":
    unittest.main()
