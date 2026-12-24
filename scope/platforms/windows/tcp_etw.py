"""One private consumer of Windows connection summaries and process starts.

These events are rare compared with data transfer. Windows filters them by ID,
so a busy connection adds no work until it closes.
"""

import ctypes as c
import uuid

from . import udp_etw

TCPIP = uuid.UUID("2f07e2ee-15db-40f1-90ef-9d7ba282188a").bytes_le
PROCESS = uuid.UUID("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716").bytes_le

PROCESS_START = 1
ACCEPTED, CONNECTED = 1017, 1033
# Newer Windows versions add the second. Both begin with the same fields.
SUMMARIES = 1352, 1477
# Summaries use a custom severity above Verbose. A standard level drops them.
_ANY_LEVEL = 0xFF
_CONNECT_PATH, _SUMMARY = 0x400000000, 0x200000000000


class Session(udp_etw.Session):
    label = "TCP"
    # Process starts come first, so an owner is known before it connects.
    providers = {
        PROCESS: udp_etw.Provider(0x10, {PROCESS_START: 24}, frozenset(range(5))),
        TCPIP: udp_etw.Provider(
            _CONNECT_PATH | _SUMMARY, {ACCEPTED: 28, CONNECTED: 28, **dict.fromkeys(SUMMARIES, 72)},
            frozenset((0, 1)), _ANY_LEVEL,
        ),
    }

    def _deliver(self, record, _):
        self._sink(record.Id, record.Version, record.TimeStamp,
                   c.string_at(record.UserData, record.UserDataLength))
