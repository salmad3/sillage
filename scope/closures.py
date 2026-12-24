"""Credit the bytes of closed sockets that polling missed, exactly once.

Polling reads cumulative counters from sockets that are open at that moment. A
close event supplies the final counters. The difference belongs to the interval
in which the socket disappeared from the poll.
"""

from typing import NamedTuple

# Polls to remember a socket after it disappears. Its close event can be late.
# Callers accept unpolled sockets only if they opened within the last two
# intervals, so a forgotten socket is always too old to be credited from zero.
KEEP = 4
MAX_PENDING = 20000


class Closed(NamedTuple):
    key: tuple     # Owner, protocol and both endpoints, shared with the poll
    opened: float  # On the clock used for the caller's window
    rx: int        # Final cumulative counts
    tx: int
    detail: dict   # Source-specific fields, returned unchanged


class Credit(NamedTuple):
    event: Closed
    drx: int
    dtx: int
    row: object    # Last polled row, or None if no poll saw the socket


class _Known(NamedTuple):
    rx: int
    tx: int
    row: object
    age: int


def _restarted(row, before):
    # A counter only falls when another socket has taken the same endpoints.
    return before is not None and (0 < row["rx"] < before.rx or 0 < row["tx"] < before.tx)


def _reading(row, before):
    if before is None or _restarted(row, before):
        return _Known(row["rx"], row["tx"], row, 0)
    # nettop can briefly print a blank counter. Keep each last real reading.
    if not row["rx"] and not row["tx"]:
        return before._replace(age=0)
    return _Known(row["rx"] or before.rx, row["tx"] or before.tx, row, 0)


def _started(event, before, baseline):
    """Return the counts to subtract from the final totals."""
    if event.opened >= baseline:
        return before or _Known(0, 0, None, 0)
    # A zero on an older socket can be a blank counter. Assume nothing is new.
    return before._replace(rx=before.rx or event.rx, tx=before.tx or event.tx)


def _credit(event, before):
    # A second source can describe the same transfer, such as QUIC over UDP.
    # Remember the final counts so only the first one is credited.
    after = _Known(max(before.rx, event.rx), max(before.tx, event.tx), before.row, 0)
    return Credit(event, after.rx - before.rx, after.tx - before.tx, before.row), after


class Ledger:
    def __init__(self):
        self.reset()

    def reset(self):
        """Forget everything after a gap, so old totals never become new traffic."""
        self.known, self.pending = {}, {}

    def settle(self, events, live, since, baseline):
        """Return the uncredited bytes of sockets that closed.

        live maps each key in the current poll to its row. An event waits while
        the poll still lists its socket. since is the earliest opening time for
        which a socket absent from every poll can be credited in full. baseline
        is the start of the first poll since the last reset.
        """
        reused = {key for key, row in live.items() if _restarted(row, self.known.get(key))}
        waiting = {key: event for key, event in
                   {**self.pending, **{event.key: event for event in events}}.items()
                   if key not in reused}
        aged = {key: entry._replace(age=entry.age + 1) for key, entry in self.known.items()
                if key not in live and entry.age < KEEP}
        read = {key: _reading(row, self.known.get(key)) for key, row in live.items()}
        known, held, credits = {**aged, **read}, {}, []
        for key, event in waiting.items():
            if key in live:
                held[key] = event
                continue
            before = known.get(key)
            if before is None and event.opened < since:
                continue
            credit, known[key] = _credit(event, _started(event, before, baseline))
            if credit.drx or credit.dtx:
                credits.append(credit)
        self.known, self.pending = known, dict(list(held.items())[-MAX_PENDING:])
        return credits
