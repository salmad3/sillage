"""Add the traffic of closed Windows connections that polling did not count."""

import closures

TICKS = 10_000_000
# Counters start at the first poll of a connection. Its earlier bytes appear
# only in the closing summary. Do not report them long after they were sent.
MAX_AGE = 60 * TICKS


def _host(address):
    text = address.partition("%")[0]
    return text[7:] if text.startswith("::ffff:") and "." in text else text


def _key(row):
    return row["pid"], _host(row["local"]), row["lport"], _host(row["remote"]), row["rport"]


class Tracker:
    def __init__(self):
        self.ledger, self.tallies = closures.Ledger(), {}
        self.baseline, self.starts = None, ()

    def _tally(self, flows):
        """Add up what each connection was credited, across a missed snapshot."""
        kept = {token: (rx, tx, age + 1) for token, (rx, tx, age) in self.tallies.items()
                if age < closures.KEEP}
        counted = {}
        for flow in flows:
            rx, tx, _ = self.tallies.get(flow["id"], (0, 0, 0))
            counted[flow["id"]] = rx + flow["drx"], tx + flow["dtx"], 0
        self.tallies = {**kept, **counted}
        return {_key(flow): dict(flow, rx=counted[flow["id"]][0], tx=counted[flow["id"]][1])
                for flow in flows}

    def settle(self, rows, flows, start, rates):
        """Return the uncredited bytes for each connection. All times are FILETIME ticks."""
        if not rates or self.baseline is None:
            self.ledger.reset()
            self.tallies = {}
            self.baseline, self.starts = start, (start,)
            return []
        events = [closures.Closed(_key(row), row["opened"], row["rx"], row["tx"], row) for row in rows
                  if row["opened"] >= self.baseline and row["closed"] - row["opened"] <= MAX_AGE]
        live = self._tally([f for f in flows if f["proto"] == "TCP" and f["remote"] != "*"])
        # Windows can deliver a summary more than one poll late. Look back as far
        # as the ledger remembers, so a polled connection is never counted twice.
        since, self.starts = self.starts[0], (*self.starts, start)[-closures.KEEP:]
        return self.ledger.settle(events, live, since, self.baseline)
