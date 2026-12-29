"""Synthetic runs that pass through the real record store and comparison."""
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import run_compare
import runs

TRACE = dict(trace="4bf92f3577b34da6a3ce929d0e0e4736", parent="00f067aa0ba902b7")
COMMAND = "/Applications/Sillage.app/Contents/Resources/sillage"
# Documentation addresses with invented operators
OPERATORS = {
    "198.51.100.1": ("64500", "Lattice CDN"), "192.0.2.4": ("64501", "Forge Hosting"),
    "192.0.2.7": ("64502", "Pages Edge"), "198.51.100.16": ("64503", "Parcel Cloud"),
    "192.0.2.12": ("64504", "Mirror Network"),
}
# Program, programs above it, address, port, start, length, received, sent
INSTALL = (
    ("node", [], "198.51.100.11", 443, 0.4, 3.1, 1_842_000, 41_200),
    ("node", [], "198.51.100.12", 443, 0.5, 4.8, 12_610_000, 88_400),
    ("node", [], "198.51.100.13", 443, 2.2, 2.6, 5_120_000, 32_900),
    ("git-remote-https", ["node", "git"], "192.0.2.40", 443, 5.6, 1.2, 412_000, 9_300),
)
SCRIPT = (
    ("curl", ["node", "sh"], "192.0.2.77", 443, 7.3, 0.7, 2_930_000, 1_900),
    ("node", ["node", "sh"], "198.51.100.160", 443, 8.4, 0.5, 5_400, 118_000),
)
MIRROR = (("node", [], "192.0.2.120", 443, 1.1, 0.9, 88_000, 2_100),)
FETCH = (("curl", [], "192.0.2.121", 443, 0.1, 0.4, 24_300, 780),)


def _operator(address):
    asn, name = OPERATORS[address[:-1]]
    return dict(asn=asn, name=name)


def _rows(start, entries):
    return [dict(process=name, pid=5100 + index, parents=above, proto="TCP", local="10.0.1.24",
                 lport=52000 + index, remote=remote, rport=port, opened=start + after,
                 closed=start + after + length, measured=True, rx=rx, tx=tx, retrans=0)
            for index, (name, above, remote, port, after, length, rx, tx) in enumerate(entries)]


def _save(store, index, name, start, entries, length, **changes):
    coverage = runs.coverage(("TCP", "UDP"))
    summary = dict(id=f"20261210-1{index:05}-0000{index:02x}", name=name, key=name, status="finished",
                   exit=0, started=start, updated=start + length, ended=start + length,
                   trace=None, coverage=coverage)
    store.save(dict(summary, **changes), _rows(start, entries))


def reports(now):
    """Return the list and every report the page can request."""
    with tempfile.TemporaryDirectory() as folder, patch.object(runs.time, "time", return_value=now), \
         patch.object(run_compare.routing, "lookup", _operator), \
         patch.object(run_compare, "address_scope", return_value="Internet"):
        store = runs.Store(folder)
        for index, before in enumerate((7200, 5400, 3600), 1):
            _save(store, index, "npm", now - before, (*INSTALL, *MIRROR), 9.4)
        _save(store, 4, "curl", now - 1900, FETCH, 0.6, exit=22)
        _save(store, 5, "npm", now - 240, (*INSTALL, *SCRIPT), 9.8, trace=TRACE)
        listing = dict(store.listing(), command=COMMAND)
        details = {}
        for run in listing["runs"]:
            details[run["id"]] = run_compare.load(store, run["id"])
            for past in store.earlier(run):
                details[run["id"] + past["id"]] = run_compare.load(store, run["id"], past["id"])
    return dict(listing=listing, details=details)
