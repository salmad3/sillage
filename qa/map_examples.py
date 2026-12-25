"""A fictional map that passes through the real joining and route logic."""
from collections import Counter
from pathlib import Path
import sqlite3
import sys
import types
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import companies
import pathmap
from companies import Network
from tracer import Hop, Route

# Invented companies on addresses reserved for documentation.
NAMES = {
    "203.0.113.": "Maple Cable Inc.", "198.51.100.": "Long Haul Transit", "192.0.2.": "Northern Exchange",
    "2001:db8:1:": "Lattice CDN", "2001:db8:2:": "Forge Hosting", "2001:db8:3:": "Pages Edge", "2001:db8:4:": "Parcel Cloud",
    "2001:db8:5:": "Meridian Audience Network", "2001:db8:6:": "Harbor Mail Ltd", "2001:db8:7:": "Quarry Objects",
}
NETWORKS = {start: Network(f"as{64500 + i}", name) for i, (start, name) in enumerate(NAMES.items())}
LATTICE, FORGE, PAGES, PARCEL, MERIDIAN, HARBOR, QUARRY = (f"2001:db8:{i}::10" for i in range(1, 8))
UNLISTED = "2001:db8:99::10"
ISP = [("203.0.113.1", 9), ("203.0.113.9", 14), ("203.0.113.77", 16)]
LONG, NORTH, NONE = [("198.51.100.4", 21), ("198.51.100.8", 24)], [("192.0.2.5", 19)], [(None, None)]
HOME = [("192.168.1.1", 3)]
# App, address, port, received, sent, connections in the latest sample
TALK = (
    ("Loam Browser", LATTICE, 443, 61_000_000, 1_400_000, 6), ("Loam Browser", PAGES, 443, 18_200_000, 900_000, 3),
    ("Loam Browser", MERIDIAN, 443, 2_100_000, 640_000, 4), ("Loam Browser", QUARRY, 443, 9_700_000, 88_000, 1),
    ("Loam Browser", UNLISTED, 8443, 340_000, 21_000, 0), ("Rook Sync", PARCEL, 443, 3_900_000, 74_000_000, 2),
    ("Fieldnote FM", LATTICE, 443, 14_800_000, 120_000, 1), ("Trellis Chat", PAGES, 443, 1_900_000, 760_000, 2),
    ("Trellis Chat", LATTICE, 443, 5_200_000, 41_000, 0), ("Cedar Edit", FORGE, 22, 6_400_000, 2_800_000, 1),
    ("Atlas Inbox", HARBOR, 993, 1_100_000, 96_000, 1), ("Prism Roll", PARCEL, 443, 800_000, 5_600_000, 0),
)
PATHS = {
    LATTICE: (ISP + [(LATTICE, 17)], True), PAGES: (ISP + NONE + [(PAGES, 18)], True),
    PARCEL: (ISP + LONG + NONE + [(PARCEL, 31)], True), FORGE: (ISP + LONG + NONE * 2 + [(FORGE, 38)], True),
    MERIDIAN: (ISP + NORTH + [(MERIDIAN, 26)], True), HARBOR: (ISP, False), QUARRY: (ISP + LONG + [(QUARRY, 96)], True),
}


def _lookup(address):
    return next((found for start, found in NETWORKS.items() if address.startswith(start)), companies.UNLISTED)


def _database(now):
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript("CREATE TABLE connections(id,app,remote,rport,proto,scope);CREATE TABLE socket_delta(t,session,rx,tx)")
    for i, (app, remote, port, rx, tx, _) in enumerate(TALK):
        db.execute("INSERT INTO connections VALUES(?,?,?,?,'tcp','Internet')", (i, app, remote, port))
        db.execute("INSERT INTO socket_delta VALUES(?,?,?,?)", (now - i * 7, i, rx, tx))
    return db


def reports(now):
    """Return the page before tracing, while it runs, with routes, and behind a tunnel."""
    db = _database(now)
    flows = [dict(app=app, remote=remote, scope="Internet", peer=True, down=rx // 300, up=tx // 300)
             for app, remote, _, rx, tx, count in TALK for _ in range(count)]
    tunnel = Route((Hop("192.0.2.77", 11.0), Hop("198.51.100.4", 19.0), Hop(LATTICE, 24.0)), True)

    def page(routes=None, job=None, **q):
        state = dict(dict(running=False, done=0, total=0, failed=0), **(job or {}))
        engine = types.SimpleNamespace(
            live=True, current=dict(ts=now, flows=flows), survey=types.SimpleNamespace(routes=lambda: routes or {}, job=lambda: state),
            rows=lambda sql, args=(): [dict(row) for row in db.execute(sql, args)])
        return pathmap.report(engine, now, q)

    with patch.object(companies, "lookup", _lookup), patch.object(pathmap.tracer, "neighbours", tuple), \
         patch.object(pathmap, "classify", lambda a: "Private" if a.startswith("192.168.") else "Internet"):
        routes = {pathmap.company_of(address).key: pathmap.Traced(address, Route(tuple(Hop(*hop) for hop in HOME + hops), reached), False, now - 95)
                  for address, (hops, reached) in PATHS.items()}
        fresh, traced = page(), page(routes)
        links = Counter(link["app"] for link in fresh["links"])
        chosen = {("app:" + app): page(routes, app=app)["connections"] for app in links}
        chosen.update({("company:" + c["key"]): page(routes, company=c["key"])["connections"] for c in fresh["companies"]})
        return dict(
            fresh=fresh, traced=traced, chosen=chosen,
            running=page(job=dict(running=True, done=3, total=7)),
            some=page({key: route for key, route in list(routes.items())[:4]}),
            tunnel=page({pathmap.company_of(LATTICE).key: pathmap.Traced(LATTICE, tunnel, True, now)}),
            silent=page({key: route._replace(route=Route((), False)) for key, route in routes.items()}),
        )
