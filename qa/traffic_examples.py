"""One fictional browsing session for the two Site traffic figures."""
from random import Random
from tempfile import TemporaryDirectory
from unittest.mock import patch

import browserlink
import engine
from platforms import replay
import tabtraffic

APP = "Loam Browser"
SITE = "atlas.example"
# Poll offsets and relative sizes of successive map tile batches.
PANS = ((3, 16), (15, 36), (24, 10), (36, 54), (45, 24), (63, 11),
        (72, 48), (83, 20), (94, 30), (103, 100), (119, 18), (136, 45))
# Site, request interval in polls, typical response bytes and host prefixes.
BACKGROUND = (
    ("radio", 4, 298000, ("stream", "audio", "covers")),
    ("gallery", 9, 518000, ("photos", "static", "albums", "cdn")),
    ("journal", 13, 326000, ("pages", "images", "assets")),
    ("inbox", 6, 81000, ("mail", "files")),
    ("reader", 11, 102000, ("text", "covers")),
    ("weather", 16, 111000, ("api", "radar", "tiles")),
    ("library", 22, 82000, ("catalog", "covers")),
    ("notes", 9, 11900, ("sync",)),
    ("calendar", 21, 6500, ("api",)),
    ("search", 27, 17000, ("index", "images")),
)


def populate(e, now):
    rng = Random(73)
    db = e.db
    addresses = {}
    labels = {}
    measured = []

    def label(key):
        if key not in labels:
            labels[key] = f"{rng.getrandbits(96):024x}"
        return labels[key]

    def transfer(host, payload, sent, session, *, site=SITE, profile=1, lane=0):
        # One observed socket delta can cover several completed responses.
        # Include some framing overhead in the socket reading only.
        address = addresses.setdefault(host, f"192.0.2.{len(addresses) + 1}")
        sid = f"{host}/{session}/{profile}/{lane}"
        received = payload + payload // 52 + 86
        db.execute(
            """INSERT INTO connections(id,first,last,app,remote,rport,scope,rx,tx)
               VALUES(?,?,?,?,?,443,'Internet',?,?)
               ON CONFLICT(id) DO UPDATE SET last=excluded.last,
                   rx=rx+excluded.rx,tx=tx+excluded.tx""",
            (sid, tick, tick, APP, address, received, sent),
        )
        db.execute("INSERT INTO socket_delta VALUES(?,?,?,?)", (tick, sid, received, sent))
        if not site:
            return
        db.execute(
            """INSERT OR IGNORE INTO browser_events(tick,t,ip,port,host,kind,source,app)
               VALUES(?,?,?,443,?,'site',?,?)""", (tick, tick, address, host, site, APP)
        )
        if tick < now - 297:
            return  # Precision starts two minutes into the seven-minute window.
        # Two maps in profile 1 reuse the same connections. A third map
        # belongs to profile 2, which has its own connection pool.
        sizes = [(0, payload)]
        if site == SITE and profile == 1:
            if host == SITE:
                sizes = [(1, payload)]
            elif payload >= 50000:
                second = rng.randrange(payload // 8, payload // 2)
                sizes = [(0, payload - second), (1, second)]
        for tab, size in sizes:
            measured.append(dict(
                app=APP, t=tick, site=site, host=host, rx=size, protocol="h2",
                profile=label(profile), tab=label((site, profile, tab)),
                request=f"{len(measured):024x}",
            ))

    for i in range(1, 141):
        tick = now - 420 + i * 3
        db.execute("INSERT INTO readings(t,elapsed) VALUES(?,3)", (tick,))
        db.execute("INSERT INTO detail_ticks VALUES(?)", (tick,))
        first = len(measured)
        # Pan, fetch imagery and labels, occasionally sync an edited route.
        for start, scale in PANS:
            age = i - start
            if not 0 <= age < 9:
                continue
            weight = (14, 47, 100, 65, 31, 17, 10, 6, 3)[age] * scale
            if age != 2:
                weight = weight * rng.randrange(45, 135) // 100
            profile = 2 if start in (63, 72, 119) else 1
            if age < 6:
                transfer("tiles.example", weight * 186 + rng.randrange(9000), 1280 + weight, start // 20,
                         profile=profile)
            if (1 if scale < 30 else 2) <= age <= 7:
                transfer("imagery.example", weight * 514 + rng.randrange(24000), 416 + weight * 3,
                         start, profile=profile)
            if age in (2, 4):
                transfer(SITE, weight * 15 + 3110, 913 + scale * 36, start // 25, profile=profile)
            sync = age == (2 if scale >= 60 else 5)
            if age in (0, 3, 8) or sync:
                sent = rng.randrange(2000, 24000) + (scale * 2750 if sync else 0)
                transfer("sync.example", rng.randrange(910, 7800), sent, start // 35, profile=profile)

        for number, (name, interval, typical, hosts) in enumerate(BACKGROUND):
            if (i + number * 3) % interval:
                continue
            site = name + ".example"
            host = hosts[(i // interval) % len(hosts)] + "." + site
            profile = 1 + number % 2
            transfer(host, rng.randrange(typical // 2, typical * 2), rng.randrange(720, 16384),
                     i // 45, site=site, profile=profile)
            if name == "gallery" and i % 2:  # Two parallel sockets make the estimate ambiguous.
                transfer(host, rng.randrange(35000, 92000), 1870, i // 45, site=site,
                         profile=profile, lane=1)
        if i % 7 == 0:
            transfer("background.example", rng.randrange(34000, 275000), 915, 0, site=None)
        tabtraffic.observe(e, tick, measured[first:])
    return set(addresses.values()), measured


def reports(now):
    # The caller blocks networking and subprocesses before importing this module.
    with TemporaryDirectory() as folder, patch.object(engine, "now", lambda: now), \
         patch.object(browserlink, "APPS", (APP,)):
        e = engine.Engine(folder, host=replay)
        try:
            assert e.collector is None and not e.browser.listening
            e.browser.enabled = True
            status = dict(enabled=True, listening=True, last=now, error="")
            with e.db:
                addresses, records = populate(e, now)
            # Permit only these documentation addresses, and simulate the
            # link indicator without opening a receiver or registering a helper.
            with patch.object(browserlink, "canonical", lambda ip: ip if ip in addresses else ""), \
                 patch.object(e.browser, "status", return_value=status):
                query = dict(action="siteTraffic", span=420)
                source = e.handle(query)
                query.update(group="measured", sort="rx")
                measured = e.handle(query)
                tab = measured["details"][0]
                selected = e.handle(dict(query, select=measured["selected"]["key"], tabKey=tab["key"]))

            assert source["selected"]["name"] == measured["selected"]["name"] == SITE
            assert all(row["app"] == APP for row in measured["details"])
            assert all(row["name"].endswith(".example") for row in source["rows"] + source["details"])
            assert all(row[k].endswith(".example") for row in records for k in ("host", "site"))
            s = source["summary"]
            points = source["timeline"]["points"]
            assert len(points) == 140 and points[-1]["t"] == now
            for direction in ("rx", "tx"):
                assert s["public"][direction] == sum(s[k][direction] for k in ("assigned", "shared", "unmatched"))
                assert source["selected"][direction] == sum(p[direction] for p in points)
            for metric in ("rx", "tx", "newConnections"):
                assert all(p[metric] == sum(r[metric] for r in p["peers"]) for p in points)
            assert measured["summary"]["rx"] == sum(r["rx"] for r in records)
            assert measured["summary"]["requests"] == len(records)
            assert len(measured["details"]) == 3 and len({r["profile"] for r in measured["details"]}) == 2
            assert measured["selected"]["rx"] == sum(r["rx"] for r in measured["details"])
            assert tab["rx"] == sum(h["rx"] for h in selected["hosts"])
            assert tab["matches"] == sum(h["matches"] for h in selected["hosts"])
            return dict(source=source, measured=measured, selected=selected)
        finally:
            e.stop()
