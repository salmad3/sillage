"""Map which apps talk to which companies, and the networks in between.

The apps and companies come from traffic that Sillage already recorded. The
networks in between need test messages, so they stay unknown until the user
asks for them. A stretch that does not answer is reported as unknown.
"""

from collections import Counter, namedtuple
from itertools import groupby
import threading

import companies
from addresses import classify
import tracer

Traced = namedtuple("Traced", "address route tunnel at")

SPANS = (300, 3600)
MOST = 24  # Companies traced in one request, busiest first
WORKERS = 6
LISTED = 12  # Connections shown for one choice
UNKNOWN, PRIVATE = "unknown", "private"


def company_of(address):
    return companies.company(*companies.lookup(address))


def owner_of(address):
    """Return the company behind one router, or what kind of unknown it is."""
    if address is None:
        return UNKNOWN
    if classify(address) != "Internet":
        return PRIVATE
    found = company_of(address)
    return UNKNOWN if found.key == companies.UNLISTED.key else found


def _joined(owners):
    """Give gaps between two routers of one company to that company."""
    known = [i for i, owner in enumerate(owners) if isinstance(owner, companies.Company)]
    result = list(owners)
    for a, b in zip(known, known[1:]):
        if owners[a] == owners[b]:
            result[a:b] = [owners[a]] * (b - a)
    # Private addresses past the first known network explain nothing.
    first = known[0] if known else len(owners)
    return [UNKNOWN if owner == PRIVATE and i > first else owner for i, owner in enumerate(result)]


def _stretch(kind, key, name, hops):
    times = [hop.ms for hop in hops if hop.ms is not None]
    return dict(kind=kind, key=key, name=name, hops=len(hops), silent=sum(hop.address is None for hop in hops),
                ms=round(times[-1], 1) if times else None)


def _named(owner, hops, destination, provider):
    if owner == PRIVATE:
        return _stretch("private", "", "Private addresses", hops)
    if owner == UNKNOWN:
        return _stretch("unknown", "", "Unlisted" if any(hop.address for hop in hops) else "No answer", hops)
    kind = "company" if owner == destination else "provider" if owner == provider else "network"
    return _stretch(kind, owner.key, owner.name, hops)


def stretches(route, destination, provider, tunnel=False):
    """Describe a route as the few parts that a person can recognize."""
    first, rest = route.hops[:1], route.hops[1:]
    ends = bool(route.reached and rest)
    owners = [owner_of(hop.address) for hop in rest]
    if ends:
        owners[-1] = destination
    pairs = list(zip(_joined(owners), rest))
    found = [_stretch("tunnel", "", "VPN or tunnel", first) if tunnel else _stretch("router", "", "Your router", first)] if first else []
    found += [_named(owner, [hop for _, hop in run], destination, None if tunnel else provider)
              for owner, run in groupby(pairs, key=lambda pair: pair[0])]
    if ends or found and found[-1]["key"] == destination.key:  # Silence inside its own network hides nothing else.
        return found
    gap = dict(kind="unknown", key="", name="No answer", hops=None, silent=None, ms=None)
    return [*found, gap, _stretch("company", destination.key, destination.name, [])]


def _entered(item):
    """Return the network that a route enters after the home router, or None if that is unclear."""
    for hop in item.route.hops[1:]:
        owner = owner_of(hop.address)
        if isinstance(owner, companies.Company):
            return owner
        # A second home router is common. Other private ranges can belong to
        # the provider, and the next listed network is then someone else.
        if owner != PRIVATE or not hop.address.startswith("192.168."):
            return None
    return None


def provider(traced):
    """Return the internet provider if most routes agree on it."""
    routes = [(_entered(item), company_of(item.address)) for item in traced if not item.tunnel]
    entered = [owner for owner, destination in routes if owner is None or owner != destination]
    votes = Counter(filter(None, entered))
    if not votes:
        return None
    first, count = votes.most_common(1)[0]
    return first if count >= 2 and count * 2 > len(entered) else None


def nearest(routes, targets):
    """Return how to reach the router and the provider on the way to these companies.

    The result is the router, the provider and a dictionary of (address, distance). Nothing
    is known about a router that did not answer.
    """
    traced = [routes[key] for key in targets if key in routes]
    first = next((item for item in traced if item.route.hops and item.route.hops[0].address), None)
    isp = provider(routes.values())
    probes = {"router": (first.address, 1)} if first else {}
    for item in traced if isp else ():
        # With IPv6 the router at home has an address of the provider too, so the search starts behind it.
        distance = next((i for i, hop in enumerate(item.route.hops[1:], 2) if hop.address and owner_of(hop.address) == isp), None)
        if distance:
            return first and first.route.hops[0].address, isp, {**probes, "isp": (item.address, distance)}
    return first and first.route.hops[0].address, isp, probes


def _total(rows, key):
    totals = {}
    for row in rows:
        old = totals.get(row[key], dict(rx=0, tx=0, down=0, up=0, open=0, unmeasured=0))
        totals[row[key]] = {k: old[k] + row[k] for k in old}
    return sorted(totals.items(), key=lambda item: (-item[1]["rx"] - item[1]["tx"], item[0]))


def traffic(rows, flows):
    """Join recent traffic by app and company. Flows are the latest sample."""
    links, names, used = {}, {}, {}
    def blank(app, found):
        return dict(app=app, company=found.key, rx=0, tx=0, down=0, up=0, open=0, unmeasured=0)
    for row in rows:
        found = company_of(row["remote"])
        names[found.key] = found.name
        key = (row["app"], found.key)
        old = links.get(key) or blank(row["app"], found)
        links[key] = {**old, "rx": old["rx"] + row["rx"], "tx": old["tx"] + row["tx"]}
        amounts = used.setdefault(found.key, Counter())
        amounts[row["remote"]] += row["rx"] + row["tx"]
    for flow in flows:
        if flow["scope"] != "Internet" or not flow.get("peer"):
            continue
        found = company_of(flow["remote"])
        key = (flow["app"], found.key)
        # Windows can list a connection without giving its byte counts.
        unmeasured = flow.get("measured") is False and not flow.get("closed")
        if key not in links and not unmeasured:
            continue
        old = links.get(key) or blank(flow["app"], found)
        names[found.key] = found.name
        used.setdefault(found.key, Counter())[flow["remote"]] += 0
        links[key] = {**old, "down": old["down"] + flow["down"], "up": old["up"] + flow["up"],
                      "open": old["open"] + (not flow.get("closed")), "unmeasured": old["unmeasured"] + unmeasured}
    rows = sorted(links.values(), key=lambda link: (-link["rx"] - link["tx"], link["app"], link["company"]))
    return dict(
        links=rows,
        apps=[dict(name=name, **total) for name, total in _total(rows, "app")],
        companies=[dict(key=key, name=names[key], address=used[key].most_common(1)[0][0], **total)
                   for key, total in _total(rows, "company")],
    )


def waiting(found, routes):
    """List the busiest companies without a route, each with one address in use."""
    listed = [row for row in found if row["key"] != companies.UNLISTED.key][:MOST]
    return [(row["key"], row["address"]) for row in listed if row["key"] not in routes]


def matching(routes, targets):
    """A route belongs to the exact address traced, even within one company."""
    return {key: routes[key] for key, address in targets
            if key in routes and routes[key].address == address}


class Survey:
    """Trace a list of addresses in the background and keep the routes in memory."""

    def __init__(self, platform):
        self._platform = platform
        self._lock = threading.Lock()
        self._turn = 0
        self._forget()

    def _forget(self):
        self._turn += 1
        self._routes, self._batch, self._queue, self._from = {}, {}, (), None
        self._done = self._total = self._failed = 0

    def _network(self, platform):
        """Invalidate workers as well as completed routes before changing the origin."""
        here = platform.network()
        if self._from != here:
            self._forget()
        return here

    def clear(self):
        with self._lock:
            self._forget()

    def cancel(self, turn=None):
        """Stop sending, and keep the known routes. With a turn, stop only the request that returned it."""
        with self._lock:
            if turn not in (None, self._turn):
                return
            self._turn += 1
            self._queue, self._total = (), self._done
            self._publish()

    def _publish(self):
        # The rows move once when tracing ends. The dashboard never needs
        # to copy routes from a previous network while workers are running.
        self._routes.update(self._batch)
        self._batch.clear()

    def _job(self):
        return dict(running=self._done < self._total, done=self._done, total=self._total, failed=self._failed)

    def job(self):
        with self._lock:
            return self._job()

    def snapshot(self):
        """Read routes and progress from the same network and trace request."""
        with self._lock:
            if self._from is not None or self._total:
                self._network(self._platform())
            return dict(self._routes), self._job()

    def routes(self):
        return self.snapshot()[0]

    def start(self, targets, at):
        """Trace (key, address) pairs and return this turn at once. A second request is ignored."""
        platform = self._platform()
        with self._lock:
            here = self._network(platform)
            if self._done < self._total or not targets:
                return None
            if here is None:
                self._done = self._failed = self._total = len(targets)
                return None
            self._from = here
            for key, _ in targets:
                self._routes.pop(key, None)
            self._queue, self._total = tuple(targets), len(targets)
            self._done = self._failed = 0
            turn = self._turn = self._turn + 1
        for _ in range(min(WORKERS, len(targets))):
            threading.Thread(target=self._work, args=(platform, turn, at), daemon=True).start()
        return turn

    def _next(self, turn):
        with self._lock:
            if turn != self._turn or not self._queue:
                return None
            target, *rest = self._queue
            self._queue = tuple(rest)
            return target

    def _work(self, platform, turn, at):
        while target := self._next(turn):
            key, address = target
            try:
                aim = str(tracer.destination(address))
                route = tracer.trace(platform.Line(aim), aim, lambda: turn == self._turn)
                found = route and Traced(aim, route, platform.tunnelled(aim), at)
            except (OSError, ValueError, RuntimeError):  # Threads can be refused while the app quits.
                found = None
            with self._lock:
                if turn != self._turn:
                    return
                if platform.network() != self._from:
                    self._forget()
                    return
                if found:
                    self._batch[key] = found
                self._done += 1
                self._failed += not found
                if self._done == self._total:
                    self._publish()


def _registered(address):
    owner = owner_of(address)
    return "Private address" if owner == PRIVATE else owner.name if isinstance(owner, companies.Company) else ""


def _drawn(item, company, isp):
    destination = companies.Company(company["key"], company["name"])
    return dict(
        address=item.address, at=item.at, reached=item.route.reached, tunnel=item.tunnel,
        stretches=stretches(item.route, destination, isp, item.tunnel),
        hops=[dict(address=hop.address, ms=None if hop.ms is None else round(hop.ms, 1),
                   name=_registered(hop.address))
              for hop in item.route.hops],
    )


def _connections(engine, t, span, q, near):
    """List the busiest connections of one app, one company or both."""
    app, company = q.get("app"), q.get("company")
    if not app and not company:
        return None
    rows = engine.rows(
        """SELECT c.app,c.remote,c.rport port,c.proto,SUM(d.rx) rx,SUM(d.tx) tx,MAX(d.t) last
           FROM socket_delta d JOIN connections c ON c.id=d.session
           WHERE d.t>=? AND d.t<=? AND c.scope='Internet' AND (?='' OR c.app=?)
           GROUP BY c.app,c.remote,c.rport,c.proto ORDER BY SUM(d.rx)+SUM(d.tx) DESC""",
        (t - span, t, app or "", app or ""))
    found = [dict(row, company=company_of(row["remote"]).name) for row in rows
             if not tracer.beside(row["remote"], near) and (not company or company_of(row["remote"]).key == company)]
    return dict(rows=found[:LISTED], total=len(found))


def recent(engine, t, span):
    """Return the internet traffic of the last seconds, and the ranges around this computer."""
    rows = engine.rows(
        """SELECT c.app,c.remote,SUM(d.rx) rx,SUM(d.tx) tx FROM socket_delta d
           JOIN connections c ON c.id=d.session
           WHERE d.t>=? AND d.t<=? AND c.scope='Internet' GROUP BY c.app,c.remote""", (t - span, t))
    # A device in this network can have a public address. It is not on the internet side.
    near = tracer.neighbours()
    def away(items):
        return [item for item in items if not tracer.beside(item["remote"], near)]
    live = engine.live and engine.current and t - engine.current["ts"] <= 12
    return dict(traffic(away(rows), away(engine.current["flows"]) if live else ()), live=bool(live)), near


def report(engine, t, q):
    """Return the map for the last minutes, and trace new routes if asked."""
    span = int(q.get("span", SPANS[0]))
    if span not in SPANS:
        raise ValueError("Unknown time range")
    found, near = recent(engine, t, span)
    targets = [(row["key"], row["address"]) for row in found["companies"]]
    if q.get("trace"):
        known = {} if q["trace"] == "again" else matching(engine.survey.routes(), targets)
        engine.survey.start(waiting(found["companies"], known), t)
    routes, job = engine.survey.snapshot()
    routes = matching(routes, targets)
    isp = provider(routes.values())
    return dict(
        found, connections=_connections(engine, t, span, q, near), span=span, now=t, job=job,
        provider=isp._asdict() if isp else None,
        waiting=len(waiting(found["companies"], routes)),
        companies=[dict(row, route=_drawn(routes[row["key"]], row, isp) if row["key"] in routes else None)
                   for row in found["companies"]],
    )
