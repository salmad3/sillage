"""Find out where a delay comes from, when the user asks.

The check sends ping messages to a few companies that apps already contacted,
and compares the answers with earlier connections. It reaches the router and
the provider with the same messages at a shorter range. Many routers answer
only once a second, so those two are asked at that pace.
"""

from collections import namedtuple
import threading
import time

import companies
import pathmap
import tracer
import verdict
from verdict import Track

End = namedtuple("End", "key name address usual limit")

ENDS = 6  # Companies in one check, the chosen one first
SPAN = 3600  # Seconds of traffic to choose them from
ROUNDS, PACE = 12, 1.0  # Seconds between two messages to one router
WAIT = 0.95  # Seconds to wait for one answer
FAR = 64  # Enough routers to pass for any destination
OFFSETS = (0, 0.5)  # Companies get a second message halfway through each round
DAY = 86400
FRESH = 600  # Connections from the last minutes can belong to the delay
OWN = 3  # Readings of real connections that can replace silent answers


def choices(found):
    return [row for row in found["companies"] if row["key"] != companies.UNLISTED.key]


def _past(engine, t, rows):
    """Return the round trips of earlier connections for each company."""
    def times(addresses):
        marks = ",".join("?" * len(addresses))
        return [row["rtt"] for row in engine.rows(
            f"SELECT rtt FROM connections WHERE rtt>0 AND last<? AND remote IN ({marks})", (t - FRESH, *addresses))]
    found = {row["key"]: times([row["address"]]) for row in rows}
    thin = {key for key, past in found.items() if len(past) < verdict.ENOUGH}
    if not thin:
        return found
    # A company answers from many addresses. Together they can say enough.
    others = {key: [] for key in thin}
    for row in engine.rows("SELECT remote FROM connections WHERE rtt>0 AND scope='Internet' GROUP BY remote"):
        key = pathmap.company_of(row["remote"]).key
        if key in others:
            others[key].append(row["remote"])
    return {**found, **{key: times(addresses[:900]) for key, addresses in others.items() if addresses}}


def ends(engine, t, found, chosen):
    """Choose the companies to ask, and look up what is usual for each."""
    rows = choices(found)
    if chosen and chosen not in {row["key"] for row in rows}:
        raise ValueError("No recent traffic with this company.")
    rows = sorted(rows, key=lambda row: row["key"] != chosen)[:ENDS]
    if not rows:
        raise ValueError("Use the internet for a moment, then check again.")
    past = _past(engine, t, rows)
    return tuple(End(row["key"], row["name"], row["address"], *verdict.usual(past[row["key"]])) for row in rows)


def peak(engine, t):
    """Return the best rates on record, or None before the record covers a day."""
    rows = engine.rows("SELECT t, rx/elapsed AS down, tx/elapsed AS up FROM readings WHERE elapsed>0 AND t<?", (t - FRESH,))
    if not rows or t - min(row["t"] for row in rows) < DAY:
        return dict(down=None, up=None)
    def best(way):  # One reading in a thousand can be a glitch.
        ordered = sorted(row[way] for row in rows)
        return ordered[int((len(ordered) - 1) * 0.999)]
    return dict(down=best("down"), up=best("up"))


def _ordered(slots):
    """Return the answers up to the first that is still on its way."""
    found = []
    for index in range(len(slots)):
        if index not in slots:
            break
        found.append(slots[index])
    return tuple(found)


class Check:
    """Run one check at a time in the background. The result stays in memory."""

    def __init__(self, platform, survey, sample):
        self._platform, self._survey, self._sample = platform, survey, sample
        self._lock = threading.Lock()
        self._stop, self._trace = threading.Event(), None
        self._forget()

    def _forget(self):
        self._halt()
        self._phase, self._ends, self._chosen, self._at = "", (), None, None
        self._stops, self._slots, self._samples = (), {}, {}
        self._tunnel, self._from, self._result = False, None, None

    def _halt(self):
        """Stop sending, including the routes that this check asked for."""
        self._stop.set()
        if self._trace is not None:
            self._survey.cancel(self._trace)
        self._trace = None

    def clear(self):
        with self._lock:
            self._forget()

    def cancel(self):
        """Stop sending. A finished result stays."""
        with self._lock:
            if self._phase != "done":
                self._forget()

    def start(self, targets, chosen, best, at):
        """Begin a check and return at once. A second request changes nothing."""
        platform = self._platform()
        with self._lock:
            if self._phase in ("routes", "answers"):
                return
            self._forget()
            self._phase, self._ends, self._chosen, self._at = "routes", tuple(targets), chosen, at
            self._from = platform.network()
            stop = self._stop = threading.Event()
        threading.Thread(target=self._run, args=(platform, stop, best, at), daemon=True).start()

    def _run(self, platform, stop, best, at):
        try:
            routes = self._routes(platform, stop, at)
            near, tunnel = self._near(routes)
            with self._lock:
                if stop.is_set():
                    return
                here = platform.network()
                if here and here != self._from:
                    self._move(here)
                    return
                self._phase, self._stops, self._tunnel = "answers", tuple(stop_ for stop_, _ in near), tunnel
                self._ends = self._beyond(self._ends)
            self._listen(platform, stop, near)
            with self._lock:
                if not stop.is_set():
                    self._phase, self._result = "done", self._judge(best)
        except (OSError, ValueError, RuntimeError) as error:  # Threads can be refused while the app quits.
            with self._lock:
                if not stop.is_set():
                    lost = platform.origin() is None
                    self._phase = "done"
                    self._result = self._judge(best) if lost else dict(error=str(error) or "The check could not run.")

    def _routes(self, platform, stop, at):
        """Trace the companies that the map does not know yet."""
        targets = [(end.key, end.address) for end in self._ends]
        for attempt in range(3):  # Allow two tries if the map was tracing when the check began.
            known = pathmap.matching(self._survey.routes(), targets)
            # A split tunnel can change without adding a new adapter. Check
            # the selected paths on this worker, outside the dashboard lock.
            for key, item in list(known.items()):
                if stop.is_set():
                    return {}
                if item.tunnel != platform.tunnelled(item.address):
                    del known[key]
            missing = [(key, address) for key, address in targets if key not in known]
            if not missing or attempt == 2:
                return known
            with self._lock:
                if stop.is_set() or platform.network() != self._from:
                    return {}
                self._trace = self._survey.start(missing, at)
            while self._survey.job()["running"] and not stop.wait(0.1):
                pass
            if stop.is_set():
                return {}

    def _near(self, routes):
        """Return the router and the provider as (track, probe) pairs, and whether a tunnel hides them."""
        traced = [routes[end.key] for end in self._ends if end.key in routes]
        if any(item.tunnel for item in traced):
            return [], True
        _, isp, probes = pathmap.nearest(routes, [end.key for end in self._ends])
        found = []
        if "router" in probes:
            found.append((Track("router", "", "Your router", (), None, verdict.ROUTER_LIMIT), probes["router"]))
        if "isp" in probes:
            found.append((Track("provider", isp.key, isp.name, (), None, verdict.PROVIDER_LIMIT), probes["isp"]))
        return found, False

    def _beyond(self, ends):
        """Leave out the provider's own servers, which have a row already, if enough companies remain."""
        own = {track.key for track in self._stops if track.kind == "provider"} - {self._chosen}
        others = tuple(end for end in ends if end.key not in own)
        return others if len(others) > 2 else ends

    def _listen(self, platform, stop, near):
        begin = time.monotonic() + 0.05
        jobs = [((track.kind, track.key), address, distance, 0, 1) for track, (address, distance) in near]
        jobs += [(("company", end.key), end.address, FAR, turn, len(OFFSETS))
                 for end in self._ends for turn in range(len(OFFSETS))]
        failed = []
        def work(name, address, distance, turn, turns):
            try:
                with platform.Line(str(tracer.destination(address))) as line:
                    for count in range(ROUNDS):
                        if stop.wait(max(0, begin + (count + OFFSETS[turn]) * PACE - time.monotonic())):
                            return
                        reply = line.exchange((distance,), WAIT).get(distance)
                        # A router that refuses the message is no answer from the company.
                        good = reply and (distance != FAR or reply.reached)
                        self._note(stop, name, count * turns + turn, round(reply.ms, 1) if good else None)
            except (OSError, ValueError, RuntimeError):
                failed.append(name)
        threads = [threading.Thread(target=work, args=job, daemon=True) for job in jobs]
        for thread in threads:
            thread.start()
        self._watch()
        while any(thread.is_alive() for thread in threads) and not stop.wait(0.2):
            self._watch()
        self._watch()
        if len(failed) == len(jobs):
            raise OSError("Test messages could not be sent. Check that this computer is online.")

    def _note(self, stop, name, index, ms):
        with self._lock:
            if not stop.is_set():
                self._slots = {**self._slots, name: {**self._slots.get(name, {}), index: ms}}

    def _watch(self):
        """Keep the traffic samples taken during the check."""
        sample = self._sample()
        if sample:
            with self._lock:
                self._samples = {**self._samples, sample["ts"]: sample["flows"]}

    def _tracks(self):
        def ticks(kind, key):
            return _ordered(self._slots.get((kind, key), {}))
        return [*(track._replace(ticks=ticks(track.kind, track.key)) for track in self._stops),
                *(Track("company", end.key, end.name, ticks("company", end.key), end.usual, end.limit) for end in self._ends)]

    def _own(self, track):
        """Use real connections for a company that ignores test messages."""
        if track.kind != "company" or any(ms is not None for ms in track.ticks):
            return track
        times = [flow["rtt"] for _, flows in sorted(self._samples.items()) for flow in flows
                 if flow["scope"] == "Internet" and (flow.get("rtt") or 0) > 0 and flow["down"] + flow["up"] > 0
                 and pathmap.company_of(flow["remote"]).key == track.key]
        return track._replace(ticks=tuple(times)) if len(times) >= OWN else track

    def _judge(self, best):
        before = self._tracks()
        tracks = [self._own(track) for track in before]
        samples = list(self._samples.values())
        moving = any(flow["scope"] == "Internet" and flow["down"] > 0 for flows in samples for flow in flows)
        full = verdict.busy(samples, best)
        found = verdict.judge(tracks, self._chosen, full, self._tunnel, moving)
        if self._platform().origin() is None:
            found = dict(found, place="gone")
        own = {track.key for old, track in zip(before, tracks) if old is not track}
        return dict(found, busy=full, own=sorted(own), tracks=tracks)

    @staticmethod
    def _late(track, found):
        # Late answers of a router are only marked once they explain something.
        return verdict.late(track) if track.kind == "company" or found == "slow" else [False] * len(track.ticks)

    def _move(self, here):
        """Answers from two networks cannot be compared, and an old result says nothing about a new one."""
        running = self._phase in ("routes", "answers")
        self._forget()
        if running:
            self._phase, self._from = "done", here
            self._result = dict(error="The network changed during the check.")

    def report(self):
        with self._lock:
            here = self._from and self._platform().network()
            if here and here != self._from:
                self._move(here)
            result = self._result or {}
            tracks = result.get("tracks") or self._tracks()
            states = result.get("states") or [None] * len(tracks)
            return dict(
                phase=self._phase, at=self._at, chosen=self._chosen, rounds=ROUNDS, tunnel=self._tunnel,
                error=result.get("error", ""), place=result.get("place"), slow=result.get("slow", []),
                busy=result.get("busy"),
                tracks=[dict(kind=track.kind, key=track.key, name=track.name, ticks=track.ticks, late=self._late(track, found),
                             usual=track.usual, state=found, own=track.key in result.get("own", ()))
                        for track, found in zip(tracks, states)])


def report(engine, t, q):
    """Return the check, and start or list the choices if asked."""
    listed = None
    if q.get("choices") or q.get("start"):
        found, _ = pathmap.recent(engine, t, SPAN)
        listed = [dict(key=row["key"], name=row["name"]) for row in choices(found)]
    if q.get("start"):
        if not engine.live:
            raise ValueError("Resume monitoring to run the check.")
        chosen = q.get("company") or None
        engine.check.start(ends(engine, t, found, chosen), chosen, peak(engine, t), t)
    if q.get("stop"):
        engine.check.cancel()
    return dict(engine.check.report(), choices=listed)
