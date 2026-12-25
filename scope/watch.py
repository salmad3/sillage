"""Ask the router, the provider and a few companies at regular times, once the user turns this on.

The computer sleeps, moves and changes networks. After each of these the
recorder waits before it judges, because a connection that is still coming
back looks like an outage. It keeps no answers, only the times it watched and
the spells in which something was wrong.
"""

from collections import deque, namedtuple
from concurrent.futures import ThreadPoolExecutor
import sqlite3
import threading
import time

import check
import pathmap
import spells
import tracer
import verdict

PACE, BRISK = 30, 5  # Seconds between rounds, normally and while something changes
SOON, LONG = 5, 60  # Rounds that stay brisk after a surprise, in good and in bad times
SETTLE = 60  # Seconds before the first round after sleep. Most night wake-ups are shorter.
AGAIN = 10  # Seconds before another look for a network
RETRY = 300  # Seconds after a VPN or silence made watching impossible
GAP = 20  # Seconds of delay that reveal sleep
ANCHORS = 3
RECENT = 20  # Rounds that show whether a stop usually answers
PATIENCE = 30  # Seconds for one attempt to trace the routes
TRIES = (3, 15)  # Seconds before another attempt if the provider did not show itself
KNOWN = 86400  # Seconds before the routes are traced again

Plan = namedtuple("Plan", "here router isp ends probes peak at sure")  # Sure: this network is the one that was traced


class Watch:
    def __init__(self, platform, sample, choose, save):
        """choose() returns the companies to ask and the best rates. save(stop, name, ...) keeps a result."""
        self._platform, self._sample, self._choose, self._save = platform, sample, choose, save
        self._lock = threading.Lock()
        self._stop, self._plan = threading.Event(), None
        self._stop.set()
        self._state = dict(phase="off")

    def start(self, wait=SETTLE):
        """Begin in the background. A second request changes nothing."""
        with self._lock:
            if not self._stop.is_set():
                return
            stop = self._stop = threading.Event()
            self._state = dict(phase="settling")
        threading.Thread(target=self._run, args=(stop, wait), daemon=True).start()

    def stop(self):
        with self._lock:
            self._stop.set()
            self._state = dict(phase="off")

    def forget(self):
        self._plan = None

    def status(self):
        return dict(self._state)

    def _say(self, stop, phase, **more):
        with self._lock:
            if not stop.is_set():
                self._state = dict(phase=phase, **more)

    def _run(self, stop, wait):
        while not self._stopped(stop, wait):
            try:
                wait = self._session(self._platform(), stop)
            except (OSError, ValueError, RuntimeError, sqlite3.Error):  # A refused thread or a busy record
                self._say(stop, "unseen")
                wait = RETRY

    def _stopped(self, stop, wait):
        """Wait. After sleep, wait once more. Return True if the recorder was stopped."""
        while True:
            before = time.time()
            if stop.wait(wait):
                return True
            if time.time() - before - wait < GAP:
                return False
            self._say(stop, "settling")
            wait = SETTLE

    def _session(self, platform, stop):
        """Watch one network until it changes. Return the seconds to wait before the next try."""
        here = platform.origin()
        if here is None:
            self._say(stop, "offline")
            return AGAIN
        plan = self._known(platform, here)
        if plan is None:
            try:
                ends, peak = self._choose()
            except ValueError:  # Nothing used the internet lately.
                ends = ()
            if len(ends) < 2:
                self._say(stop, "waiting")
                return PACE
            plan = self._find(platform, stop, here, ends, peak)
        if plan is None:
            return RETRY
        self._plan = plan
        with ThreadPoolExecutor(ANCHORS + 2) as pool:
            return _Session(self, platform, stop, plan, pool).run()

    def _known(self, platform, here):
        """Return the plan from before if this is the same network, so an outage can be seen at once."""
        plan = self._plan
        if not plan or plan.here != here or not plan.router or time.time() - plan.at > KNOWN:
            return None
        found = {}
        for name, (address, distance) in plan.probes.items():
            with platform.Line(address) as line:
                found[name] = line.exchange((distance,), check.WAIT).get(distance)
        if not found["router"] or found["router"].address != plan.router:
            return None
        # Many home networks use the same addresses. The provider tells them apart.
        beyond = found.get("isp")
        if beyond and pathmap.owner_of(beyond.address) != plan.isp:
            return None
        return plan._replace(sure=bool(beyond))

    def _find(self, platform, stop, here, ends, peak):
        """Trace the routes to a few companies and choose those that answer."""
        self._say(stop, "finding")
        for pause in (*TRIES, 0):
            routes = self._trace(platform, stop, ends)
            router, isp, probes = pathmap.nearest(routes, [end.key for end in ends])
            # Routers skip messages when they are busy, for instance with a trace of the map.
            if isp or not pause or stop.wait(pause):
                break
        if stop.is_set():
            return None
        if any(item.tunnel for item in routes.values()):
            self._say(stop, "tunnel")
            return None
        found = tuple(end for end in ends if end.key in routes and routes[end.key].route.reached and end.key != getattr(isp, "key", None))
        if len(found) < 2:
            self._say(stop, "unseen")
            return None
        return Plan(here, router, isp, found[:ANCHORS], probes, peak, time.time(), True)

    @staticmethod
    def _trace(platform, stop, ends):
        survey = pathmap.Survey(lambda: platform)
        survey.start([(end.key, end.address) for end in ends], time.time())
        end = time.time() + PATIENCE
        while survey.job()["running"]:
            if stop.wait(0.1) or time.time() > end:
                survey.cancel()
                break
        return survey.routes()


class _Session:
    """The rounds on one network."""

    def __init__(self, watch, platform, stop, plan, pool):
        self.watch, self.platform, self.stop, self.plan, self.pool = watch, platform, stop, plan, pool
        self.line, self.calm, self.count = spells.START, 0, 0
        self.begun = None  # When this stretch of watching began
        self.failing = None  # When nobody answered for the first time
        self.answered = dict(router=deque(maxlen=RECENT), isp=deque(maxlen=RECENT))
        self.times = {end.key: deque(maxlen=2 * RECENT) for end in plan.ends}
        self.silent = {end.key: 0 for end in plan.ends}
        self.sure, self.doubts, self.held = plan.sure, 0, {}

    def run(self):
        due = time.time()
        while True:
            now = time.time()
            if now - due > GAP:
                self.watch._say(self.stop, "settling")
                return SETTLE
            if self.platform.origin() != self.plan.here:
                return BRISK
            self.count += 1
            if self.count % RECENT == 0 and self.platform.tunnelled(self.plan.ends[0].address):
                self.watch.forget()
                return BRISK
            found = self._round(now)
            if self.stop.is_set():
                return 0
            if time.time() - now > GAP:  # Asleep in the middle of a round
                self.watch._say(self.stop, "settling")
                return SETTLE
            if not self._note(found):
                self.watch.forget()
                return AGAIN
            pace = BRISK if self.calm < (SOON if self.line.kind == "fine" else LONG) else PACE
            due = time.time() + pace
            if self.stop.wait(pace):
                return 0

    def _ask(self, job):
        address, distances = job
        try:
            with self.platform.Line(str(tracer.destination(address))) as line:
                return address, line.exchange(distances, check.WAIT)
        except (OSError, ValueError):  # No way to the internet is an answer too.
            return address, {}

    def _round(self, now):
        jobs = {end.address: {check.FAR} for end in self.plan.ends}
        for address, distance in self.plan.probes.values():
            jobs = {**jobs, address: jobs.get(address, set()) | {distance}}
        replies = dict(self.pool.map(self._ask, [(address, tuple(sorted(ttls))) for address, ttls in jobs.items()]))
        address, distance = self.plan.probes.get("isp", (None, None))
        self.beyond = replies.get(address, {}).get(distance)
        ends = tuple(self._answer(end, replies[end.address].get(check.FAR)) for end in self.plan.ends)
        silent = all(end.ms is None for end in ends)
        self.failing = (self.failing or now) if silent else None
        found = spells.Round(int(now), self._stop_time(replies, "router"), self._stop_time(replies, "isp"), ends,
                             self._received() if silent else 0, None)
        return found._replace(app=self._busy()) if any(map(spells._bad, ends)) else found

    def _answer(self, end, reply):
        ms = round(reply.ms, 1) if reply and reply.reached else None
        usual, limit = (end.usual, end.limit) if end.usual else verdict.usual(sorted(self.times[end.key]))
        return spells.Answer(ms, usual, limit)

    def _stop_time(self, replies, name):
        """Return the time of a stop, None if it stayed silent, or False if it usually does."""
        address, distance = self.plan.probes.get(name, (None, None))
        reply = replies.get(address, {}).get(distance)
        if reply:
            return round(reply.ms, 1)
        seen = self.answered[name]
        return None if len(seen) >= spells.NEED and sum(seen) >= 0.9 * len(seen) else False

    def _received(self):
        """Return the bytes that apps got from the internet since the companies fell silent."""
        sample = self.watch._sample()
        if not sample or sample["ts"] - sample["elapsed"] < self.failing:
            return 0
        return sum(flow["drx"] for flow in sample["flows"] if flow["scope"] == "Internet")

    def _busy(self):
        sample = self.watch._sample()
        found = verdict.busy([sample["flows"]], self.plan.peak) if sample else None
        return found and found["app"]

    def _note(self, found):
        """Take in one round. Return False once these companies are no use any more."""
        seen, before = spells.look(found), self.line.kind
        bad = sum(map(spells._bad, found.ends))
        self.line, ended = spells.step(self.line, found)
        if seen == "fine" and not bad:
            self._learn(found)
        surprise = seen != before or (seen == "fine" and bad) or self.line.kind != before
        self.calm = 0 if surprise else self.calm + 1
        if not self.sure and not self._recognized(seen):
            return False
        if seen is None:
            self._keep(found, ended)
            self.silent = {key: count + 1 for key, count in self.silent.items()}
            return min(self.silent.values()) < spells.NEED
        if seen != "down":
            self.silent = {end.key: 0 if answer.ms is not None else self.silent[end.key] + 1
                           for end, answer in zip(self.plan.ends, found.ends)}
        self._keep(found, ended)
        return max(self.silent.values()) < RECENT

    def _learn(self, found):
        for name in self.answered:
            self.answered[name].append(getattr(found, name) is not False and getattr(found, name) is not None)
        for end, answer in zip(self.plan.ends, found.ends):
            self.times[end.key].append(answer.ms)

    def _recognized(self, seen):
        """Compare this network with the traced one as soon as the provider answers. Return False if it is another."""
        if self.beyond:
            self.sure = pathmap.owner_of(self.beyond.address) == self.plan.isp
            return self.sure
        self.doubts += seen != "down"
        return self.doubts < spells.NEED

    def _save(self, name, *values):
        """Save a result, or hold it until the network is recognized. The latest one with the same start counts."""
        start = values[0].start if name == "spell" else values[0]
        self.held = {**self.held, (name, start): values}
        if self.sure:
            for (kind, _), held in self.held.items():
                self.watch._save(self.stop, kind, *held)
            self.held = {}

    def _keep(self, found, ended):
        self.begun = self.begun or found.t
        isp = self.plan.isp
        self._save("stretch", self.begun, found.t, isp)
        if ended:
            self._save("spell", spells.describe(*ended), isp)
        if self.line.kind != "fine":  # Kept as it goes on, so a crash loses nothing.
            self._save("spell", spells.describe(self.line.kind, self.line.rounds, found.t), isp)
        if not self.sure:
            return self.watch._say(self.stop, "confirming")
        heard = sorted(answer.ms for answer in found.ends if answer.ms is not None)
        self.watch._say(self.stop, "watching", at=found.t, kind=self.line.kind, ms=heard[len(heard) // 2] if heard else None,
                        provider=isp.name if isp else "")
