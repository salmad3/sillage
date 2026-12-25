"""Decide whether a delay is at home, with the provider or with one company.

Routers answer test messages last, or skip them, while they pass traffic on
at full speed. A stop is therefore blamed only when the companies behind it
are slow as well.
"""

from collections import Counter, namedtuple
import math
import statistics

# One stop on the way. A tick is a round trip in milliseconds, or None if lost.
Track = namedtuple("Track", "kind key name ticks usual limit")

ENOUGH = 20  # Earlier connections needed to know what is usual
ROUTER_LIMIT = 40.0  # Milliseconds that even a busy home network rarely needs
PROVIDER_LIMIT = 80.0
CEILING = 300.0  # Slow for anyone, when nothing is known about the past
PART = 1 / 3  # Share of a delay that a router has to show itself
LATE = 0.25  # Share of late or lost answers that a person notices
LOSSES, LOST = 3, 0.1
FULL = 0.4  # Share of the best rate on record that can fill a connection
FLOOR = dict(down=1_000_000, up=200_000)


def usual(times):
    """Return the usual round trip and the longest one that is still ordinary."""
    if len(times) < ENOUGH:
        return None, None
    ordered = sorted(times)
    middle = statistics.median(ordered)
    high = ordered[math.ceil(len(ordered) * 0.9) - 1]
    return round(middle, 1), round(max(middle + max(40, middle * 0.75), high + 20), 1)


def _limit(track, heard):
    # Without a past, only a change during the check or a very long time stands out.
    return track.limit if track.limit is not None else min(min(heard) * 2 + 60, CEILING)


def late(track):
    """Tell for each answer whether it came late."""
    heard = [ms for ms in track.ticks if ms is not None]
    return [ms is not None and ms > _limit(track, heard) for ms in track.ticks]


def state(track):
    """Return "fine", "slow" or "mute" for one stop."""
    heard = [ms for ms in track.ticks if ms is not None]
    if not heard:
        return "mute"
    count = len(track.ticks)
    lost = count - len(heard)
    if lost >= LOSSES and lost / count > LOST:
        return "slow"
    return "slow" if (sum(late(track)) + lost) / count >= LATE else "fine"


def _quick(ticks):
    """Return the time that three of four answers stay under."""
    heard = sorted(ms for ms in ticks if ms is not None)
    return heard[math.ceil(len(heard) * 0.75) - 1]


def _causes(stop, slow):
    """Tell whether the late answers of a router explain the delay behind it. Lost answers prove nothing."""
    if stop is None or state(stop) == "mute":
        return False
    heard = len([ms for ms in stop.ticks if ms is not None])
    if sum(late(stop)) / heard < LATE:
        return False
    extra = statistics.median(
        _quick(end.ticks) - (end.usual or min(ms for ms in end.ticks if ms is not None)) for end in slow)
    return _quick(stop.ticks) >= extra * PART


def _shared(stops, slow, busy, tunnel):
    """Name the place of a delay that most companies share."""
    router = stops.get("router")
    if busy:
        return "app"
    if tunnel or router is None:
        return "either"
    if _causes(router, slow):
        return "home"
    if state(router) == "mute" or (state(router) == "slow" and None in router.ticks):
        return "either"
    return "provider" if _causes(stops.get("provider"), slow) else "past"


def _place(ends, stops, chosen, busy, tunnel, moving):
    heard = {track.key: found for track, found in ends if found != "mute"}
    slow = [track for track, found in ends if found == "slow"]
    if not heard:
        return "blocked" if moving else "offline"
    if len(slow) > 2 and len(slow) * 2 > len(heard):
        return _shared(stops, slow, busy, tunnel)
    if len(slow) > 2 and len(slow) * 2 == len(heard):
        return "home" if _causes(stops.get("router"), slow) else "unsure"
    if slow and (not chosen or heard.get(chosen) == "slow"):
        if len(heard) - len(slow) < 2:
            return "unsure"
        return "them" if chosen else "some"
    if chosen:
        return "beyond" if chosen in heard else "unseen"
    return "clear"


def judge(tracks, chosen, busy, tunnel, moving):
    """Return the place of the delay, and a state for every track."""
    states = [state(track) for track in tracks]
    ends = [(track, found) for track, found in zip(tracks, states) if track.kind == "company"]
    stops = {track.kind: track for track in tracks if track.kind != "company"}
    place = _place(ends, stops, chosen, busy, tunnel, moving)
    # A router that delays nothing behind it is fine, however late its own answers are.
    open_ = {"router", "provider"} if place in ("home", "app", "either", "unsure") else {place}
    return dict(
        place=place, slow=[track.key for track, found in ends if found == "slow"],
        states=[found if track.kind == "company" or found == "mute" or track.kind in open_ else "fine"
                for track, found in zip(tracks, states)],
    )


def busy(samples, peak):
    """Return the app that may fill the connection. The peak is None while the record is too short."""
    if not samples:
        return None
    found = []
    for way in ("down", "up"):
        rates = Counter()
        for flows in samples:
            for flow in flows:
                if flow["scope"] == "Internet":
                    rates[flow["app"]] += flow[way] / len(samples)
        app, rate = max(rates.items(), key=lambda item: item[1], default=("", 0))
        if rate >= max(FLOOR[way], FULL * (peak[way] or 0)) and rate * 2 >= sum(rates.values()):
            share = round(rate / peak[way], 2) if peak[way] else None
            found.append((share or 0, dict(app=app, way=way, rate=round(rate), share=share)))
    return max(found, key=lambda item: item[0])[1] if found else None
