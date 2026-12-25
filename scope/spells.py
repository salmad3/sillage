"""Turn regular answers into spells in which the internet was slow or down.

One late or lost message says nothing. A spell begins with three bad rounds in
a row, or when a quarter of the recent messages to several companies went wrong,
and ends with five good rounds. Whether it counts against the provider depends on the router: if
the router kept answering, the trouble began behind it.
"""

from collections import Counter, namedtuple
import statistics

import verdict
from verdict import Track

# One company's answer. The time is None if it was lost, the others if no past is known.
Answer = namedtuple("Answer", "ms usual limit")
# One message to every stop. A stop that does not usually answer is False.
Round = namedtuple("Round", "t router isp ends received app")
Line = namedtuple("Line", "kind recent rounds")  # The rounds are those of the spell in progress.
Spell = namedtuple("Spell", "start end kind place app isp ms usual lost")

START = Line("fine", (), ())
NEED = 3  # Rounds in a row that begin a spell
CLEAR = 5  # Good rounds in a row that end it. One company may still fail.
WINDOW = 10  # Rounds in which scattered losses add up
SHARE = 0.25  # Share of late or lost messages that a person notices
MOST = 720  # Rounds kept to describe one spell
RECEIVED = 2000  # Bytes that prove the internet works although nobody answers


def _bad(answer):
    return answer.ms is None or answer.ms > (answer.limit or verdict.CEILING)


def look(found):
    """Return "down", "slow" or "fine" for one round, or None if it proves nothing."""
    if all(answer.ms is None for answer in found.ends):
        return None if found.received > RECEIVED else "down"
    bad = sum(map(_bad, found.ends))
    return "slow" if bad >= 2 and bad * 2 > len(found.ends) else "fine"


def _elsewhere(recent):
    """Return the share of bad messages apart from the worst company, which can have a problem of its own."""
    width = max(len(found.ends) for found in recent)
    bad = [[_bad(found.ends[index]) for found in recent if index < len(found.ends)] for index in range(width)]
    rest = sorted(bad, key=lambda row: sum(row) / len(row))[:-1]
    return sum(map(sum, rest)) / max(1, sum(map(len, rest)))


def _next(kind, recent):
    """Return the kind that the recent rounds agree on, and how many of them belong to it."""
    last = {look(found) for found in recent[-NEED:]} if len(recent) >= NEED else {None}
    if last == {"down"}:
        return "down", NEED
    if kind == "down":  # Losses can go on for hours, but the outage is over once somebody answers.
        over = None not in last and "down" not in last
        return ("slow" if last == {"slow"} else "fine", NEED) if over else (kind, 0)
    if last == {"slow"} or (kind == "fine" and last == {"slow", "down"}):
        return "slow", NEED
    if kind != "fine":
        clear = len(recent) >= CLEAR and not _elsewhere(recent[-CLEAR:])
        return ("fine", CLEAR) if clear else (kind, 0)
    if len(recent) == WINDOW and _elsewhere(recent) >= SHARE:
        first = next(index for index, found in enumerate(recent) if any(map(_bad, found.ends)))
        return "slow", WINDOW - first
    return kind, 0


def step(line, found):
    """Add a round. Return the new state, and the spell that it ended as (kind, rounds, end) or None."""
    if look(found) is None:  # Apps receive data, so whatever this is, the internet works.
        return START, None if line.kind == "fine" else (line.kind, line.rounds, found.t)
    recent = (*line.recent, found)[-WINDOW:]
    kind, count = _next(line.kind, recent)
    if kind == line.kind:
        rounds = (*line.rounds, found) if kind != "fine" else ()
        # A long spell keeps its first round and its latest ones.
        return Line(kind, recent, rounds if len(rounds) <= MOST else rounds[:1] + rounds[2:]), None
    begun = recent[-count:]
    ended = None
    if line.kind != "fine":
        before = tuple(item for item in line.rounds if item.t < begun[0].t)
        ended = (line.kind, before or line.rounds[:1], begun[0].t)
    # Rounds from before the turn say nothing about the new state.
    return Line(kind, begun, begun if kind != "fine" else ()), ended


def _heard(rounds, stop):
    """Return the answers of a stop, or None if it does not usually answer."""
    found = [getattr(item, stop) for item in rounds]
    known = [ms for ms in found if ms is not False]
    return None if len(known) * 2 < len(found) else known


def _missing(found):
    return sum(ms is None for ms in found) / len(found)


def _company(rounds, index):
    answers = [item.ends[index] for item in rounds if index < len(item.ends)]
    last = answers[-1]
    return Track("company", index, "", tuple(answer.ms for answer in answers), last.usual, last.limit)


def _at_home(rounds, router, lost):
    """Tell whether the router shows the same trouble as the companies behind it."""
    missing = _missing(router)
    if missing == 1 or (missing >= 0.1 and missing * 2 >= lost > 0):
        return True
    ends = [_company(rounds, index) for index in range(max(len(item.ends) for item in rounds))]
    late = [track for track in ends if verdict.state(track) == "slow"]
    return bool(late) and verdict.causes(Track("router", "", "", tuple(router), None, verdict.ROUTER_LIMIT), late)


def _failed(kind, rounds):
    """Leave out the good moments of a spell. They say nothing about its cause."""
    return [item for item in rounds if look(item) == "down"] if kind == "down" else [item for item in rounds if any(map(_bad, item.ends))]


def _place(kind, rounds, lost):
    if kind == "down":
        router = _heard(_failed(kind, rounds), "router")
        return "either" if router is None else "home" if _missing(router) > 0.5 else "beyond"
    failed = _failed(kind, rounds)
    if sum(item.app is not None for item in failed) > len(failed) / 2:
        return "app"
    router = _heard(rounds, "router")
    if router is None:
        return "either"
    return "home" if _at_home(rounds, router, lost) else "beyond"


def _isp(kind, rounds):
    """Say what the provider's first router did: "silent", "late", "fine", or None if it never tells."""
    found = _heard(_failed(kind, rounds) if kind == "down" else rounds, "isp")
    if found is None:
        return None
    if _missing(found) > 0.5:
        return "silent"
    late = sum(ms > verdict.PROVIDER_LIMIT for ms in found if ms is not None)
    return "late" if kind == "slow" and late * 4 >= len(found) else "fine"


def describe(kind, rounds, end):
    """Sum up a spell from its rounds."""
    answers = [answer for item in rounds for answer in item.ends]
    heard = [answer.ms for answer in answers if answer.ms is not None]
    usual = [answer.usual for answer in answers if answer.usual]
    lost = 1 - len(heard) / len(answers)
    place = _place(kind, rounds, lost)
    apps = Counter(item.app for item in rounds if item.app)
    return Spell(
        rounds[0].t, end, kind, place, apps.most_common(1)[0][0] if place == "app" else None, _isp(kind, rounds),
        round(statistics.median(heard), 1) if heard else None, round(statistics.median(usual), 1) if usual else None, round(lost, 2),
    )
