"""Fictional answers for each result of the check, judged by the real rules."""
from pathlib import Path
import random
import sys
import types

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import check
import verdict
from verdict import Track

NAMES = (("name:parcel cloud", "Parcel Cloud"), ("name:lattice cdn", "Lattice CDN"), ("name:pages edge", "Pages Edge"),
         ("name:forge hosting", "Forge Hosting"), ("name:quarry objects", "Quarry Objects"), ("name:meridian audience network", "Meridian Audience Network"))
USUAL = dict(zip((key for key, _ in NAMES), (31.0, 17.0, 18.0, 38.0, 96.0, 26.0)))
PEAK = dict(down=20e6, up=2e6)
SENDING = dict(app="Rook Sync", scope="Internet", remote="", down=40_000, up=1_760_000, rtt=0)
QUIET = dict(app="Loam Browser", scope="Internet", remote="", down=90_000, up=4_000, rtt=0)


def _answers(seed, middle, count, lost=()):
    spread = random.Random(seed)
    return {i: None if i in lost else round(middle * spread.uniform(0.85, 1.25), 1) for i in range(count)}


def _report(now, phase="done", chosen=None, slow=(), mute=(), router=4.0, provider=14.0, tunnel=False, flow=QUIET, count=24, added=92, patchy=False, known=True, peak=PEAK, here="192.168.1.20"):
    platform = types.SimpleNamespace(origin=lambda: here)
    found = check.Check(lambda: platform, None, lambda: None)
    keys = [key for key, _ in NAMES]
    found._ends = tuple(check.End(key, name, "", *verdict.usual([USUAL[key]] * (verdict.ENOUGH if known else 0)))
                        for key, name in sorted(NAMES, key=lambda item: item[0] != chosen))
    found._phase, found._chosen, found._at, found._tunnel = phase, chosen, now - 20, tunnel
    if phase == "routes":
        return found.report()
    slots = {("company", key): _answers(key, USUAL[key] + (added if key in slow else 0), count, range(count) if key in mute else (5, 17) if key in slow else ())
             for key in keys}
    if not tunnel:
        found._stops = (Track("router", "", "Your router", (), None, verdict.ROUTER_LIMIT),
                        Track("provider", "maple", "Maple Cable Inc.", (), None, verdict.PROVIDER_LIMIT))
        slots = {**slots, ("router", ""): _answers("router", router or 1, count // 2, range(0, count, 3) if patchy else () if router else range(count)),
                 ("provider", "maple"): _answers("maple", provider or 1, count // 2, () if provider else range(count))}
    found._slots, found._samples = slots, {now: [flow] if flow else []}
    if phase == "done":
        found._result = found._judge(peak)
    return found.report()


def reports(now):
    """Return one page for every phase and result."""
    keys = parcel, _, _, forge, *_ = tuple(key for key, _ in NAMES)
    most = keys[:5]
    listed = [dict(key=key, name=name) for key, name in NAMES]
    done = dict(
        clear={}, beyond=dict(chosen=parcel), them=dict(chosen=parcel, slow=(parcel,), added=210), some=dict(slow=(forge,)),
        provider=dict(slow=most, provider=120.0), past=dict(slow=most), home=dict(slow=most, router=90.0, provider=104.0),
        app=dict(slow=most, flow=SENDING), either=dict(slow=most, tunnel=True), silent=dict(slow=most, router=None),
        unseen=dict(chosen=parcel, mute=(parcel,)), unsure=dict(chosen=parcel, slow=(parcel,), mute=keys[1:]),
        offline=dict(mute=keys, provider=None, flow=None), blocked=dict(mute=keys, router=None, provider=None),
        busy=dict(flow=SENDING), patchy=dict(slow=most, patchy=True), half=dict(slow=keys[:3]), pair=dict(chosen=parcel, slow=(parcel, forge)),
        hidden=dict(chosen=parcel, mute=(parcel,), slow=(forge,)), new=dict(known=False), short=dict(slow=most, flow=SENDING, peak=dict(down=None, up=None)),
        gone=dict(here=None),
    )
    return dict(
        choices=listed, idle=dict(_report(now, phase="routes"), phase="", tracks=[]), routes=_report(now, phase="routes"),
        answers=_report(now, phase="answers", count=14),
        failed=dict(_report(now), error="Test messages could not be sent. Check that this computer is online.", place=None),
        **{name: _report(now, **state) for name, state in done.items()},
    )
