"""Say what each app did today that it had not done before.

An app is compared only with its own past. Browsers reach new networks on most
days, so a new one says nothing about them. For an app that keeps to the same
few, it does. Sillage waits for enough days before it judges either way.
"""

from collections import defaultdict
import re
from statistics import median

import companies
import habits

LEARN = 3  # Earlier active days needed before an app can be judged
FULL = 1800  # Seconds of monitoring before a day says what is normal
STRIP = 14
UPLOAD, TIMES = 50_000_000, 3  # Bytes, and how far above a typical day
SHORTER = 2  # A typical day was monitored for at least half as long as this one.
AFTER_UPDATE = 3  # Days in which a change is shown next to an update
MAX_PLACES = 8
# Some programs carry their version in their name.
_VERSION = re.compile(r"[-_ ]?v?\d+(?:\.\d+){2,}")


class _Record:
    """The whole record, with each app under one name and each company as one place."""

    def __init__(self, db):
        self.days = {day: dict(watched=seconds, exact=bool(exact))
                     for day, seconds, exact in db.execute("SELECT day,seconds,exact FROM habit_days")}
        self.apps, self.shown = _apps(db)
        self.versions = defaultdict(list)
        for app, *step in db.execute("SELECT app,first,last,product,version FROM habit_versions ORDER BY first,last"):
            self.versions[_family(app)].append(tuple(step))
        flags = defaultdict(list)
        for app, service in db.execute("SELECT app,service FROM habit_services"):
            flags[_family(app)].append(service)
        self.services = {app for app, found in flags.items() if all(found)}


def _family(app):
    return _VERSION.sub("", app) or app


def _apps(db):
    """Return what each app contacted on each day, and its name on that day."""
    rows = db.execute("SELECT day,app,place,name,first,last,rx,tx FROM habits ORDER BY day,last").fetchall()
    # A network can be renamed. Its latest name applies to every day.
    names = {row[2]: row[3] for row in rows}
    apps, shown = defaultdict(lambda: defaultdict(dict)), {}
    for day, app, place, _, *values in rows:
        found, family = companies.company(place, names[place]), _family(app)
        known = apps[family][day]
        known[found.key] = _merge(known.get(found.key), found.name, *values)
        shown[family, day] = app
    return apps, shown


def _merge(row, name, first, last, rx, tx):
    if row is None:
        return dict(name=name, first=first, last=last, rx=rx, tx=tx)
    return dict(name=name, first=min(row["first"], first), last=max(row["last"], last), rx=row["rx"] + rx, tx=row["tx"] + tx)


def _watched(calendar, day):
    return calendar.get(day, {}).get("watched", 0)


def _exact(calendar, day):
    return calendar.get(day, {}).get("exact", False)


def _first_days(days):
    """Return the day each network was first used."""
    found = {}
    for day in sorted(days):
        for key in days[day]:
            found.setdefault(key, day)
    return found


def _roams(days, counted):
    """Tell whether new networks are ordinary for this app."""
    firsts = set(_first_days(days).values())
    # Everything is new on the first day, so it says nothing.
    later = counted[1:]
    return sum(day in firsts for day in later) * 2 > len(later)


def _newer(version, other):
    new, old = (tuple(map(int, re.findall(r"\d+", text))) for text in (version, other))
    return bool(old) and new > old


def _update(versions, start, end):
    """Return the last update that finished between two times."""
    if len({product for _, _, product, _ in versions}) != 1:
        return None  # Different programs can share a file name.
    # Two copies in use side by side, or a step back, are not an update.
    steps = [dict(at=at, before=old, after=new)
             for (_, ended, _, old), (at, _, _, new) in zip(versions, versions[1:])
             if ended <= at and start <= at <= end and _newer(new, old)]
    return steps[-1] if steps else None


def _strip(days, calendar, today, day, fresh):
    """Describe an app that changed in one mark for each of the last two weeks' days."""
    def state(when):
        if when == day:
            return "new"
        if when in days:
            return "again" if when > day and any(key in days[when] for key in fresh) else "used"
        return "idle" if _watched(calendar, when) else "off"
    return [dict(state=state(when), tx=_sent(days.get(when, {})) if _exact(calendar, when) else None)
            for when in _span(today)]


def _span(today):
    return range(today - STRIP + 1, today + 1)


def _sent(places):
    return sum(row["tx"] for key, row in places.items() if key != habits.LOCAL.key)


def _upload(days, calendar, counted, day):
    """Compare what was sent with days that were monitored about as long."""
    similar = [when for when in counted if _exact(calendar, when)
               and _watched(calendar, when) * SHORTER >= _watched(calendar, day)]
    if not _exact(calendar, day) or len(similar) < LEARN:
        return None
    usual, sent = median(_sent(days[when]) for when in similar), _sent(days[day])
    return dict(sent=sent, usual=round(usual)) if sent >= max(UPLOAD, TIMES * usual) else None


def _judge(app, days, versions, calendar, known, day):
    """Return (group, finding, new companies) for one app on one day."""
    today, earlier = days[day], sorted(when for when in days if when < day)
    # A contact counts however short the day was. What is normal needs longer days.
    counted = [when for when in earlier if _watched(calendar, when) >= FULL]
    update = _update(versions, min(row["first"] for row in today.values()) - AFTER_UPDATE * 86400,
                     max(row["last"] for row in today.values()))
    base = dict(app=app, days=len(counted), update=update)
    if (len(counted) if earlier else known) < LEARN:
        return "learning", base, {}
    if not earlier:
        return "changed", dict(base, kind="app", upload=None), today
    past = {when: days[when] for when in earlier}
    roams = _roams(past, counted)
    used = {key for places in past.values() for key in places}
    fresh = {} if roams else {key: row for key, row in today.items() if key not in used}
    upload = _upload(days, calendar, counted, day)
    if fresh or upload:
        return "changed", dict(base, kind="place" if fresh else "upload", upload=upload), fresh
    return "roaming" if roams else "usual", base, {}


def _order(fresh, update):
    """Say whether the new contacts came before or after an update."""
    after = [row["first"] >= update["at"] for row in fresh.values()] if update else []
    return None if not after else "after" if all(after) else "mixed" if any(after) else "before"


def _places(fresh, update, exact):
    ranked = sorted(fresh, key=lambda key: (-(fresh[key]["tx"] + fresh[key]["rx"]), fresh[key]["name"]))
    amounts = {} if exact else dict(rx=None, tx=None)
    return dict(order=_order(fresh, update), more=max(0, len(ranked) - MAX_PLACES), places=[
        dict(fresh[key], key=key, afterUpdate=bool(update and fresh[key]["first"] >= update["at"]), **amounts)
        for key in ranked[:MAX_PLACES]])


def _weight(finding):
    # A familiar app in a new place says more than a large transfer or a new app.
    moved = sum(row["tx"] or 0 for row in finding["places"]) + (finding["upload"] or {}).get("sent", 0)
    return ("place", "upload", "app").index(finding["kind"]), -moved, finding["app"].casefold()


def _quiet(app, finding, fresh):
    """Return a service of the operating system on one line, with whom it contacted."""
    places = sorted(row["name"] for row in fresh.values())
    return "system", dict(app=app, days=finding["days"], update=finding["update"], places=places), {}


def _day(record, day):
    # A day on which nothing was recorded cannot show that an app is new.
    active = {when for days in record.apps.values() for when in days if when < day}
    known, results = sum(_watched(record.days, when) >= FULL for when in active), []
    for app, days in record.apps.items():
        if day not in days:
            continue
        found = _judge(app, days, record.versions[app], record.days, known, day)
        group, finding, fresh = found
        # A new service says little about what someone uses. A large upload still does.
        if group == "changed" and app in record.services and _sent(days[day]) < UPLOAD:
            found = _quiet(app, finding, fresh)
        results.append(found)
    return known, results


def _summary(calendar, day, results):
    groups = [group for group, *_ in results]
    return dict(day=day, watched=round(_watched(calendar, day)), changed=groups.count("changed"),
                judged=len(groups) > groups.count("learning"))


def _changed(record, today, day, finding, fresh):
    app, calendar = finding["app"], record.days
    return dict(finding, app=record.shown[app, day], **_places(fresh, finding["update"], _exact(calendar, day)),
                strip=_strip(record.apps[app], calendar, today, day, fresh))


def report(db, today, day=None):
    """Compare one of the last two weeks' days with everything before it."""
    day = today if day is None else day
    if type(day) is not int or day not in _span(today):
        raise ValueError("Choose a day from the last two weeks.")
    record = _Record(db)
    judged = {when: _day(record, when) for when in _span(today)}
    known, results = judged[day]
    changed = [_changed(record, today, day, finding, fresh) for group, finding, fresh in results if group == "changed"]
    quiet = {name: sorted((dict(row, app=record.shown[row["app"], day]) for group, row, _ in results if group == name),
                          key=lambda row: row["app"].casefold())
             for name in ("usual", "roaming", "learning", "system")}
    return dict(
        quiet, day=day, today=today, learn=LEARN, history=known, since=min(record.days, default=None),
        watched=round(_watched(record.days, day)), changed=sorted(changed, key=_weight),
        days=[_summary(record.days, when, judged[when][1]) for when in _span(today)],
    )
