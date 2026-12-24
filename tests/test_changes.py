"""Check what counts as a change, using only synthetic days."""

from pathlib import Path
import sqlite3
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scope"))
import changes
import habits

NOON = int(time.mktime((2026, 12, 10, 12, 0, 0, 0, 0, -1)))
TODAY = habits.day_of(NOON)
DAY = 86400
GOOGLE, CLOUDFLARE = "8.8.8.8", "1.1.1.1"
NETWORKS = {GOOGLE: dict(asn=15169, name="Google LLC"), CLOUDFLARE: dict(asn=13335, name="Cloudflare, Inc.")}


def flow(app="Notes", remote=GOOGLE, rx=100, tx=50, state="ESTABLISHED", started=9):
    return dict(app=app, remote=remote, drx=rx, dtx=tx, state=state, started=started)


class ChangeTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(habits.SCHEMA)
        # An address outside the list stands for a network of its own.
        def lookup(address):
            number = int(address.split(".")[1])
            return NETWORKS.get(address) or (dict(asn=number, name=f"Network {number}") if address[:2] == "9." else None)
        networks = patch.object(habits.companies.routing, "lookup", lookup)
        networks.start()
        self.addCleanup(networks.stop)

    def on(self, ago, *flows, elapsed=3, hours=8):
        habits.observe(self.db, NOON - ago * DAY, elapsed, flows)
        self.db.execute("UPDATE habit_days SET seconds=MAX(seconds,?) WHERE day=?", (hours * 3600, TODAY - ago))

    def version(self, started, version, app="Notes", product="example.notes"):
        habits.observe_version(self.db, started, app, product, version)

    def saved(self, connections, readings, owners=("Notes",)):
        self.db.executescript("""CREATE TABLE connections(remote,app,first,last,rx,tx,state);
                                 CREATE TABLE readings(t,elapsed); CREATE TABLE tasks(app);""")
        self.db.executemany("INSERT INTO connections VALUES(?,?,?,?,?,?,?)", connections)
        self.db.executemany("INSERT INTO readings VALUES(?,?)", readings)
        self.db.executemany("INSERT INTO tasks VALUES(?)", [(name,) for name in owners])
        habits.seed(self.db)

    def report(self, ago=0):
        return changes.report(self.db, TODAY, TODAY - ago)

    def names(self, group, **options):
        return [row["app"] for row in self.report(**options)[group]]

    def states(self, found):
        return [mark["state"] for mark in found["strip"]]

    def test_a_new_contact_is_listed_before_a_transfer_or_a_new_app(self):
        for ago in (3, 2, 1):
            self.on(ago, flow("Contact"), flow("Transfer"))
        self.on(0, flow("Contact", remote=CLOUDFLARE), flow("Transfer", tx=90_000_000), flow("Arrival", tx=80_000_000))
        self.assertEqual(self.names("changed"), ["Contact", "Transfer", "Arrival"])

    def test_a_steady_app_reaching_a_new_network_is_a_change(self):
        for ago in (5, 4, 3, 1):
            self.on(ago, flow(), flow("Mail"))
        self.on(0, flow(), flow(remote=CLOUDFLARE, rx=10, tx=4000), flow("Mail"))
        report = self.report()
        (found,) = report["changed"]
        self.assertEqual((found["app"], found["kind"], found["days"], found["more"]), ("Notes", "place", 4, 0))
        (place,) = found["places"]
        self.assertEqual((place["name"], place["tx"], place["afterUpdate"]), ("Cloudflare", 4000, False))
        self.assertEqual(self.states(found), ["off"] * 8 + ["used"] * 3 + ["off", "used", "new"])
        self.assertEqual([row["app"] for row in report["usual"]], ["Mail"])
        self.assertEqual([row["changed"] for row in report["days"]], [0] * 13 + [1])

    def test_an_earlier_day_shows_whether_the_change_lasted(self):
        for ago in (9, 8, 7, 6, 3, 2, 0):
            self.on(ago, flow(), *([flow(remote=CLOUDFLARE)] if ago in (6, 2) else []))
        self.on(4)
        (found,) = self.report(ago=6)["changed"]
        self.assertEqual(self.states(found), ["off"] * 4 + ["used"] * 3 + ["new", "off", "idle", "used", "again", "off", "used"])
        # Afterwards it is part of what the app does.
        self.assertEqual(self.names("changed", ago=2), [])

    def test_another_address_in_a_known_network_is_not_a_change(self):
        for ago in (3, 2, 1):
            self.on(ago, flow(remote="9.7.0.1"))
        self.on(0, flow(remote="9.7.200.9"))
        self.assertEqual(self.names("usual"), ["Notes"])

    def test_an_app_that_always_reaches_new_networks_is_left_alone(self):
        for ago in range(6, -1, -1):
            self.on(ago, flow("Browser", remote=f"9.{100 + ago}.0.1"))
        self.assertEqual((self.names("changed"), self.names("roaming")), ([], ["Browser"]))

    def test_one_busy_day_does_not_make_an_app_roam(self):
        for ago in (6, 5, 4, 3, 2, 1):
            self.on(ago, flow(), *(flow(remote=f"9.{n}.0.1") for n in range(20) if ago == 4))
        self.on(0, flow(remote=CLOUDFLARE))
        self.assertEqual(self.names("changed"), ["Notes"])

    def test_an_app_is_not_judged_before_enough_days(self):
        for ago in (2, 1):
            self.on(ago, flow())
        self.on(0, flow(remote=CLOUDFLARE))
        self.assertEqual((self.names("changed"), self.names("learning")), ([], ["Notes"]))

    def test_a_short_day_shows_contact_and_never_what_is_normal(self):
        for ago in (6, 5, 4):
            self.on(ago, flow("Mail"), hours=0.4)
        self.on(0, flow("Mail", remote=CLOUDFLARE), flow())
        self.assertEqual((self.names("changed"), self.names("learning")), ([], ["Mail", "Notes"]))
        self.assertEqual([row["judged"] for row in self.report()["days"]], [False] * 14)
        for ago in (3, 2, 1):
            self.on(ago, flow("Mail", remote="9.7.0.1"), hours=0.5)
        self.on(0, flow("Mail"))
        report = self.report()
        self.assertEqual([(row["app"], [place["name"] for place in row["places"]]) for row in report["changed"]],
                         [("Mail", ["Cloudflare"]), ("Notes", ["Google"])])
        self.assertTrue(report["days"][-1]["judged"])

    def test_a_first_appearance_needs_a_known_past(self):
        self.on(0, flow())
        self.assertEqual(self.names("learning"), ["Notes"])
        for ago in (3, 2, 1):
            self.on(ago, flow("Mail"))
        (found,) = self.report()["changed"]
        self.assertEqual((found["app"], found["kind"], found["days"]), ("Notes", "app", 0))

    def test_an_unusual_upload_is_a_change_even_for_a_browser(self):
        for ago in range(6, 0, -1):
            self.on(ago, flow("Browser", remote=f"9.{100 + ago}.0.1", tx=20_000_000))
        self.on(0, flow("Browser", remote="9.106.0.1", tx=61_000_000))
        (found,) = self.report()["changed"]
        self.assertEqual((found["kind"], found["upload"], found["places"]), ("upload", dict(sent=61_000_000, usual=20_000_000), []))
        self.assertEqual(self.states(found)[-2:], ["used", "new"])
        self.assertEqual([mark["tx"] for mark in found["strip"][-3:]], [20_000_000, 20_000_000, 61_000_000])

    def test_an_upload_is_compared_with_days_of_similar_length(self):
        for ago in (6, 5, 4):
            self.on(ago, flow(tx=5_000_000), hours=1)
        self.on(0, flow(tx=60_000_000), hours=8)
        self.assertEqual(self.names("changed"), [])
        for ago in (3, 2, 1):
            self.on(ago, flow(tx=15_000_000), hours=4)
        self.assertEqual(self.report()["changed"][0]["upload"], dict(sent=60_000_000, usual=15_000_000))

    def test_an_upload_has_to_be_three_times_the_usual(self):
        for ago in (3, 2, 1):
            self.on(ago, flow(tx=30_000_000))
        self.on(0, flow(tx=89_999_999))
        self.assertEqual(self.names("changed"), [])
        self.on(0, flow(tx=1))
        self.assertEqual(self.names("changed"), ["Notes"])
        self.db.execute("UPDATE habit_days SET exact=0 WHERE day=?", (TODAY,))
        self.assertEqual(self.names("changed"), [])

    def test_a_small_or_local_upload_is_not_a_change(self):
        for ago in (3, 2, 1):
            self.on(ago, flow(tx=10), flow(remote="192.168.1.4", tx=10))
        self.on(0, flow(tx=49_000_000), flow(remote="192.168.1.4", tx=900_000_000))
        self.assertEqual(self.names("changed"), [])

    def test_a_change_after_an_update_names_both_versions(self):
        for ago in (4, 3, 2, 1):
            self.on(ago, flow())
        self.version(NOON - 4 * DAY, "1.0")
        self.version(NOON - 60, "1.1")
        self.on(0, flow(), flow(remote=CLOUDFLARE))
        (found,) = self.report()["changed"]
        self.assertEqual(found["update"], dict(at=NOON - 60, before="1.0", after="1.1"))
        self.assertTrue(found["places"][0]["afterUpdate"])
        self.assertEqual(found["order"], "after")

    def test_the_order_covers_contacts_that_are_not_listed(self):
        for ago in (4, 3, 2, 1):
            self.on(ago, flow())
        self.version(NOON - 4 * DAY, "1.0")
        self.version(NOON - 60, "1.1")
        for n in range(10):
            habits.observe(self.db, NOON - 90 if n > 7 else NOON, 3, [flow(remote=f"9.{100 + n}.0.1", tx=1000 - n)])
        (found,) = self.report()["changed"]
        self.assertEqual((len(found["places"]), found["more"], found["order"]), (changes.MAX_PLACES, 2, "mixed"))
        self.assertTrue(all(place["afterUpdate"] for place in found["places"]))

    def test_a_contact_before_the_update_does_not_follow_it(self):
        for ago in (4, 3, 2, 1):
            self.on(ago, flow())
        self.version(NOON - 4 * DAY, "1.0")
        self.version(NOON - 60, "1.1")
        habits.observe(self.db, NOON - 120, 3, [flow(remote=CLOUDFLARE)])
        self.on(0, flow(remote=CLOUDFLARE))
        (found,) = self.report()["changed"]
        self.assertEqual((found["places"][0]["afterUpdate"], found["order"]), (False, "before"))

    def test_an_update_is_named_for_three_days(self):
        for ago in range(9, 0, -1):
            self.on(ago, flow())
        self.version(NOON - 9 * DAY, "1.0")
        self.version(NOON - 3 * DAY, "1.1")
        self.on(0, flow(), flow(remote=CLOUDFLARE))
        self.assertEqual(self.report()["changed"][0]["order"], "after")
        self.db.execute("UPDATE habit_versions SET first=first-1,last=last-1 WHERE version='1.1'")
        self.assertEqual((self.report()["changed"][0]["order"], self.report()["changed"][0]["update"]), (None, None))

    def test_another_product_or_an_older_version_is_not_an_update(self):
        for ago in (3, 2, 1, 0):
            self.on(ago, flow())
        self.version(NOON - 90, "2.0")
        for version, product in (("1.9.9", "example.notes"), ("4.2", "another.vendor")):
            with self.subTest(version=version):
                self.version(NOON - 60, version, product=product)
                self.assertIsNone(self.report()["usual"][0]["update"])
                self.db.execute("DELETE FROM habit_versions WHERE version=?", (version,))
        self.version(NOON - 60, "2.0.10")
        self.version(NOON - 30, "2.0.9")
        self.assertEqual(self.report()["usual"][0]["update"]["after"], "2.0.10")

    def test_two_copies_side_by_side_are_not_an_update(self):
        for ago in (3, 2, 1, 0):
            self.on(ago, flow())
        for started, version in ((NOON - 90, "1.0"), (NOON - 60, "2.0"), (NOON - 30, "1.0")):
            self.version(started, version)
        self.assertIsNone(self.report()["usual"][0]["update"])

    def test_an_update_on_a_later_day_is_not_the_reason(self):
        for ago in (4, 3, 2, 1):
            self.on(ago, flow())
        self.version(NOON - 4 * DAY, "1.0")
        self.version(NOON, "1.1")
        self.assertIsNone(self.report(ago=1)["usual"][0]["update"])

    def test_a_temporary_mark_is_not_part_of_the_app_name(self):
        self.on(0, flow("Notes.exe · 0123abcd"), flow("Notes.exe"), flow("Notes · beta"))
        self.assertEqual(self.db.execute("SELECT app,rx FROM habits").fetchall(), [("Notes · beta", 100), ("Notes.exe", 200)])

    def test_an_unlisted_address_is_never_stored(self):
        self.on(0, flow(remote="8.1.2.3"), flow(remote="8.4.5.6"))
        self.assertEqual(self.db.execute("SELECT place,name FROM habits").fetchall(), [("unlisted", "Unlisted network")])

    def test_the_first_version_seen_is_not_an_update(self):
        for ago in (3, 2, 1, 0):
            self.on(ago, flow())
        self.version(NOON, "1.0")
        self.assertIsNone(self.report()["usual"][0]["update"])

    def test_a_local_device_is_one_place_and_this_computer_is_none(self):
        self.on(0, flow(remote="192.168.1.4"), flow(remote="10.0.0.9"), flow(remote="127.0.0.1"), flow(remote="*"))
        self.assertEqual(self.db.execute("SELECT place,rx FROM habits").fetchall(), [("local", 200)])

    def test_only_nearby_addresses_are_local(self):
        for address, expected in {
            "172.16.0.1": "local", "fd00::1": "local", "fe80::1%en0": "local", "169.254.1.1": "local", "::ffff:10.0.0.1": "local",
            "100.100.100.100": "unlisted", "198.18.0.5": "unlisted", "255.255.255.255": None, "224.0.0.251": None, "192.0.2.1": None,
        }.items():
            with self.subTest(address=address):
                self.assertEqual(getattr(habits.place(address), "key", None), expected)

    def test_a_process_that_was_not_identified_is_no_app(self):
        self.on(0, flow("Google Chrome He", started=0), flow("Unverified PID 4242"))
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM habits").fetchone()[0], 0)

    def test_a_name_seen_only_while_closing_is_no_app(self):
        self.on(0, flow("(node)"), flow("<defunct>"), flow("Notes (beta)"))
        self.assertEqual(self.db.execute("SELECT app FROM habits").fetchall(), [("Notes (beta)",)])

    def service(self, app, system=True):
        habits.observe_services(self.db, [dict(app=app, system=system)], [flow(app)])

    def test_a_system_service_is_listed_apart_from_apps(self):
        for ago in (3, 2, 1):
            self.on(ago, flow("synced"), flow("Mail"))
        self.on(0, flow("synced", remote=CLOUDFLARE), flow("agentd"), flow("Notes"), flow("Mail"))
        for app in ("synced", "agentd"):
            self.service(app)
        report = self.report()
        self.assertEqual([row["app"] for row in report["changed"]], ["Notes"])
        self.assertEqual([(row["app"], row["places"]) for row in report["system"]], [("agentd", ["Google"]), ("synced", ["Cloudflare"])])
        self.assertEqual((report["days"][-1]["changed"], self.names("usual")), (1, ["Mail"]))
        self.assertTrue(report["days"][-1]["judged"])

    def test_a_service_is_judged_like_an_app_once_it_sends_a_lot(self):
        for ago in (3, 2, 1):
            self.on(ago, flow("synced"))
        self.on(0, flow("synced", remote=CLOUDFLARE, tx=60_000_000), flow("agentd", tx=60_000_000))
        self.service("synced")
        self.service("agentd")
        self.assertEqual((self.names("changed"), self.names("system")), (["synced", "agentd"], []))

    def test_a_name_shared_with_another_program_is_no_service(self):
        for ago in (3, 2, 1):
            self.on(ago, flow("Mail"))
        self.on(0, flow("agentd"))
        for system, expected in ((None, []), (True, ["agentd"]), (None, ["agentd"]), (False, []), (True, [])):
            self.service("agentd", system)
            self.assertEqual(self.names("system"), expected)
        # Two programs in one sample, or a program that is not online.
        running = [dict(app="twin", system=True), dict(app="twin", system=False), dict(app="idle", system=True), dict(app="old")]
        habits.observe_services(self.db, running, [flow("twin"), flow("old")])
        self.assertEqual(self.db.execute("SELECT app,service FROM habit_services ORDER BY app").fetchall(), [("agentd", 0), ("twin", 0)])

    def test_a_version_in_a_name_does_not_make_a_new_app(self):
        for ago, version in ((3, "0.4.8.1"), (2, "0.4.8.1"), (1, "0.4.9")):
            self.on(ago, flow(f"relay-{version}-mac"))
        self.on(0, flow("relay-0.4.9.17-mac"))
        self.assertEqual((self.names("changed"), self.names("usual")), ([], ["relay-0.4.9.17-mac"]))
        self.on(0, flow("relay-0.4.9.17-mac", remote=CLOUDFLARE))
        self.assertEqual(self.names("changed"), ["relay-0.4.9.17-mac"])
        # Every version has to be a service.
        self.service("relay-0.4.8.1-mac", False)
        self.service("relay-0.4.9.17-mac")
        self.assertEqual(self.names("system"), [])
        self.assertEqual(self.names("learning", ago=1), ["relay-0.4.9-mac"])

    def test_names_that_differ_in_more_than_a_version_stay_apart(self):
        for ago in (3, 2, 1):
            self.on(ago, flow("python3.9"), flow("2.1.30"))
        self.on(0, flow("python3.14"), flow("2.1.31"))
        self.assertEqual(self.names("changed"), ["2.1.31", "python3.14"])

    def test_networks_of_one_company_become_one_place_when_read(self):
        for ago in (3, 2, 1):
            self.on(ago, flow(remote="9.7.0.1"), flow(remote="9.8.0.1"))
        self.on(0, flow(remote="9.9.0.1"))
        self.assertEqual(self.names("changed"), ["Notes"])
        # A later release can learn that a name belongs to a known company.
        with patch.object(changes.companies, "company", lambda key, name: habits.companies.Company("one", "One")):
            self.assertEqual(self.names("usual"), ["Notes"])
        # A renamed network is the same place on every day.
        self.db.execute("UPDATE habits SET name='Network 9' WHERE place='as7' AND day<?", (TODAY - 1,))
        self.db.execute("UPDATE habits SET name='Network 9' WHERE place='as7' AND day=?", (TODAY - 1,))
        self.assertEqual(self.names("usual"), ["Notes"])

    def test_an_attempt_without_an_answer_is_not_contact(self):
        self.on(0, flow(rx=0, tx=0, state="SYN_SENT"))
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM habits").fetchone()[0], 0)

    @unittest.skipUnless(hasattr(time, "tzset"), "Needs a selectable time zone")
    def test_a_long_or_short_day_is_still_one_day(self):
        self.addCleanup(time.tzset)
        with patch.dict("os.environ", TZ="America/Toronto"):
            time.tzset()
            for month, date, hours in ((3, 8, 23), (11, 1, 25)):
                begin = int(time.mktime((2026, month, date, 0, 0, 0, 0, 0, -1)))
                end = begin + hours * 3600
                with self.subTest(hours=hours):
                    self.assertEqual({habits.day_of(t) for t in range(begin, end, 900)}, {habits.day_of(begin)})
                    self.assertEqual(habits.day_of(end), habits.day_of(begin) + 1)
                    self.assertEqual(habits.day_of(begin - 1), habits.day_of(begin) - 1)

    def test_a_clock_set_back_keeps_the_first_and_last_contact(self):
        for shift in (0, -600, -300):
            habits.observe(self.db, NOON + shift, 3, [flow()])
        self.assertEqual(self.db.execute("SELECT first,last,tx FROM habits").fetchall(), [(NOON - 600, NOON, 150)])

    def test_only_monitored_time_counts(self):
        for elapsed in (3, 0, 40, 4):
            self.on(0, flow(), elapsed=elapsed, hours=0)
        self.assertEqual(self.report()["watched"], 7)

    def test_old_days_are_dropped_and_a_shorter_history_erases_all(self):
        for ago in (habits.KEEP + 1, habits.KEEP, 0):
            self.on(ago, flow())
        self.version(NOON, "1")
        self.version(NOON - (habits.KEEP + 1) * DAY, "0")
        for app in ("Notes", "forgotten"):
            self.service(app)
        habits.prune(self.db, NOON, 604800)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM habits").fetchone()[0], 2)
        self.assertEqual(self.db.execute("SELECT version FROM habit_versions").fetchall(), [("1",)])
        self.assertEqual(self.db.execute("SELECT app FROM habit_services").fetchall(), [("Notes",)])
        habits.prune(self.db, NOON, 86400)
        self.assertEqual([self.db.execute("SELECT COUNT(*) FROM " + t).fetchone()[0] for t in habits.TABLES], [0] * len(habits.TABLES))

    def test_a_full_record_loses_whole_days(self):
        for ago in (2, 1, 0):
            self.on(ago, flow(), flow(remote=CLOUDFLARE))
        with patch.object(habits, "MAX_ROWS", 4):
            habits.prune(self.db, NOON, 604800)
        self.assertEqual(self.db.execute("SELECT MIN(day),COUNT(*) FROM habits").fetchone(), (TODAY - 1, 4))
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM habit_days").fetchone()[0], 2)

    def test_the_record_starts_from_saved_history_once(self):
        self.saved([
            (GOOGLE, "Notes", NOON - 2 * DAY, NOON, 500, 60, "CLOSED"), (GOOGLE, "Google Chrome He", NOON, NOON, 5, 6, "CLOSED"),
            (GOOGLE, "(node)", NOON, NOON, 5, 6, "CLOSED"),
            (CLOUDFLARE, "Notes", NOON, NOON, 0, 0, "SYN_SENT"), ("127.0.0.1", "Notes", NOON, NOON, 9, 9, "CLOSED"),
        ], [(NOON - DAY, 3), (NOON, 3), (NOON + 3, 900)], owners=("Notes", "(node)"))
        habits.seed(self.db)
        rows = self.db.execute("SELECT day,app,place,first,last,rx,tx FROM habits").fetchall()
        self.assertEqual([row[:3] + row[5:] for row in rows], [(TODAY - ago, "Notes", "as15169", 0, 0) for ago in (2, 1, 0)])
        for day, _, _, first, last, *_ in rows:
            self.assertEqual((habits.day_of(first), habits.day_of(last)), (day, day))
        self.assertEqual((rows[0][3], rows[2][4]), (NOON - 2 * DAY, NOON))
        self.assertEqual(self.db.execute("SELECT * FROM habit_days").fetchall(), [(TODAY - 1, 3, 0), (TODAY, 3, 0)])

    def test_saved_sessions_never_set_what_is_usual_to_send(self):
        # One connection stayed open for days. Its total cannot be split.
        self.saved([(GOOGLE, "Notes", NOON - 5 * DAY, NOON - DAY, 5, 400_000_000, "CLOSED")],
                   [(NOON - ago * DAY + n, 15) for ago in range(1, 6) for n in range(200)])
        self.assertEqual(self.report(ago=1)["changed"], [])
        self.on(0, flow(tx=90_000_000), flow(remote=CLOUDFLARE), hours=0.8)
        (found,) = self.report()["changed"]
        self.assertEqual((found["kind"], found["upload"]), ("place", None))
        self.assertEqual([mark["tx"] for mark in found["strip"][-3:]], [None, None, 90_000_050])
        self.assertEqual(self.report(ago=1)["days"][-2]["changed"], 0)

    def test_amounts_are_unknown_on_a_day_taken_from_saved_sessions(self):
        self.saved([(GOOGLE, "Notes", NOON - 5 * DAY, NOON, 5, 5, "CLOSED"), (CLOUDFLARE, "Notes", NOON, NOON, 5, 5, "CLOSED")],
                   [(NOON - ago * DAY + n, 15) for ago in range(6) for n in range(200)])
        self.on(0, flow(remote=CLOUDFLARE, tx=90_000_000))
        (found,) = self.report()["changed"]
        self.assertEqual([(place["rx"], place["tx"]) for place in found["places"]], [(None, None)])
        self.assertIsNone(found["upload"])

    def test_days_without_saved_connections_are_not_a_known_past(self):
        # The detailed history can lose old connections before old readings.
        self.saved([(GOOGLE, "Notes", NOON, NOON, 5, 5, "CLOSED")],
                   [(NOON - ago * DAY + n, 15) for ago in range(5) for n in range(200)])
        self.assertEqual((self.names("changed"), self.names("learning"), self.report()["history"]), ([], ["Notes"], 0))

    def test_quiet_monitored_days_do_not_make_an_app_new(self):
        for ago in (4, 3, 2, 1):
            self.on(ago)
        self.on(0, flow())
        self.assertEqual(self.names("learning"), ["Notes"])

    def test_days_outside_the_record_are_refused(self):
        for day in (TODAY + 1, TODAY - changes.STRIP, "today", True):
            with self.subTest(day=day), self.assertRaises(ValueError):
                changes.report(self.db, TODAY, day)


if __name__ == "__main__":
    unittest.main()
