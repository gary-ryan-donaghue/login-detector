"""Automatic tests. Run with: python -m unittest"""

import contextlib
import io
import random
import unittest
from datetime import datetime, timedelta

import blocklist
import detector
import html_report
import mfa_demo

# Every alert the sample data should raise: (severity, kind, start of message)
EXPECTED_ALERTS = [
    ("LOW", "SLOW GUESSING", "erin had 6 "),
    ("MEDIUM", "BRUTE FORCE", "alice had 10 "),
    ("MEDIUM", "BRUTE FORCE", "bob had 6 "),
    ("MEDIUM", "BRUTE FORCE", "carol had 5 "),
    ("MEDIUM", "BRUTE FORCE", "erin had 5 "),
    ("MEDIUM", "BRUTE FORCE", "grace had 5 "),
    ("MEDIUM", "BRUTE FORCE", "heidi had 5 "),
    ("MEDIUM", "RAPID IPS", "frank was tried from 2 "),  # 17:00
    ("MEDIUM", "RAPID IPS", "frank was tried from 2 "),  # 21:00
    ("CRITICAL", "LIKELY BREAK-IN", "erin logged in from 192.168.1.24 "),
    ("HIGH", "PASSWORD SPRAYING", "198.51.100.77 failed against 8 "),
    ("HIGH", "PASSWORD SPRAYING", "198.51.100.140 failed against 5 "),
    ("HIGH", "DIFFERENT COUNTRIES", "dave was tried from 2 "),
    ("HIGH", "DIFFERENT COUNTRIES", "heidi was tried from 2 "),
    ("HIGH", "MANY IPS", "grace was tried from 5 "),
    ("HIGH", "MANY IPS", "heidi was tried from 5 "),
    ("HIGH", "SUSPICIOUS LOGIN", "frank logged in from 192.168.1.25 "),
    ("CRITICAL", "LIKELY BREAK-IN", "bob logged in from 203.0.113.60 "),
    ("CRITICAL", "LIKELY BREAK-IN", "carol logged in from 192.168.1.22 "),
    ("CRITICAL", "LIKELY BREAK-IN", "dave logged in from 203.0.113.130 "),
    ("CRITICAL", "LIKELY BREAK-IN", "frank logged in from 198.51.100.140 "),
    ("CRITICAL", "LIKELY BREAK-IN", "heidi logged in from 198.51.100.190 "),
    ("LOW", "VERY SLOW GUESSING", "ivan had 11 "),  # 10 guesses, then 1 from the slow spraying
    ("CRITICAL", "LIKELY BREAK-IN", "ivan logged in from 192.0.2.210 "),
    ("LOW", "SLOW SPRAYING", "203.0.113.220 failed against 10 "),
]


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.alerts = detector.analyze(detector.load_events(detector.DATA_FILE))

    def test_sample_data_raises_exactly_the_expected_alerts(self):
        self.assertEqual(len(self.alerts), len(EXPECTED_ALERTS))
        for severity, kind, start in EXPECTED_ALERTS:
            matches = [
                alert for alert in self.alerts
                if (alert["severity"], alert["kind"]) == (severity, kind)
                and alert["message"].startswith(start)
            ]
            expected = EXPECTED_ALERTS.count((severity, kind, start))
            self.assertEqual(len(matches), expected, (severity, kind, start))

    def test_each_account_gets_its_most_serious_level(self):
        self.assertEqual(detector.account_levels(self.alerts), {
            "alice": "MEDIUM", "erin": "CRITICAL", "grace": "HIGH", "bob": "CRITICAL",
            "carol": "CRITICAL", "dave": "CRITICAL", "frank": "CRITICAL", "heidi": "CRITICAL",
            "ivan": "CRITICAL", "judy": "LOW",
        })

    def test_no_events_means_no_alerts(self):
        self.assertEqual(detector.analyze([]), [])
        self.assertEqual(detector.group_incidents([]), [])

    def test_related_alerts_become_one_incident(self):
        incidents = detector.group_incidents(self.alerts)
        kinds = {i["number"]: [alert["kind"] for alert in i["alerts"]] for i in incidents}
        self.assertEqual(kinds, {
            1: ["BRUTE FORCE"],                                  # alice, 10:00
            2: ["PASSWORD SPRAYING"],                            # 13:30
            3: ["MANY IPS", "BRUTE FORCE"],                      # grace, 16:10
            4: ["RAPID IPS"],                                    # frank, 17:00
            5: ["DIFFERENT COUNTRIES"],                          # heidi, 17:30
            6: ["LIKELY BREAK-IN", "BRUTE FORCE"],               # bob, 18:00
            7: ["SLOW GUESSING"],                                # erin, 19:00
            8: ["LIKELY BREAK-IN", "PASSWORD SPRAYING"],         # frank, 20:30 (shared IP)
            9: ["SUSPICIOUS LOGIN", "RAPID IPS"],                # frank, 21:00
            10: ["LIKELY BREAK-IN", "DIFFERENT COUNTRIES"],      # dave, 21:30
            11: ["LIKELY BREAK-IN", "BRUTE FORCE"],              # erin, 22:00
            12: ["LIKELY BREAK-IN", "BRUTE FORCE"],              # carol, 22:30
            13: ["LIKELY BREAK-IN", "MANY IPS", "BRUTE FORCE"],  # heidi, 23:00
            14: ["LIKELY BREAK-IN", "VERY SLOW GUESSING"],       # ivan, 00:00 next day
            15: ["SLOW SPRAYING"],                               # 03:00 next day
        })


def make_event(seconds, username="alice", ip="192.0.2.1", country="Canada", event_id="4625"):
    """Build one made-up event, a number of seconds after midday."""
    time = datetime(2026, 1, 1, 12) + timedelta(seconds=seconds)
    return {"time": time, "username": username, "source_ip": ip, "country": country, "event_id": event_id}


class RepeatedAttackTests(unittest.TestCase):
    def test_second_attack_raises_a_second_alert_and_incident(self):
        events = [make_event(start + i * 10) for start in (0, 7200) for i in range(5)]
        alerts = detector.analyze(events)
        self.assertEqual([alert["kind"] for alert in alerts], ["BRUTE FORCE", "BRUTE FORCE"])
        self.assertEqual([i["number"] for i in detector.group_incidents(alerts)], [1, 2])

    def test_one_long_attack_is_one_alert(self):
        alerts = detector.analyze([make_event(i * 30) for i in range(60)])
        self.assertEqual([alert["kind"] for alert in alerts], ["BRUTE FORCE"])
        self.assertIn("60 failed logins", alerts[0]["message"])


def simple_find_bursts(events, window, limit, field=None, ignore=()):
    """The original, slower search. It is easier to trust, so it checks the fast one."""
    bursts = []
    for index, event in enumerate(events):
        now = event["time"]
        recent = [i for i in range(index + 1)
                  if events[i]["time"] >= now - window
                  and not any(burst.get(i, now + window) <= now for burst in ignore)]
        found = [events[i] for i in recent]
        score = len(detector.unique(found, field)) if field else len(found)
        if index not in recent or score < limit:
            continue
        if not bursts or not any(i in bursts[-1] for i in recent):
            bursts.append({})
        for i in recent:
            bursts[-1].setdefault(i, now)
    return bursts


class FastSearchTests(unittest.TestCase):
    def test_fast_search_matches_the_simple_one(self):
        second = timedelta(seconds=1)
        found = 0
        for seed in range(300):
            rng = random.Random(seed)
            seconds, events = 0, []
            for _ in range(80):
                seconds += rng.choice([0, 1, 3, 10, 40])
                events.append(make_event(seconds, rng.choice("abcd"), rng.choice(["1", "2", "3", ""])))
            with self.subTest(seed=seed):
                for field in (None, "source_ip", "username"):
                    fast = detector.find_bursts(events, 20 * second, 3, field)
                    simple = simple_find_bursts(events, 20 * second, 3, field)
                    self.assertEqual([burst["members"] for burst in fast], simple)

                    fast_slow = detector.find_bursts(events, 90 * second, 3, field, ignore=fast)
                    simple_slow = simple_find_bursts(events, 90 * second, 3, field, ignore=simple)
                    self.assertEqual([burst["members"] for burst in fast_slow], simple_slow)
                    found += len(simple) + len(simple_slow)
        self.assertGreater(found, 1000)  # make sure the test compared real bursts


class SlowAttackTests(unittest.TestCase):
    def kinds(self, events):
        return [alert["kind"] for alert in detector.analyze(events)]

    def test_four_tries_an_hour_is_found(self):
        self.assertEqual(self.kinds([make_event(i * 960) for i in range(10)]), ["VERY SLOW GUESSING"])

    def test_success_after_a_slow_attack_is_a_break_in(self):
        events = [make_event(i * 960) for i in range(5)] + [make_event(4800, event_id="4624")]
        self.assertEqual(self.kinds(events), ["LIKELY BREAK-IN"])

    def test_an_earlier_login_earns_an_ip_no_trust(self):
        for gap in (10, 3600):  # fast failures, then failures spread over a day
            events = [make_event(0, event_id="4624")] + [make_event(i * gap) for i in range(1, 6)]
            events.append(make_event(6 * gap, event_id="4624"))
            self.assertIn("LIKELY BREAK-IN", self.kinds(events))

    def test_slow_attacks_by_one_ip_are_one_incident(self):
        events = [make_event(i * 960) for i in range(10)]
        events += [make_event(9600 + i * 960, username=f"user{i}") for i in range(10)]
        incidents = detector.group_incidents(detector.analyze(events))
        self.assertEqual([sorted(alert["kind"] for alert in i["alerts"]) for i in incidents],
                         [["SLOW SPRAYING", "VERY SLOW GUESSING"]])


class IncidentNumberTests(unittest.TestCase):
    def check_numbers_never_change(self, events):
        """Add events one at a time and check that existing numbers stay put."""
        seen = {}  # number: when the incident was first detected
        merged = set()
        for count in range(1, len(events) + 1):
            incidents = detector.group_incidents(detector.analyze(events[:count]))
            now = {i["number"]: min(alert["detected"] for alert in i["alerts"]) for i in incidents}
            for number, detected in now.items():
                self.assertNotIn(number, merged, "a merged number was reused")
                self.assertEqual(seen.setdefault(number, detected), detected)
            merged = set(seen) - set(now)

    def test_sample_data(self):
        self.check_numbers_never_change(detector.load_events(detector.DATA_FILE))

    def test_random_data(self):
        for seed in range(30):
            rng = random.Random(seed)
            seconds, events = 0, []
            for _ in range(60):
                seconds += rng.choice([1, 5, 20, 60, 200, 600])
                ip, country = rng.choice([("192.0.2.1", "Canada"), ("192.0.2.2", "Japan"),
                                          ("192.0.2.3", "Unknown"), ("", "Unknown")])
                events.append(make_event(seconds, rng.choice("abcdef"), ip, country,
                                         rng.choice(["4625"] * 9 + ["4624"])))
            with self.subTest(seed=seed):
                self.check_numbers_never_change(events)


class HtmlReportTests(unittest.TestCase):
    def test_text_from_the_data_cannot_become_html(self):
        events = [make_event(i, username="<script>alert(1)</script>") for i in range(5)]
        alerts = detector.analyze(events)
        page = html_report.build_page(events, alerts, detector.group_incidents(alerts))
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_page_has_every_incident(self):
        events = detector.load_events(detector.DATA_FILE)
        alerts = detector.analyze(events)
        page = html_report.build_page(events, alerts, detector.group_incidents(alerts))
        self.assertEqual(page.count("<details>"), 15)
        self.assertEqual(page.count("</details>"), 16)  # 15 incidents and the IP list


class NumberMatchTests(unittest.TestCase):
    def run_match(self, make_answer, seconds=5):
        """Run number_match with a pretend user and clock."""
        screen = io.StringIO()
        times = iter([0, seconds])

        def ask(_prompt):
            shown = screen.getvalue().split()[-1]
            return make_answer(shown)

        with contextlib.redirect_stdout(screen):
            return mfa_demo.number_match(ask, lambda: next(times))

    def test_right_number_is_approved(self):
        self.assertTrue(self.run_match(lambda shown: shown))

    def test_wrong_number_is_denied(self):
        self.assertFalse(self.run_match(lambda shown: "00"))

    def test_late_answer_is_denied(self):
        self.assertFalse(self.run_match(lambda shown: shown, seconds=61))


class ChallengeTests(unittest.TestCase):
    def run_challenge(self, level, *answers):
        """Run a challenge with prepared answers. Return the result and the screen text."""
        replies = iter(answers)
        screen = io.StringIO()
        with contextlib.redirect_stdout(screen):
            allowed = mfa_demo.challenge("test", level, lambda _prompt: next(replies))
        return allowed, screen.getvalue()

    def test_passkey_match_is_approved(self):
        for level in ("MEDIUM", "HIGH", "CRITICAL"):
            for method in ("1", "2", "3"):
                self.assertTrue(self.run_challenge(level, method, "y")[0])

    def test_passkey_mismatch_or_cancel_is_denied(self):
        for level in ("MEDIUM", "HIGH", "CRITICAL"):
            self.assertFalse(self.run_challenge(level, "2", "n")[0])
            self.assertFalse(self.run_challenge(level, "")[0])

    def test_only_critical_ends_sessions(self):
        self.assertIn("sessions ended", self.run_challenge("CRITICAL", "1", "y")[1])
        self.assertNotIn("sessions ended", self.run_challenge("HIGH", "1", "y")[1])

    def test_even_low_or_no_alerts_need_number_matching(self):
        for level in ("LOW", None):
            allowed, screen = self.run_challenge(level, "00")
            self.assertFalse(allowed)
            self.assertIn("Enter this number", screen)


class BlocklistTests(unittest.TestCase):
    IP = "192.0.2.1"

    def blocked(self, events):
        return blocklist.refresh({}, detector.hostile_ips(detector.analyze(events)))

    def test_sample_data(self):
        events = detector.load_events(detector.DATA_FILE)
        hostile = detector.hostile_ips(detector.analyze(events))
        self.assertEqual(len(hostile), 24)
        # Two local devices with one failure each are suspicious, not hostile
        self.assertNotIn("192.168.1.25", hostile)
        self.assertNotIn("192.168.1.21", hostile)

    def test_attacker_is_blocked_before_the_successful_login(self):
        events = [make_event(i * 10) for i in range(5)] + [make_event(60, event_id="4624")]
        hostile = detector.hostile_ips(detector.analyze(events))
        self.assertEqual(detector.rejected_events(events, hostile), [events[-1]])

    def test_only_an_approved_request_lifts_a_block(self):
        records = self.blocked([make_event(i * 10) for i in range(5)])
        with self.assertRaises(ValueError):  # nobody asked yet
            blocklist.approve_access(records, self.IP, "Sam")
        blocklist.request_access(records, self.IP, "Alex", "Mistyped my password")
        self.assertTrue(blocklist.is_blocked(records, self.IP))
        with self.assertRaises(ValueError):  # can't approve your own request
            blocklist.approve_access(records, self.IP, " alex ")
        blocklist.approve_access(records, self.IP, "Sam")
        self.assertFalse(blocklist.is_blocked(records, self.IP))

    def test_allowed_ip_is_blocked_again_only_after_a_new_attack(self):
        events = [make_event(i * 10) for i in range(5)]
        records = self.blocked(events)
        blocklist.request_access(records, self.IP, "Alex", "Mistyped my password")
        blocklist.approve_access(records, self.IP, "Sam")

        blocklist.refresh(records, detector.hostile_ips(detector.analyze(events)))
        self.assertFalse(blocklist.is_blocked(records, self.IP))

        events += [make_event(7200 + i * 10) for i in range(5)]
        blocklist.refresh(records, detector.hostile_ips(detector.analyze(events)))
        self.assertTrue(blocklist.is_blocked(records, self.IP))
        self.assertEqual(records[self.IP]["approved_by"], "")

    def test_saved_list_survives_when_the_log_is_gone(self):
        records = self.blocked([make_event(i * 10) for i in range(5)])
        file = io.StringIO(newline="")
        blocklist.write_records(records, file)
        file.seek(0)
        loaded = blocklist.refresh(blocklist.read_records(file), {})
        self.assertEqual(loaded, records)
        self.assertTrue(blocklist.is_blocked(loaded, self.IP))


if __name__ == "__main__":
    unittest.main()
