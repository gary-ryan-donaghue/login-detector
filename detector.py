"""Find possible password guessing in Windows login events and recommend a response.

This tool only reads a CSV file and prints a report. It does not change any accounts.
"""

import argparse
import csv
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

# ---------- Settings ----------

DATA_FILE = "sample_logins.csv"

# Windows event IDs
FAILED_LOGIN = "4625"
SUCCESSFUL_LOGIN = "4624"

# Failures this close together are counted as one group
WINDOW = timedelta(minutes=5)

BRUTE_FORCE_LIMIT = 5  # failures on one account
SPRAY_LIMIT = 5        # accounts tried by one IP address
MULTI_IP_LIMIT = 5     # IP addresses trying one account

# Several IP addresses trying one account almost at once
RAPID_WINDOW = timedelta(seconds=10)
RAPID_IP_LIMIT = 2

# Spread-out failures on one account
SLOW_WINDOW = timedelta(hours=1)
SLOW_LIMIT = 5

# Attacks slow enough to stay under every limit above
DAY_WINDOW = timedelta(hours=24)
DAY_FAILURE_LIMIT = 10  # failures on one account
DAY_SPRAY_LIMIT = 10    # accounts tried by one IP address
ALL_DAY_KINDS = {"VERY SLOW GUESSING", "SLOW SPRAYING"}

# Severity levels, from least to most serious
LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
METER = {"LOW": "[#---]", "MEDIUM": "[##--]", "HIGH": "[###-]", "CRITICAL": "[####]"}

# Every IP address taking part in these alerts is treated as hostile
HOSTILE_KINDS = {"BRUTE FORCE", "PASSWORD SPRAYING", "SLOW SPRAYING", "MANY IPS", "DIFFERENT COUNTRIES"}

# Zero Trust: every login needs MFA, even with no alerts at all
NORMAL_RESPONSE = "Require MFA with number matching at every login."

# What each account should face, based on its most serious alert
RESPONSES = {
    "LOW": "Require MFA with number matching at every login, and monitor the account.",
    "MEDIUM": "Require a passkey or Windows Hello (face, fingerprint or PIN) at the next login.",
    "HIGH": "Require a passkey or Windows Hello right now, before any further access.",
    "CRITICAL": "End all sessions and reset the password, then require a passkey or Windows Hello.",
}


# ---------- Loading the data ----------

def load_events(filename):
    """Read the CSV file and return its rows in time order."""
    with open(filename, newline="", encoding="utf-8") as file:
        events = list(csv.DictReader(file))
    for event in events:
        event["time"] = datetime.strptime(event["time"], "%Y-%m-%d %H:%M:%S")
        event["country"] = event["country"] or "Unknown"
    events.sort(key=lambda event: event["time"])
    return events


# ---------- Counting tools ----------

def unique(events, field):
    """Return the different values of one field, ignoring blanks."""
    return {event[field] for event in events if event[field]}


def count_ips(events):
    return len(unique(events, "source_ip"))


def count_countries(events):
    return len(unique(events, "country") - {"Unknown"})


def in_window(events, start, end):
    """Return the events between two times. The events must be in time order."""
    first = bisect_left(events, start, key=lambda event: event["time"])
    last = bisect_right(events, end, key=lambda event: event["time"])
    return events[first:last]


def find_bursts(events, window, limit, field=None, ignore=()):
    """Find every separate burst of events that reaches the limit.

    The events must be in time order. Counts events, or the different values
    of one field if a field is given. Windows that overlap join the same burst,
    so one long attack is one burst, and a later attack is a new one.

    Each burst records when it was detected and its evidence: a list of
    (time added, event) pairs. Events already in an "ignore" burst are skipped.

    To stay fast on big files, this slides one window along the list. Each event
    enters the window once and leaves it once, instead of being rechecked.
    """
    to_ignore = deque(sorted((added, i) for burst in ignore for i, added in burst["members"].items()))
    ignored = set()
    active = set()      # events in the window now
    new = set()         # events in the window that are not in the latest burst
    values = Counter()  # how often each value of the field appears in the window
    oldest = 0
    bursts = []

    def leave_window(i):
        if i not in active:
            return
        active.remove(i)
        new.discard(i)
        if field and events[i][field]:
            values[events[i][field]] -= 1
            if not values[events[i][field]]:
                del values[events[i][field]]

    for index, event in enumerate(events):
        now = event["time"]
        while to_ignore and to_ignore[0][0] <= now:
            _, i = to_ignore.popleft()
            ignored.add(i)
            leave_window(i)
        while events[oldest]["time"] < now - window:
            leave_window(oldest)
            oldest += 1
        if index in ignored:
            continue

        active.add(index)
        new.add(index)
        if field and event[field]:
            values[event[field]] += 1

        if (len(values) if field else len(active)) < limit:
            continue
        if not bursts or len(new) == len(active):  # nothing shared with the latest burst
            bursts.append({"detected": now, "members": {}})
        for i in new:
            bursts[-1]["members"][i] = now
        new.clear()

    for burst in bursts:
        burst["evidence"] = [(added, events[i]) for i, added in sorted(burst["members"].items())]
        burst["events"] = [event for _, event in burst["evidence"]]
        burst["length"] = burst["events"][-1]["time"] - burst["events"][0]["time"]
    return bursts


# ---------- Checks ----------
# Each check returns a list of alerts.

def make_alert(severity, kind, message, detected, evidence, details=(), account_severity=None):
    """Build one alert.

    account_severity sets the level for the accounts involved, when it should
    differ from the level of the alert itself.
    """
    events = [event for _, event in evidence]
    return {
        "severity": severity,
        "kind": kind,
        "message": message,
        "detected": detected,
        "evidence": evidence,
        "accounts": unique(events, "username"),
        "start": min(event["time"] for event in events),
        "end": max(event["time"] for event in events),
        "details": list(details),
        "account_severity": account_severity or severity,
    }


def check_failure_counts(user_failures):
    """Find fast, slow and very slow guessing against one account."""
    alerts = []
    for username, failures in user_failures.items():
        fast = find_bursts(failures, WINDOW, BRUTE_FORCE_LIMIT)
        slow = find_bursts(failures, SLOW_WINDOW, SLOW_LIMIT, ignore=fast)
        very_slow = find_bursts(failures, DAY_WINDOW, DAY_FAILURE_LIMIT, ignore=fast + slow)
        for severity, kind, bursts in (
            ("MEDIUM", "BRUTE FORCE", fast),
            ("LOW", "SLOW GUESSING", slow),
            ("LOW", "VERY SLOW GUESSING", very_slow),
        ):
            for burst in bursts:
                message = f"{username} had {len(burst['events'])} failed logins in {burst['length']}"
                alerts.append(make_alert(severity, kind, message, burst["detected"], burst["evidence"]))
    return alerts


def check_spraying(ip_failures):
    """Find one IP address trying many accounts, quickly or slowly."""
    alerts = []

    def add(severity, kind, ip, burst, response, account_severity):
        accounts = unique(burst["events"], "username")
        message = f"{ip} failed against {len(accounts)} accounts in {burst['length']}"
        details = [f"Accounts: {', '.join(sorted(accounts))}", f"Response: {response}"]
        alerts.append(make_alert(
            severity, kind, message, burst["detected"], burst["evidence"], details, account_severity))

    for ip, failures in ip_failures.items():
        fast = find_bursts(failures, WINDOW, SPRAY_LIMIT, "username")
        slow = find_bursts(failures, DAY_WINDOW, DAY_SPRAY_LIMIT, "username", ignore=fast)
        for burst in fast:
            # The IP address is the serious threat. Each account was only tried
            # a little, so on its own this puts the accounts at MEDIUM.
            add("HIGH", "PASSWORD SPRAYING", ip, burst, "block this IP address", "MEDIUM")
        for burst in slow:
            add("LOW", "SLOW SPRAYING", ip, burst, "block this IP address", "LOW")
    return alerts


def check_multiple_ips(user_failures):
    """Find several IP addresses trying one account."""
    alerts = []

    def add(severity, kind, username, burst):
        countries = {event["source_ip"]: event["country"] for event in burst["events"] if event["source_ip"]}
        message = f"{username} was tried from {len(countries)} IP addresses in {burst['length']}"
        details = [f"{ip} ({country})" for ip, country in sorted(countries.items())]
        alerts.append(make_alert(severity, kind, message, burst["detected"], burst["evidence"], details))

    for username, failures in user_failures.items():
        for burst in find_bursts(failures, WINDOW, MULTI_IP_LIMIT, "source_ip"):
            add("HIGH", "MANY IPS", username, burst)
        for burst in find_bursts(failures, RAPID_WINDOW, RAPID_IP_LIMIT, "source_ip"):
            if count_countries(burst["events"]) >= 2:
                add("HIGH", "DIFFERENT COUNTRIES", username, burst)
            else:
                add("MEDIUM", "RAPID IPS", username, burst)
    return alerts


def judge_login(recent, accounts):
    """Return (severity, kind, reason) for a login, or None if nothing is suspicious.

    Zero Trust: no IP address is ever trusted, not even a local one or one that
    this account has used before.

    recent: failures on this account just before the login
    accounts: accounts this IP address failed against just before the login
    """
    rapid = find_bursts(recent, RAPID_WINDOW, RAPID_IP_LIMIT, "source_ip")

    # The first match wins, so the order of these checks matters
    if len(accounts) >= SPRAY_LIMIT:
        return "CRITICAL", "LIKELY BREAK-IN", f"this IP address failed against {len(accounts)} accounts"
    if len(recent) >= BRUTE_FORCE_LIMIT:
        return "CRITICAL", "LIKELY BREAK-IN", f"{len(recent)} failed logins (different IPs: {count_ips(recent)})"
    if any(count_countries(burst["events"]) >= 2 for burst in rapid):
        return "CRITICAL", "LIKELY BREAK-IN", "rapid attempts from different countries"
    if rapid:
        most = max(count_ips(burst["events"]) for burst in rapid)
        return "HIGH", "SUSPICIOUS LOGIN", f"rapid attempts from {most} IP addresses"
    return None


def judge_slow_attack(day_failures, day_accounts):
    """Like judge_login, but looks back a whole day at this IP address only.

    day_failures: this IP address's failures on this account
    day_accounts: accounts this IP address failed against
    """
    if len(day_accounts) >= DAY_SPRAY_LIMIT:
        return "CRITICAL", "LIKELY BREAK-IN", f"this IP address failed against {len(day_accounts)} accounts in a day"
    if len(day_failures) >= BRUTE_FORCE_LIMIT:
        return "CRITICAL", "LIKELY BREAK-IN", f"{len(day_failures)} failed logins from this IP address in a day"
    return None


def check_successful_logins(events, user_failures, ip_failures):
    """Check whether each successful login came right after an attack."""
    alerts = []
    for event in events:
        if event["event_id"] != SUCCESSFUL_LOGIN:
            continue

        username, ip, now = event["username"], event["source_ip"], event["time"]
        recent = in_window(user_failures.get(username, []), now - WINDOW, now)
        accounts = unique(in_window(ip_failures.get(ip, []), now - WINDOW, now), "username")

        result = judge_login(recent, accounts)
        failures = recent
        if result is None or result[0] != "CRITICAL":
            day = in_window(ip_failures.get(ip, []), now - DAY_WINDOW, now)
            day_failures = [failure for failure in day if failure["username"] == username]
            slow_result = judge_slow_attack(day_failures, unique(day, "username"))
            if slow_result:
                result, failures = slow_result, day_failures

        if result is None:
            continue

        severity, kind, reason = result
        message = f"{username} logged in from {ip or '(no IP)'} ({event['country']})"
        details = [f"Login time: {now}", f"Just before: {reason}"]
        evidence = [(now, item) for item in failures + [event]]
        alerts.append(make_alert(severity, kind, message, now, evidence, details))
    return alerts


# ---------- Analysis ----------

def analyze(events):
    """Run every check and return the alerts in the order they were detected."""
    user_failures = defaultdict(list)
    ip_failures = defaultdict(list)
    for event in events:
        if event["event_id"] == FAILED_LOGIN:
            user_failures[event["username"]].append(event)
            if event["source_ip"]:
                ip_failures[event["source_ip"]].append(event)

    alerts = (
        check_failure_counts(user_failures)
        + check_spraying(ip_failures)
        + check_multiple_ips(user_failures)
        + check_successful_logins(events, user_failures, ip_failures)
    )
    return sorted(alerts, key=lambda alert: alert["detected"])


def main_ip(alert, now):
    """Return the most common IP address in an alert, as known at that time."""
    counts = Counter(event["source_ip"] for added, event in alert["evidence"]
                     if added <= now and event["source_ip"])
    return counts.most_common(1)[0][0] if counts else None


def are_related(new, old):
    """Check whether a new alert belongs with an older one.

    Both must contain events for the same account or IP address, close together
    in time. All-day alerts must also have the same main IP address, because one
    account can easily be part of unrelated attacks in the same day.

    Only what was known when the new alert was detected counts, so that later
    events can't change the answer.
    """
    if old["end"] < new["start"] - WINDOW:
        return False
    now = new["detected"]
    if new["kind"] in ALL_DAY_KINDS or old["kind"] in ALL_DAY_KINDS:
        if main_ip(new, now) != main_ip(old, now):
            return False
    for field in ("username", "source_ip"):
        old_times = defaultdict(list)
        for added, event in old["evidence"]:
            if added <= now and event[field]:
                old_times[event[field]].append(event["time"])
        for added, event in new["evidence"]:
            if added > now or event[field] not in old_times:
                continue
            times = old_times[event[field]]
            nearest = bisect_left(times, event["time"] - WINDOW)
            if nearest < len(times) and times[nearest] <= event["time"] + WINDOW:
                return True
    return False


def group_incidents(alerts):
    """Group related alerts into numbered incidents, in number order.

    Numbers are given out as alerts are detected and are never reused. If an
    alert links two incidents, they merge and keep the lower number.
    """
    alerts = sorted(alerts, key=lambda alert: alert["detected"])
    groups = {}                  # incident number: positions of its alerts
    number_of = {}               # position of an alert: its incident number
    seen_with = defaultdict(set)  # account or IP address: positions of alerts it appears in
    next_number = 1
    for position, alert in enumerate(alerts):
        # Only compare with alerts that mention the same account or IP address
        names = {(field, event[field]) for _, event in alert["evidence"]
                 for field in ("username", "source_ip") if event[field]}
        candidates = set().union(*(seen_with[name] for name in names))
        related = sorted({number_of[old] for old in candidates if are_related(alert, alerts[old])})

        if related:
            number = related[0]
            for other in related[1:]:
                for old in groups[other]:
                    number_of[old] = number
                groups[number] += groups.pop(other)
        else:
            number = next_number
            next_number += 1
            groups[number] = []
        groups[number].append(position)
        number_of[position] = number
        for name in names:
            seen_with[name].add(position)

    incidents = [{"number": number, "alerts": [alerts[i] for i in positions]}
                 for number, positions in sorted(groups.items())]

    # Most serious alert first. On a tie, the one that ends last leads, because
    # it shows how things turned out.
    for incident in incidents:
        incident["alerts"].sort(
            key=lambda alert: (LEVELS.index(alert["severity"]), alert["end"]), reverse=True)
        incident["severity"] = incident["alerts"][0]["severity"]
        incident["start"] = min(alert["start"] for alert in incident["alerts"])
        incident["end"] = max(alert["end"] for alert in incident["alerts"])
    return incidents


def by_severity(incidents):
    """Sort incidents for reading: most serious first, then by number."""
    return sorted(incidents, key=lambda i: (-LEVELS.index(i["severity"]), i["number"]))


def hostile_ips(alerts):
    """Return the IP addresses to block, with when, why and their last offence.

    An IP is hostile if it takes part in any of the HOSTILE_KINDS, makes 5 or
    more of the failures in a slow attack, or logs in as a likely break-in.
    """
    hostile = {}
    for alert in alerts:
        failures = Counter()
        for added, event in alert["evidence"]:
            ip = event["source_ip"]
            if not ip:
                continue
            if alert["kind"] == "LIKELY BREAK-IN":
                guilty = event["event_id"] == SUCCESSFUL_LOGIN
            else:
                failures[ip] += 1
                guilty = alert["kind"] in HOSTILE_KINDS or failures[ip] >= BRUTE_FORCE_LIMIT
            if not guilty:
                continue

            blocked_at = max(added, alert["detected"])
            record = hostile.setdefault(
                ip, {"blocked_at": blocked_at, "reason": alert["kind"], "last_offence": event["time"]})
            if blocked_at < record["blocked_at"]:
                record.update(blocked_at=blocked_at, reason=alert["kind"])
            record["last_offence"] = max(record["last_offence"], event["time"])
    return hostile


def rejected_events(events, hostile):
    """Return the events that blocking would have stopped."""
    return [event for event in events if event["source_ip"] in hostile
            and event["time"] > hostile[event["source_ip"]]["blocked_at"]]


def account_levels(alerts):
    """Return each account's most serious level."""
    levels = {}
    for alert in alerts:
        level = alert["account_severity"]
        for username in alert["accounts"]:
            current = levels.get(username, "LOW")
            levels[username] = max(current, level, key=LEVELS.index)
    return levels


# ---------- Report ----------

def describe(alert):
    """Return a one-line description of an alert."""
    severity = alert["severity"]
    return f"{METER[severity]} {severity} - {alert['kind']}: {alert['message']}"


def print_incident(incident):
    """Print one incident in full, with its less serious alerts attached."""
    main_alert, *related = incident["alerts"]
    print(f"=== Incident #{incident['number']} ===")
    print(describe(main_alert))
    for detail in main_alert["details"]:
        print(f"  {detail}")
    print(f"  From {incident['start']} to {incident['end']}")

    print(f"\nRelated alerts: {len(related)}")
    for alert in related:
        print(f"  {describe(alert)}")
        for detail in alert["details"]:
            print(f"    {detail}")

    print("\nRecommended response by account (for this incident):")
    for username, level in sorted(account_levels(incident["alerts"]).items()):
        print(f"  {username} ({level}): {RESPONSES[level]}")


def blocking_summary(events, hostile):
    """Say in one line what blocking hostile IP addresses would have stopped."""
    codes = Counter(event["event_id"] for event in rejected_events(events, hostile))
    return (f"Blocking them when detected would have rejected {codes.total()} later attempts, "
            f"including {codes[SUCCESSFUL_LOGIN]} that logged in.")


def print_report(events, alerts, incidents):
    """Print one line per incident, then the response for each account."""
    counts = Counter(event["event_id"] for event in events)
    print(f"Events: {len(events)}  Failed: {counts[FAILED_LOGIN]}  Successful: {counts[SUCCESSFUL_LOGIN]}")

    print(f"\n=== Incidents ({len(incidents)}, from {len(alerts)} alerts) ===")
    for incident in by_severity(incidents):
        extra = len(incident["alerts"]) - 1
        related = f" (+{extra} related)" if extra else ""
        print(f"#{incident['number']:<3} {describe(incident['alerts'][0])}{related}")
    print("To open an incident: python detector.py NUMBER")

    print("\n=== Recommended response by account ===")
    levels = account_levels(alerts)
    for level in reversed(LEVELS):
        usernames = sorted(name for name in levels if levels[name] == level)
        if usernames:
            print(f"{METER[level]} {level}: {', '.join(usernames)}")
            print(f"  {RESPONSES[level]}")
    print(f"Everyone else\n  {NORMAL_RESPONSE}")

    hostile = hostile_ips(alerts)
    print(f"\n=== Hostile IP addresses ({len(hostile)}) ===")
    print(blocking_summary(events, hostile))
    print("To see or manage them: python blocklist.py")


def main():
    parser = argparse.ArgumentParser(description="Find possible password guessing.")
    parser.add_argument("incident", type=int, nargs="?", help="number of the incident to open")
    parser.add_argument("--file", default=DATA_FILE, help="CSV file to read (default: %(default)s)")
    args = parser.parse_args()
    number = args.incident

    events = load_events(args.file)
    alerts = analyze(events)
    incidents = group_incidents(alerts)
    if number is None:
        print_report(events, alerts, incidents)
        return
    for incident in incidents:
        if incident["number"] == number:
            print_incident(incident)
            return
    parser.error(f"there is no incident #{number}")


if __name__ == "__main__":
    main()
