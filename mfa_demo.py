"""Simulate the login check an account would face, based on its alerts.

This is a demo. Both "devices" are this terminal, and nothing real is unlocked.
Usage: python mfa_demo.py alice
       python mfa_demo.py alice 203.0.113.50    (also checks the IP blocklist)
"""

import secrets
import sys
import time

import blocklist
import detector

TIME_LIMIT = 60  # seconds
PASSKEY_METHODS = {"1": "Face", "2": "Fingerprint", "3": "PIN"}


def number_match(ask=input, clock=time.monotonic):
    """Show a two-digit number and allow one try at entering it before time runs out."""
    number = str(secrets.randbelow(90) + 10)  # 10 to 99
    print(f"[Login screen] Enter this number on your phone: {number}")
    started = clock()
    answer = ask("[Phone] Number shown on the login screen: ").strip()
    if clock() - started > TIME_LIMIT:
        print("Denied: the request expired.")
        return False
    if answer != number:
        print("Denied: wrong number.")
        return False
    print("Approved.")
    return True


def passkey_prompt(username, ask=input):
    """Simulate a passkey prompt. You choose whether the pretend check succeeds."""
    print(f"[Windows Security] Use your passkey to sign in as {username}")
    for key, method in PASSKEY_METHODS.items():
        print(f"  {key}. {method}")
    method = PASSKEY_METHODS.get(ask("Choose a method (anything else cancels): ").strip())
    if method is None:
        print("Denied: the passkey request was cancelled.")
        return False

    # Never ask for a real PIN or scan here: this only pretends to check one
    print(f"[Device] Checking {method.lower()}... (simulated)")
    if ask("Simulate a match? (y/n): ").strip().lower() != "y":
        print(f"Denied: {method.lower()} not recognised.")
        return False
    print("Approved: the device unlocked the passkey.")
    return True


def challenge(username, level, ask=input):
    """Run the simulated check for this level. Return True if access is allowed."""
    if level in (None, "LOW"):  # Zero Trust: even accounts with no alerts need MFA
        return number_match(ask)
    if level == "CRITICAL":
        print("[Simulated] All sessions ended.")
        print("[Simulated] Password reset.")
    return passkey_prompt(username, ask)


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("Usage: python mfa_demo.py USERNAME [IP]")
    username = sys.argv[1].lower()

    if len(sys.argv) == 3:
        try:
            ip = blocklist.ip_argument(sys.argv[2])
        except ValueError:
            sys.exit(f"{sys.argv[2]} is not an IP address.")
        if blocklist.is_blocked(blocklist.load(), ip):
            print(f"REJECTED: {ip} is a known hostile address.")
            print("Ask IT to allow it again: python blocklist.py request IP --by NAME --reason TEXT")
            return
        print(f"{ip} is not blocked, but it is not trusted either.")

    events = detector.load_events(detector.DATA_FILE)
    if username not in {event["username"] for event in events}:
        sys.exit(f"No events found for {username}.")

    level = detector.account_levels(detector.analyze(events)).get(username)
    print(f"{username}: {level or 'no alerts'}")
    print(f"Recommended: {detector.RESPONSES.get(level, detector.NORMAL_RESPONSE)}\n")
    allowed = challenge(username, level)
    print("\nResult:", "ACCESS ALLOWED" if allowed else "ACCESS BLOCKED", "(simulated)")


if __name__ == "__main__":
    main()
