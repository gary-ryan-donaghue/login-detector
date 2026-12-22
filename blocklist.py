"""Keep a list of hostile IP addresses. Only IT can allow one again.

This is a simulation: it saves the list to blocked_ips.csv, but does not change
any firewall and does not check who is typing the commands.

Usage:
  python blocklist.py                                     update and show the list
  python blocklist.py check IP                            is this address blocked?
  python blocklist.py request IP --by NAME --reason TEXT  ask IT to allow it again
  python blocklist.py approve IP --by NAME                IT allows it again
"""

import argparse
import csv
import ipaddress
import os

import detector

BLOCKLIST_FILE = "blocked_ips.csv"
FIELDS = ["ip", "status", "blocked_at", "reason", "last_offence",
          "requested_by", "request_reason", "approved_by", "cleared_until"]

# BLOCKED -> REQUESTED (still blocked) -> ALLOWED (by IT) -> BLOCKED if it attacks again


def read_records(file):
    return {row["ip"]: row for row in csv.DictReader(file)}


def write_records(records, file):
    writer = csv.DictWriter(file, FIELDS)
    writer.writeheader()
    writer.writerows(records.values())


def refresh(records, hostile):
    """Add newly hostile addresses, and block allowed ones that attacked again."""
    for ip, found in hostile.items():
        last_offence = str(found["last_offence"])
        record = records.get(ip)
        if record is None:
            blocked_at = str(found["blocked_at"])
        elif record["status"] == "ALLOWED" and last_offence > record["cleared_until"]:
            blocked_at = last_offence
        else:
            record["last_offence"] = max(record["last_offence"], last_offence)
            continue
        records[ip] = dict.fromkeys(FIELDS, "") | {
            "ip": ip, "status": "BLOCKED", "blocked_at": blocked_at,
            "reason": found["reason"], "last_offence": last_offence}
    return records


def is_blocked(records, ip):
    return ip in records and records[ip]["status"] != "ALLOWED"


def request_access(records, ip, name, reason):
    if not is_blocked(records, ip):
        raise ValueError(f"{ip} is not blocked")
    if not name.strip() or not reason.strip():
        raise ValueError("a request needs a name and a reason")
    records[ip].update(status="REQUESTED", requested_by=name.strip(), request_reason=reason.strip())


def approve_access(records, ip, name):
    """Lift a block. This forgives past attacks only, and does not make the IP trusted."""
    record = records.get(ip)
    if record is None or record["status"] != "REQUESTED":
        raise ValueError(f"there is no open request for {ip}")
    if not name.strip():
        raise ValueError("an approval needs a name")
    if name.strip().lower() == record["requested_by"].lower():
        raise ValueError("you can't approve your own request")
    record.update(status="ALLOWED", approved_by=name.strip(), cleared_until=record["last_offence"])


def load():
    """Return the saved list, updated with the latest login data."""
    records = {}
    if os.path.exists(BLOCKLIST_FILE):
        with open(BLOCKLIST_FILE, newline="", encoding="utf-8") as file:
            records = read_records(file)
    alerts = detector.analyze(detector.load_events(detector.DATA_FILE))
    return refresh(records, detector.hostile_ips(alerts))


def save(records):
    with open(BLOCKLIST_FILE, "w", newline="", encoding="utf-8") as file:
        write_records(records, file)


def ip_argument(text):
    return str(ipaddress.ip_address(text))


def main():
    parser = argparse.ArgumentParser(description="Manage the simulated IP blocklist.")
    commands = parser.add_subparsers(dest="command")
    for name in ("check", "request", "approve"):
        command = commands.add_parser(name)
        command.add_argument("ip", type=ip_argument)
        if name != "check":
            command.add_argument("--by", required=True, help="your name")
        if name == "request":
            command.add_argument("--reason", required=True)
    args = parser.parse_args()

    records = load()
    try:
        if args.command == "request":
            request_access(records, args.ip, args.by, args.reason)
            print(f"Request sent to IT. {args.ip} stays blocked until IT approves it.")
        elif args.command == "approve":
            approve_access(records, args.ip, args.by)
            print(f"{args.ip} is allowed again, but not trusted. Any new attack will block it.")
        elif args.command == "check":
            print(f"{args.ip}: {'REJECTED' if is_blocked(records, args.ip) else 'not blocked (still not trusted)'}")
        else:
            for record in sorted(records.values(), key=lambda record: record["blocked_at"]):
                print(f"{record['status']:<9} {record['ip']:<15} since {record['blocked_at']}  {record['reason']}")
            print(f"Blocked: {sum(is_blocked(records, ip) for ip in records)} of {len(records)}")
    except ValueError as error:
        parser.error(str(error))
    save(records)


if __name__ == "__main__":
    main()
