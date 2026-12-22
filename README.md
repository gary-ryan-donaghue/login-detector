# Login Detector

A Python tool that finds possible password guessing in Windows login events, groups related alerts into incidents and recommends a response.

It comes with **made-up sample data** and never changes accounts, firewalls or Windows settings.

![Report listing login incidents from most to least serious, starting with seven likely break-ins](report-screenshot.png)

## How it was built

I built this project by directing an AI coding agent, Claude Code. The agent wrote the code and tests. I set the goals and limits, tested the results and made the design decisions, including:

- **Several IP addresses, one account:** I noticed the first version did not check for this, and asked for it.
- **Severity levels:** I asked for a severity meter, with a separate rule for two IP addresses within 10 seconds.
- **Incidents:** I chose to name each one after its most severe alert, attach the others to it, and keep incident numbers fixed.
- **Zero Trust:** I had the agent remove its "known IP address" logic, so no address is ever trusted.
- **Hostile IP blocklist:** I asked for hostile addresses to be saved and rejected until IT approves them again.

[AI-NOTES.md](AI-NOTES.md) records what I asked for, what I checked, the weaknesses found and the decisions I made.

## What it detects

It reads failed logins (event ID 4625) and successful logins (event ID 4624).

| Alert | Trigger | Severity |
|---|---|---|
| Brute force | 5 failures on one account in 5 minutes | MEDIUM |
| Slow guessing | 5 failures on one account in 1 hour | LOW |
| Very slow guessing | 10 failures on one account in 24 hours | LOW |
| Password spraying | One IP address fails against 5 accounts in 5 minutes | HIGH |
| Slow spraying | One IP address fails against 10 accounts in 24 hours | LOW |
| Many IPs | 5 IP addresses try one account in 5 minutes | HIGH |
| Rapid IPs | 2 IP addresses try one account within 10 seconds | MEDIUM |
| Different countries | As above, but from different countries | HIGH |
| Suspicious login | A login succeeds after rapid attempts from 2 or more IP addresses | HIGH |
| Likely break-in | A login succeeds after a stronger sign of attack | CRITICAL |

The limits are settings at the top of `detector.py`.

## How to run it

You need Python 3.10 or later. There is nothing else to install. Run these from the project folder:

```powershell
python detector.py                       # list all incidents
python detector.py 5                     # open incident 5
python html_report.py                    # create report.html, a clickable report
python blocklist.py                      # update and show the hostile IP list
python mfa_demo.py alice                 # simulate the login check for alice
python mfa_demo.py alice 203.0.113.50    # also check the IP address
python -m unittest                       # run the tests
```

### Using events from a lab machine

`Export-LoginEvents.ps1` exports Windows login events to the same CSV format. **Only run it on a lab machine you are allowed to test.** It only reads the log, and needs PowerShell opened as administrator:

```powershell
powershell -ExecutionPolicy Bypass -File .\Export-LoginEvents.ps1 -LabMachine -Hours 24
python detector.py --file lab_logins.csv
python html_report.py --file lab_logins.csv
```

To use a log saved from Event Viewer instead, replace `-LabMachine -Hours 24` with `-LogFile .\lab.evtx`. The exported file contains real account names and IP addresses, so do not publish it, or a report made from it.

To test the export script with made-up events, run `.\Test-ExportLoginEvents.ps1`.

### Unblocking an IP address

To ask for a blocked IP address to be allowed again, and to approve the request:

```powershell
python blocklist.py request 192.168.1.24 --by Erin --reason "Mistyped my password"
python blocklist.py approve 192.168.1.24 --by Sam
```

## Recommended responses

The tool follows Zero Trust: no IP address is trusted, and every login needs MFA.

| Level | Response |
|---|---|
| No alerts | MFA with number matching |
| LOW | MFA with number matching, and monitor the account |
| MEDIUM | Passkey or Windows Hello at the next login |
| HIGH | Passkey or Windows Hello right now |
| CRITICAL | End all sessions, reset the password, then passkey or Windows Hello |

Hostile IP addresses go on a blocklist. Lifting a block needs a request and an approval from someone else, and a new attack blocks the address again.

## Files

| File | Purpose |
|---|---|
| `detector.py` | Finds attacks, groups incidents and prints the report |
| `html_report.py` | Creates the clickable web report |
| `blocklist.py` | Manages the simulated IP blocklist |
| `mfa_demo.py` | Simulates number matching and passkey prompts |
| `test_detector.py` | Automatic tests for the Python code |
| `Export-LoginEvents.ps1` | Exports login events from a lab machine |
| `Test-ExportLoginEvents.ps1` | Tests the export script with made-up events |
| `sample_logins.csv` | Made-up login events |
| `AI-NOTES.md` | How AI was used in this project |

`report.html` and `blocked_ips.csv` are created by the tool.

## Limits

- It analyses a saved CSV file, not live logins.
- MFA, blocking and ending sessions are only recommended or simulated. The blocklist does not check who is typing the commands.
- Countries in the sample data are made up. Real login events do not include a location, so the "different countries" rule does not work on exported events.
- The blocklist and MFA demo only use the sample data.
- The export script has only been tested with made-up events so far.
- An alert means "worth investigating". Someone who mistypes their password 5 times and then logs in is flagged as a likely break-in.
- Attackers who stay under every limit are missed.
- Blocking an IP address shared by many people, such as an office, would block all of them.
- The rules have not been tested on real network data.
