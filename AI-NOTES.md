# AI notes

## What I asked the agent to do

- Help me build a tool that detects possible password guessing from failed Windows logins (event ID 4625).
- Start with Python and made-up sample data in a CSV file.
- Explain the plan in plain language before writing any code.
- Build it one small step at a time, explaining each part and waiting for me before moving on.
- Not read my real event logs or change anything outside this folder.
- Create this notes file and remind me to update it after each step.

Steps finished so far:

1. Made-up sample data (`sample_logins.csv`)
2. Read the file in Python (`detector.py`)
3. Count failures per account and per IP address
4. Count failures within a 5-minute window
5. Brute-force alert
6. Password-spraying alert
7. Added locations and new test cases to the sample data
8. Multiple-IP alerts (5 IPs in 5 minutes, 2 IPs in 10 seconds)
9. Severity levels
10. Alert on a successful login after an attack
11. Tuned the severity levels, added slow-guessing alerts, alert names and MFA recommendations
12. Showed the number of different IPs in the break-in alert, then tidied the script into functions
13. Added a recommended login response for each account, a number-matching demo (`mfa_demo.py`) and automatic tests (`test_detector.py`)
14. Added a simulated passkey prompt (face, fingerprint or PIN) to the demo, which I asked for
15. Grouped related alerts into incidents, which can be opened by number
16. Repeated attacks now raise separate alerts, incident numbers stay fixed as new events arrive, and `html_report.py` creates a clickable report
17. Added all-day checks for very slow attacks (including a successful login after one) and made the search fast enough for a million events
18. Removed all trust in known IP addresses (Zero Trust)
19. Added a simulated blocklist of hostile IP addresses with IT approval (`blocklist.py`), and required MFA for every login
20. Added `README.md`
21. Added a PowerShell script that exports login events from a lab machine (`Export-LoginEvents.ps1`), with its own tests

Improvements I asked for after step 6:

- Alert when 5 different IP addresses try one account within a set time.
- Alert when 2 different IP addresses try one account within 10 seconds.
- Log the location of each IP address.
- Add a severity meter.
- Terminate the connection if a login succeeds after an attack.

## What I checked

- I tested every part built so far (steps 1 to 7), and they all worked. The changes I suggested were minor improvements to the tool.
- Step 8: I tested the `RAPID_WINDOW` setting, and it worked.
- Step 16: I looked at the HTML report, and it looked good.
- Steps 9 to 19: I checked all the parts and determined that they worked.

## Mistakes or weak suggestions I caught

- The tool did not check for several IP addresses targeting one account. I raised this after step 6.
- The HIGH alerts did not show clearly what kind of activity caused them. I raised this after step 10.
- Someone mistyping their own password 5 times got a CRITICAL alert. The agent pointed out this limit in step 10, and I asked for it to be fixed.
- I said that building in small steps and fixing problems along the way (steps 1 to 11) wasted tokens.
- I questioned whether a PowerShell version was worth having.

## Decisions I made

- Use Python first, with made-up data instead of real logs.
- Work in small steps, with a plan first.
- Keep all changes inside this folder.
- Agreed to the agent's 7-step plan, then to an updated 11-step plan that includes my improvements.
- 5 different IP addresses trying one account within the time window is HIGH severity.
- 2 IP addresses within 10 seconds is MEDIUM, rising to HIGH if the countries differ or a login then succeeds. I first suggested HIGH, then agreed with the agent's suggestion.
- Two local IP addresses should not get the same alert as two IP addresses from different countries.
- Agreed with the agent's suggestion of MEDIUM for brute force and HIGH for spraying.
- Agreed to add a CRITICAL level above HIGH for a successful login after an attack.
- Slow attacks are LOW severity.
- Suggested an extra MFA request after 5 failed attempts from the same IP address.
- Asked for the Python script to be tidied before any PowerShell version.
- HIGH and above should trigger MFA and biometrics, or whatever level the agent suggests.
- Suggested a 2 or 3 digit number prompt linked to the user's other device.
- After step 12, changed how we work: build the tool first, then review how it was made step by step.
- Related alerts should form one incident, named after the most severe alert, with the less severe ones attached. The agent pointed out the clutter, and I chose this design.
- Repeated attacks of the same type must each raise an alert. The agent pointed out the gap, and I asked for the fix.
- Incident numbers must follow the order alerts come in and not change. The agent pointed out that they could change, and I rejected that.
- Asked for an HTML version of the report.
- Very slow attacks and slow searching on big files were too serious to leave as known limits. The agent pointed them out, and I asked for both to be fixed.
- Zero Trust: every IP address is treated as potentially hostile, with no known IP addresses. This replaces the step 11 fix, so 5 typos followed by a successful login is CRITICAL again.
- Save known hostile IP addresses and reject them. Access can only be regained by asking IT.
- Agreed to number-matching MFA as the minimum for every login, and a passkey from MEDIUM up.
- This project is for my resume, to show that I have worked with agentic AI and am comfortable using it.
- Agreed that the tool will recommend ending the session instead of doing it automatically.
