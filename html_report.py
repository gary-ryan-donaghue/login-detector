"""Save the report as a web page with incidents you can click to open.

Usage: python html_report.py    (creates or replaces report.html)
"""

import argparse
from html import escape

import detector

OUTPUT_FILE = "report.html"

STYLE = """
:root { color-scheme: light dark; --bg: #f6f7f9; --card: #fff; --text: #1c2430; --muted: #5a6575; --line: #d9dee6;
  --LOW: #2f6f4f; --MEDIUM: #8a5a00; --HIGH: #b23c0a; --CRITICAL: #a3123a; }
@media (prefers-color-scheme: dark) { :root { --bg: #12161c; --card: #1b212a; --text: #e6eaf0; --muted: #9ba7b8;
  --line: #323b48; --LOW: #2f7d57; --MEDIUM: #946300; --HIGH: #b8430f; --CRITICAL: #b81c49; } }
body { margin: 0 auto; max-width: 900px; padding: 24px 16px; background: var(--bg); color: var(--text);
  font: 16px/1.5 "Segoe UI", system-ui, sans-serif; }
h1 { margin: 0; font-size: 1.6rem; }
h2 { margin: 32px 0 12px; font-size: 1.15rem; }
.muted { color: var(--muted); }
details, .response { background: var(--card); border: 1px solid var(--line); border-radius: 8px; margin: 8px 0; }
summary { cursor: pointer; padding: 12px 16px; overflow-wrap: anywhere; }
.body, .response { padding: 12px 16px; overflow-wrap: anywhere; }
.body { border-top: 1px solid var(--line); }
.related { border-left: 3px solid var(--line); margin: 12px 0; padding-left: 12px; }
.badge { display: inline-block; border-radius: 4px; padding: 1px 8px; color: #fff; font-size: .8rem; font-weight: 600; }
.LOW { background: var(--LOW); } .MEDIUM { background: var(--MEDIUM); }
.HIGH { background: var(--HIGH); } .CRITICAL { background: var(--CRITICAL); }
ul { margin: 6px 0; padding-left: 20px; }
"""

# Usernames in failed logins are typed by whoever is attacking, so they could
# contain HTML or scripts. Everything from the data must go through escape().


def alert_line(alert):
    severity = alert["severity"]
    return (f'<span class="badge {severity}">{severity}</span> '
            f'<strong>{escape(alert["kind"])}</strong>: {escape(alert["message"])}')


def bullet_list(items):
    return "<ul>" + "".join(f"<li>{escape(item)}</li>" for item in items) + "</ul>" if items else ""


def incident_html(incident):
    main_alert, *related = incident["alerts"]
    extra = f' <span class="muted">(+{len(related)} related)</span>' if related else ""
    parts = [
        f'<details><summary>#{incident["number"]} {alert_line(main_alert)}{extra}</summary><div class="body">',
        f'<div class="muted">From {incident["start"]} to {incident["end"]}</div>',
        bullet_list(main_alert["details"]),
    ]
    if related:
        parts.append("<strong>Related alerts</strong>")
        for alert in related:
            parts.append(f'<div class="related">{alert_line(alert)}{bullet_list(alert["details"])}</div>')
    parts.append("<strong>Recommended response</strong>")
    levels = detector.account_levels(incident["alerts"])
    parts.append(bullet_list(
        f"{name} ({level}): {detector.RESPONSES[level]}" for name, level in sorted(levels.items())))
    parts.append("</div></details>")
    return "\n".join(parts)


def build_page(events, alerts, incidents, source=detector.DATA_FILE):
    levels = detector.account_levels(alerts)
    responses = []
    for level in reversed(detector.LEVELS):
        names = sorted(name for name in levels if levels[name] == level)
        if names:
            responses.append(
                f'<div class="response"><span class="badge {level}">{level}</span> '
                f'<strong>{escape(", ".join(names))}</strong><br>{escape(detector.RESPONSES[level])}</div>')

    responses.append(
        f'<div class="response"><strong>Everyone else</strong><br>{escape(detector.NORMAL_RESPONSE)}</div>')

    hostile = detector.hostile_ips(alerts)
    hostile_list = bullet_list(
        f"{ip}: blocked {found['blocked_at']} ({found['reason']})"
        for ip, found in sorted(hostile.items(), key=lambda item: item[1]["blocked_at"]))
    cards = [incident_html(incident) for incident in detector.by_severity(incidents)]
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Login incident report</title>
<style>{STYLE}</style>
</head>
<body>
<h1>Login incident report</h1>
<p class="muted">{len(events)} login events, {len(alerts)} alerts, {len(incidents)} incidents. Source: {escape(source)}</p>
<h2>Incidents</h2>
<p class="muted">Most serious first. Numbers follow the order of detection. Select an incident to open it.</p>
{"".join(cards) or "<p>No incidents found.</p>"}
<h2>Recommended response by account</h2>
{"".join(responses)}
<h2>Hostile IP addresses</h2>
<p class="muted">{escape(detector.blocking_summary(events, hostile))} Only IT can allow one again.</p>
<details class="ips"><summary>{len(hostile)} addresses to block</summary><div class="body">{hostile_list}</div></details>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description="Create report.html.")
    parser.add_argument("--file", default=detector.DATA_FILE, help="CSV file to read (default: %(default)s)")
    filename = parser.parse_args().file

    events = detector.load_events(filename)
    alerts = detector.analyze(events)
    page = build_page(events, alerts, detector.group_incidents(alerts), filename)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        file.write(page)
    print(f"Saved {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
