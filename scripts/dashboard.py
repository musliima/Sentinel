import csv
from collections import Counter
from pathlib import Path
from html import escape

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"

with (RESULTS / "report.csv").open(
    encoding="utf-8-sig"
) as file:
    alerts = list(csv.DictReader(file))

severity = Counter(
    alert["severity"].lower() for alert in alerts
)

rules = Counter(alert["rule"] for alert in alerts)

computers = {
    alert["computer"]
    for alert in alerts
    if alert["computer"]
}

severity_colors = {
    "informational": "#64748b",
    "low": "#0ea5e9",
    "medium": "#eab308",
    "high": "#f97316",
    "critical": "#ef4444"
}

severity_bars = ""

for level in severity_colors:
    count = severity.get(level, 0)

    if count == 0:
        continue

    percentage = count / len(alerts) * 100
    color = severity_colors[level]

    severity_bars += f"""
    <div class="severity-item">
        <p style="color: {color}">
            {level.upper()}: {count}
        </p>
        <div class="bar" style="
            width: {percentage}%;
            background: {color};
        "></div>
    </div>
    """

rule_rows = ""

for rule, count in rules.most_common():
    rule_rows += f"""
    <tr>
        <td>{escape(rule)}</td>
        <td>{count}</td>
    </tr>
    """

event_rows = ""

for alert in alerts:
    level = alert["severity"].lower()
    color = severity_colors.get(level, "#64748b")

    event_rows += f"""
    <tr>
        <td>{escape(alert["timestamp"])}</td>
        <td>{escape(alert["rule"])}</td>
        <td style="color: {color}">
            {escape(level.upper())}
        </td>
        <td>{escape(alert["event_id"])}</td>
        <td>{escape(alert["computer"])}</td>
    </tr>
    """

html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Sentinel Dashboard</title>

    <style>
        body {{
            background: #0d1420;
            color: #e2e8f0;
            font-family: Arial, sans-serif;
            padding: 30px;
        }}

        h1 {{
            color: #38bdf8;
            font-size: 36px;
        }}

        h2 {{
            margin-top: 30px;
        }}

        .cards {{
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 20px;
        }}

        .card {{
            background: #1e293b;
            padding: 25px;
            border-radius: 10px;
        }}

        .number {{
            color: #38bdf8;
            font-size: 40px;
            margin-top: 35px;
            margin-bottom: 35px;
        }}

        .severity-item {{
            margin-bottom: 20px;
        }}

        .bar {{
            height: 24px;
            border-radius: 5px;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            background: #1e293b;
            font-size: 14px;
        }}

        th, td {{
            padding: 14px;
            text-align: left;
            border-bottom: 1px solid #334155;
        }}

        th {{
            background: #162033;
            color: #38bdf8;
        }}

        tr:hover {{
            background: #293548;
        }}

        footer {{
            margin-top: 30px;
            color: #64748b;
            font-size: 13px;
        }}
    </style>
</head>

<body>

    <h1>SENTINEL</h1>

    <p>Security Detection Dashboard | Offline Log Analysis</p>

    <div class="cards">

        <div class="card">
            Event Matches
            <div class="number">{len(alerts)}</div>
        </div>

        <div class="card">
            Matched Rule Titles
            <div class="number">{len(rules)}</div>
        </div>

        <div class="card">
            Computers
            <div class="number">{len(computers)}</div>
        </div>

    </div>

    <h2>Severity Distribution</h2>

    {severity_bars}

    <h2>Detection Rules</h2>

    <table>
        <tr>
            <th>Detection Rule</th>
            <th>Matches</th>
        </tr>
        {rule_rows}
    </table>

    <h2>Detected Events</h2>

    <table>
        <tr>
            <th>Timestamp</th>
            <th>Detection Rule</th>
            <th>Severity</th>
            <th>Event ID</th>
            <th>Computer</th>
        </tr>
        {event_rows}
    </table>

    <footer>
        Sentinel | Security Detection Pipeline
    </footer>

</body>
</html>
"""

output = RESULTS / "dashboard.html"
output.write_text(html, encoding="utf-8")

print(f"Dashboard generated: {output}")