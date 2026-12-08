
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"


def generate_report():
    rows = []

    for path in sorted(RESULTS.glob("*_alerts.json")):
        with path.open(encoding="utf-8-sig") as file:
            alerts = json.load(file)

        for alert in alerts:
            for event in alert["matches"]:
                rows.append({
                    "timestamp": event.get("SystemTime", ""),
                    "rule": alert["title"],
                    "severity": alert["rule_level"],
                    "event_id": event.get("EventID", ""),
                    "computer": event.get("Computer", ""),
                    "account": event.get("TargetUserName", ""),
                    "source": event.get("OriginalLogfile", "")
                })

    output = RESULTS / "report.csv"

    fields = [
        "timestamp", "rule", "severity",
        "event_id", "computer", "account", "source"
    ]

    with output.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Exported {len(rows)} event matches")
    print(f"Report saved to: {output}")


if __name__ == "__main__":
    generate_report()
