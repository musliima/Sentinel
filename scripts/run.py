
import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGINE = ROOT / "tools" / "zircolite"
RESULTS = ROOT / "results"


def scan(dataset, rule):
    dataset = Path(dataset).resolve()
    rule = Path(rule).resolve()

    if not dataset.is_file():
        raise FileNotFoundError(f"Dataset not found: {dataset}")

    if not rule.is_file():
        raise FileNotFoundError(f"Rule not found: {rule}")

    RESULTS.mkdir(exist_ok=True)
    output = RESULTS / f"{rule.stem}_alerts.json"

    command = [
        str(ENGINE / "Zircolite.exe"),
        "-e", str(dataset),
        "-r", str(rule),
        "-o", str(output),
        "-P"
    ]

    if dataset.suffix.lower() == ".jsonl":
        command.append("-j")

    subprocess.run(command, cwd=ENGINE, check=True)

    return output


def summarize(output):
    with open(output, encoding="utf-8-sig") as file:
        alerts = json.load(file)

    print("\n--- Sentinel Summary ---")

    total = 0

    for alert in alerts:
        count = alert["count"]
        total += count

        print(f"Rule: {alert['title']}")
        print(f"Severity: {alert['rule_level']}")
        print(f"Matches: {count}\n")

    print(f"Total event matches: {total}")
    print(f"Results: {output}")


def main():
    parser = argparse.ArgumentParser(
        description="Sentinel security log detection"
    )

    parser.add_argument("dataset", help="Path to security logs")
    parser.add_argument("rule", help="Path to Sigma rule")

    args = parser.parse_args()

    try:
        output = scan(args.dataset, args.rule)
        summarize(output)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
