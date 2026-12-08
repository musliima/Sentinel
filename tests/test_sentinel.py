
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"


class TestSentinel(unittest.TestCase):

    def check_detection(self, filename, event_id, expected):
        with (RESULTS / filename).open(
            encoding="utf-8-sig"
        ) as file:
            alerts = json.load(file)

        total = sum(alert["count"] for alert in alerts)
        self.assertEqual(total, expected)

        for alert in alerts:
            self.assertEqual(
                alert["count"], len(alert["matches"])
            )

            for event in alert["matches"]:
                self.assertEqual(int(event["EventID"]), event_id)

    def test_account_creation(self):
        self.check_detection("account_alerts.json", 4720, 1)

    def test_admin_membership(self):
        self.check_detection("admin_alerts.json", 4732, 2)

    def test_failed_logon(self):
        self.check_detection("logon_alerts.json", 4625, 2)

    def test_admin_target(self):
        path = RESULTS / "admin_alerts.json"

        with path.open(encoding="utf-8-sig") as file:
            alerts = json.load(file)

        for alert in alerts:
            for event in alert["matches"]:
                self.assertEqual(
                    event["TargetSid"], "S-1-5-32-544"
                )

    def test_report_exists(self):
        self.assertTrue((RESULTS / "report.csv").is_file())

    def test_dashboard_exists(self):
        self.assertTrue((RESULTS / "dashboard.html").is_file())


if __name__ == "__main__":
    unittest.main()
