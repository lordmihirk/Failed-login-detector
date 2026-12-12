import csv
from pathlib import Path
import tempfile
import tkinter as tk
import unittest

from detector import DEFAULT_LOG_PATH, analyze_log, export_csv
from ui import FailedLoginApp


class TestFailedLoginDetector(unittest.TestCase):
    def test_analyze_log_default_threshold(self):
        flagged, total_matches = analyze_log(DEFAULT_LOG_PATH, threshold=5)
        self.assertEqual(total_matches, 25)
        self.assertEqual(len(flagged), 3)

        by_ip = {item["ip"]: item for item in flagged}
        self.assertEqual(by_ip["185.220.101.42"]["count"], 8)
        self.assertEqual(
            by_ip["185.220.101.42"]["users"],
            ["admin", "deploy", "git", "oracle", "postgres", "root", "test"],
        )
        self.assertEqual(by_ip["45.155.205.91"]["count"], 6)
        self.assertEqual(by_ip["103.145.13.78"]["count"], 6)
        self.assertNotIn("192.168.1.25", by_ip)
        self.assertNotIn("91.199.212.52", by_ip)

    def test_analyze_log_lower_threshold(self):
        flagged, _ = analyze_log(DEFAULT_LOG_PATH, threshold=3)
        ips = {item["ip"] for item in flagged}
        self.assertIn("91.199.212.52", ips)
        self.assertNotIn("192.168.1.25", ips)

    def test_export_csv(self):
        flagged, _ = analyze_log(DEFAULT_LOG_PATH, threshold=5)
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "report.csv"
            export_csv(flagged, out_path)

            with open(out_path, "r", newline="", encoding="utf-8") as f:
                rows = list(csv.reader(f))

        self.assertEqual(
            rows[0],
            ["ip_address", "failed_attempts", "targeted_users", "first_attempt", "last_attempt"],
        )
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[1][0], "185.220.101.42")
        self.assertEqual(rows[1][1], "8")

    def test_ui_loads_and_scans(self):
        root = tk.Tk()
        root.withdraw()
        try:
            app = FailedLoginApp(root)
            root.update()

            rows = [app.tree.item(item_id, "values") for item_id in app.tree.get_children()]
            self.assertEqual(len(rows), 3)
            self.assertEqual(rows[0][0], "185.220.101.42")
            self.assertIn("Flagged 3 IP(s) >= 5", app.status_var.get())

            app.threshold_var.set("3")
            app.scan_log()
            root.update()
            self.assertEqual(len(app.tree.get_children()), 4)
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
