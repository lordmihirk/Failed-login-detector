import csv
from pathlib import Path
import re

DEFAULT_LOG_PATH = Path(__file__).parent / "data" / "sample_auth.log"
DEFAULT_REPORT_PATH = Path(__file__).parent / "failed_login_report.csv"
THRESHOLD = 5

FAILED_LOGIN_PATTERN = re.compile(
    r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*?Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)


def analyze_log(log_path=DEFAULT_LOG_PATH, threshold=THRESHOLD):
    """Parse SSH auth logs and return IPs meeting the failed-login threshold."""
    failed_ip = {}
    total_matches = 0

    with open(log_path, "r", encoding="utf-8", errors="replace") as file:
        for line in file:
            match = FAILED_LOGIN_PATTERN.search(line)
            if not match:
                continue

            timestamp, user, ip = match.groups()
            total_matches += 1

            if ip not in failed_ip:
                failed_ip[ip] = {
                    "count": 0,
                    "users": set(),
                    "first_attempt": timestamp,
                    "last_attempt": timestamp,
                }

            failed_ip[ip]["count"] += 1
            failed_ip[ip]["users"].add(user)
            failed_ip[ip]["last_attempt"] = timestamp

    flagged = [
        {
            "ip": ip,
            "count": info["count"],
            "users": sorted(info["users"]),
            "first_attempt": info["first_attempt"],
            "last_attempt": info["last_attempt"],
        }
        for ip, info in failed_ip.items()
        if info["count"] >= threshold
    ]
    flagged.sort(key=lambda item: item["count"], reverse=True)
    return flagged, total_matches


def export_csv(flagged, report_path=DEFAULT_REPORT_PATH):
    """Write flagged failed-login IP summaries to a CSV triage report."""
    with open(report_path, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["ip_address", "failed_attempts", "targeted_users", "first_attempt", "last_attempt"])

        for item in flagged:
            writer.writerow([
                item["ip"],
                item["count"],
                ", ".join(item["users"]),
                item["first_attempt"],
                item["last_attempt"],
            ])


def main():
    flagged, _ = analyze_log()
    for item in flagged:
        print(
            f"IP: {item['ip']}, Count: {item['count']}, Users: {', '.join(item['users'])}, "
            f"First Attempt: {item['first_attempt']}, Last Attempt: {item['last_attempt']}"
        )
    export_csv(flagged)


if __name__ == "__main__":
    main()
