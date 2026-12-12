from itertools import count
import re
with open("C:/Users/Mihir/OneDrive/Desktop/Cyber Security Projects/python-failed-login-detector/data/sample_auth.log", "r") as file:
    content = file.read()
    #print(content)

    #splitting
    log_strings = content.split()
    #print(log_strings)
    final = re.findall(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*?Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)", content, re.MULTILINE)
    print(final)
    failed_ip={}
    for timestamp, users, ip in final:
        if ip not in failed_ip:
            failed_ip[ip] = {
                "count": 0,
                "users": set(),
                "first_attempt": timestamp,
                "last_attempt": timestamp
                 }
        failed_ip[ip]["count"] += 1
        failed_ip[ip]["users"].add(users)
        failed_ip[ip]["last_attempt"] = timestamp
            

for timestamp, users, ip in final:

    print(f"IP: {ip}, User: {users}, Timestamp: {timestamp}")

THRESHOLD = 5
for ip, info in failed_ip.items():
    if info["count"] >= THRESHOLD:
        print(f"IP: {ip}, Count: {info['count']}, Users: {', '.join(info['users'])}, First Attempt: {info['first_attempt']}, Last Attempt: {info['last_attempt']}")

import csv

# ... after building failed_ip ...

report_path = "failed_login_report.csv"
with open(report_path, "w", newline="") as csvfile:
    writer = csv.writer(csvfile)
    writer.writerow(["ip_address", "failed_attempts", "targeted_users", "first_attempt", "last_attempt"])

    for ip, info in failed_ip.items():
        if info["count"] >= THRESHOLD:
            writer.writerow([
                ip,
                info["count"],
                ", ".join(info["users"]),
                info["first_attempt"],
                info["last_attempt"]
            ])