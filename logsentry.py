
import argparse
import re
import sys
import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
import ipaddress

# ==============================
# Detection Configuration
# ==============================
FAILURE_THRESHOLD = 5
WINDOW_MINUTES = 2
SPRAY_USERNAME_THRESHOLD = 5

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# ==============================
# Standard Log Pattern
# ==============================
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+\|\s+"
    r"user=(?P<username>[a-zA-Z0-9_-]+)\s+\|\s+"
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\|\s+"
    r"status=(?P<status>SUCCESS|FAILED)$"
)

# ==============================
# Linux auth.log Pattern
# ==============================
LINUX_LOG_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+"
    r"(?P<event>Failed|Accepted) password for "
    r"(?:(?:invalid user)\s+)?"
    r"(?P<username>\S+)\s+from\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"port\s+\d+\s+ssh2$"
)


# ==============================
# Validate IP Address
# ==============================
def valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


# ==============================
# Parse Log File
# ==============================
def parse_log_file(file_path, log_format="standard"):
    parsed_entries = []
    total_lines = 0
    malformed_count = 0

    try:
        with open(file_path, "r", encoding="utf-8-sig") as log_file:

            for line_number, raw_line in enumerate(log_file, start=1):
                line = raw_line.strip()

                if not line:
                    continue

                total_lines += 1

                if log_format == "linux":
                    match = LINUX_LOG_PATTERN.match(line)

                    if not match:
                        malformed_count += 1
                        print(
                            f"[Line {line_number}] WARNING: "
                            "Malformed Linux log skipped"
                        )
                        continue

                    data = match.groupdict()

                    timestamp = (
                        f"{datetime.now().year} "
                        f"{data['month']} {data['day']} "
                        f"{data['time']}"
                    )

                    try:
                        log_datetime = datetime.strptime(
                            timestamp, "%Y %b %d %H:%M:%S"
                        )
                    except ValueError:
                        malformed_count += 1
                        print(
                            f"[Line {line_number}] Invalid date skipped"
                        )
                        continue

                    entry = {
                        "timestamp": timestamp,
                        "datetime": log_datetime,
                        "username": data["username"],
                        "ip": data["ip"],
                        "status": (
                            "FAILED"
                            if data["event"] == "Failed"
                            else "SUCCESS"
                        )
                    }

                else:
                    match = LOG_PATTERN.match(line)

                    if not match:
                        malformed_count += 1
                        print(
                            f"[Line {line_number}] WARNING: "
                            "Malformed standard log skipped"
                        )
                        continue

                    entry = match.groupdict()

                    try:
                        entry["datetime"] = datetime.strptime(
                            entry["timestamp"], TIME_FORMAT
                        )
                    except ValueError:
                        malformed_count += 1
                        print(
                            f"[Line {line_number}] Invalid date skipped"
                        )
                        continue

                if not valid_ip(entry["ip"]):
                    malformed_count += 1
                    print(
                        f"[Line {line_number}] Invalid IP address skipped"
                    )
                    continue

                parsed_entries.append(entry)

                print(
                    f"[Line {line_number:02d}] Parsed -> "
                    f"User: {entry['username']:<10} | "
                    f"IP: {entry['ip']:<15} | "
                    f"Status: {entry['status']}"
                )

    except FileNotFoundError:
        print(f"Error: File '{file_path}' was not found.")
        sys.exit(1)

    except PermissionError:
        print(f"Error: Permission denied reading '{file_path}'.")
        sys.exit(1)

    except UnicodeDecodeError:
        print(f"Error: File '{file_path}' contains invalid text encoding.")
        sys.exit(1)

    except OSError as error:
        print(f"Error reading file: {error}")
        sys.exit(1)

    return parsed_entries, total_lines, malformed_count


# ==============================
# Parsing Summary
# ==============================
def print_summary(parsed_entries, total_lines, malformed_count):

    success_count = sum(
        1 for entry in parsed_entries
        if entry["status"] == "SUCCESS"
    )

    failed_count = sum(
        1 for entry in parsed_entries
        if entry["status"] == "FAILED"
    )

    print("\n" + "=" * 50)
    print("         LOGSENTRY PARSING SUMMARY")
    print("=" * 50)
    print(f"Total Non-Empty Lines Read : {total_lines}")
    print(f"Valid Parsed Lines         : {len(parsed_entries)}")
    print(f"Successful Logins          : {success_count}")
    print(f"Failed Logins              : {failed_count}")
    print(f"Malformed Lines Skipped    : {malformed_count}")
    print("=" * 50)


# ==============================
# Failed Login Counting
# ==============================
def count_failures(parsed_entries):

    failed_entries = [
        entry for entry in parsed_entries
        if entry["status"] == "FAILED"
    ]

    ip_counts = Counter(
        entry["ip"] for entry in failed_entries
    )

    user_counts = Counter(
        entry["username"] for entry in failed_entries
    )

    print("\n===== TOP FAILED LOGIN IPs =====")

    for ip, count in ip_counts.most_common(5):
        print(f"{ip:<18} {count} failures")

    print("\n===== TOP FAILED LOGIN USERS =====")

    for username, count in user_counts.most_common(5):
        print(f"{username:<18} {count} failures")

    return ip_counts, user_counts


# ==============================
# Sliding Window Detection
# ==============================
def find_window_alerts(
    parsed_entries,
    group_key,
    threshold,
    window_minutes
):

    failures = defaultdict(list)

    for entry in parsed_entries:
        if entry["status"] == "FAILED":
            failures[entry[group_key]].append(
                entry["datetime"]
            )

    window = timedelta(minutes=window_minutes)
    alerts = []

    for identifier, timestamps in failures.items():

        timestamps.sort()
        left = 0

        for right, current_time in enumerate(timestamps):

            while current_time - timestamps[left] > window:
                left += 1

            count_in_window = right - left + 1

            if count_in_window >= threshold:

                alerts.append({
                    "identifier": identifier,
                    "count": count_in_window,
                    "start": timestamps[left],
                    "end": current_time
                })

                break

    return alerts


# ==============================
# Brute Force Detection
# ==============================
def detect_brute_force(
    parsed_entries,
    threshold,
    window_minutes
):

    alerts = find_window_alerts(
        parsed_entries,
        "ip",
        threshold,
        window_minutes
    )

    print("\n===== BRUTE-FORCE DETECTION =====")

    for alert in alerts:
        print(
            f"[ALERT] IP {alert['identifier']} had "
            f"{alert['count']} failed attempts between "
            f"{alert['start']} and {alert['end']}"
        )

    if not alerts:
        print("No brute-force patterns detected.")

    return alerts


# ==============================
# User Failure Detection
# ==============================
def detect_user_failures(
    parsed_entries,
    threshold,
    window_minutes
):

    alerts = find_window_alerts(
        parsed_entries,
        "username",
        threshold,
        window_minutes
    )

    print("\n===== USER FAILURE DETECTION =====")

    for alert in alerts:
        print(
            f"[ALERT] Username {alert['identifier']} had "
            f"{alert['count']} failed attempts between "
            f"{alert['start']} and {alert['end']}"
        )

    if not alerts:
        print("No user failure patterns detected.")

    return alerts


# ==============================
# Password Spraying Detection
# ==============================
def detect_password_spraying(
    parsed_entries,
    username_threshold
):

    ip_users = defaultdict(set)

    for entry in parsed_entries:
        if entry["status"] == "FAILED":
            ip_users[entry["ip"]].add(
                entry["username"]
            )

    alerts = []

    print("\n===== PASSWORD SPRAY DETECTION =====")

    for ip, usernames in ip_users.items():

        if len(usernames) >= username_threshold:

            alerts.append({
                "ip": ip,
                "username_count": len(usernames),
                "usernames": sorted(usernames)
            })

            print(
                f"[ALERT] IP {ip} failed against "
                f"{len(usernames)} different usernames: "
                f"{', '.join(sorted(usernames))}"
            )

    if not alerts:
        print("No password-spraying patterns detected.")

    return alerts


# ==============================
# Prepare Alert Reports
# ==============================
def prepare_alert_reports(
    brute_alerts,
    user_alerts,
    spray_alerts
):

    reports = []

    for alert in brute_alerts:
        reports.append({
            "time": alert["end"].strftime("%Y-%m-%d %H:%M:%S"),
            "ip": alert["identifier"],
            "user": "Multiple/Unknown",
            "count": alert["count"],
            "rule_name": "Brute Force Detection"
        })

    for alert in user_alerts:
        reports.append({
            "time": alert["end"].strftime("%Y-%m-%d %H:%M:%S"),
            "ip": "Multiple/Unknown",
            "user": alert["identifier"],
            "count": alert["count"],
            "rule_name": "User Failure Detection"
        })

    for alert in spray_alerts:
        reports.append({
            "time": "N/A",
            "ip": alert["ip"],
            "user": ", ".join(alert["usernames"]),
            "count": alert["username_count"],
            "rule_name": "Password Spraying Detection"
        })

    return reports


# ==============================
# CSV Export
# ==============================
def export_csv(alerts, file_path):

    fields = [
        "time",
        "ip",
        "user",
        "count",
        "rule_name"
    ]

    try:
        with open(
            file_path,
            "w",
            newline="",
            encoding="utf-8"
        ) as csv_file:

            writer = csv.DictWriter(
                csv_file,
                fieldnames=fields
            )

            writer.writeheader()
            writer.writerows(alerts)

        print(f"\nCSV report saved: {file_path}")

    except (OSError, csv.Error) as error:
        print(f"Error exporting CSV: {error}")


# ==============================
# JSON Export
# ==============================
def export_json(alerts, file_path):

    try:
        with open(
            file_path,
            "w",
            encoding="utf-8"
        ) as json_file:

            json.dump(
                alerts,
                json_file,
                indent=4
            )

        print(f"JSON report saved: {file_path}")

    except (OSError, TypeError, ValueError) as error:
        print(f"Error exporting JSON: {error}")


# ==============================
# Terminal Alert Summary
# ==============================
def print_alert_report(alerts):

    print("\n" + "=" * 100)
    print("                       LOGSENTRY SECURITY ALERT REPORT")
    print("=" * 100)

    if not alerts:
        print("No security alerts detected.")
        return

    print(
        f"{'TIME':<20} "
        f"{'IP ADDRESS':<18} "
        f"{'USER':<25} "
        f"{'COUNT':<8} "
        f"{'RULE NAME'}"
    )

    print("-" * 100)

    for alert in alerts:
        print(
            f"{alert['time']:<20} "
            f"{alert['ip']:<18} "
            f"{alert['user'][:24]:<25} "
            f"{alert['count']:<8} "
            f"{alert['rule_name']}"
        )

    print("=" * 100)
    print(f"Total Security Alerts: {len(alerts)}")


# ==============================
# Main Program
# ==============================
def main():

    parser = argparse.ArgumentParser(
        description="LogSentry: Authentication Log Analyzer"
    )

    parser.add_argument(
        "logfile",
        nargs="?",
        help="Log file path"
    )

    parser.add_argument(
        "-f",
        "--file",
        dest="file_option",
        help="Log file path using -f/--file"
    )

    parser.add_argument(
        "--format",
        choices=["standard", "linux"],
        default="standard",
        help="Log format: standard or linux"
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=FAILURE_THRESHOLD
    )

    parser.add_argument(
        "--window",
        type=int,
        default=WINDOW_MINUTES
    )

    parser.add_argument(
        "--spray-threshold",
        type=int,
        default=SPRAY_USERNAME_THRESHOLD
    )

    parser.add_argument(
        "--csv",
        default="alerts.csv",
        help="CSV alert report filename"
    )

    parser.add_argument(
        "--json",
        default="alerts.json",
        help="JSON alert report filename"
    )

    args = parser.parse_args()

    file_path = (
        args.file_option
        or args.logfile
        or "sample_auth.log"
    )

    if (
        args.threshold < 1
        or args.window < 1
        or args.spray_threshold < 1
    ):
        parser.error(
            "Threshold and window settings must be at least 1."
        )

    print(f"\nReading log file: {file_path}")
    print(f"Log format: {args.format}")
    print(f"Detection threshold: {args.threshold}")
    print(f"Detection window: {args.window} minutes")
    print(f"Password spray threshold: {args.spray_threshold}")

    parsed_entries, total_lines, malformed_count = parse_log_file(
        file_path,
        args.format
    )

    print_summary(
        parsed_entries,
        total_lines,
        malformed_count
    )

    count_failures(parsed_entries)

    brute_alerts = detect_brute_force(
        parsed_entries,
        args.threshold,
        args.window
    )

    user_alerts = detect_user_failures(
        parsed_entries,
        args.threshold,
        args.window
    )

    spray_alerts = detect_password_spraying(
        parsed_entries,
        args.spray_threshold
    )

    reports = prepare_alert_reports(
        brute_alerts,
        user_alerts,
        spray_alerts
    )

    print_alert_report(reports)

    export_csv(reports, args.csv)
    export_json(reports, args.json)


if __name__ == "__main__":
    main()
