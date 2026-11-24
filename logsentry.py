import argparse
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# ==============================
# Detection Configuration
# ==============================
FAILURE_THRESHOLD = 5
WINDOW_MINUTES = 2
SPRAY_USERNAME_THRESHOLD = 5

# Timestamp format used in the log
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# ==============================
# Log Regex
# ==============================
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+\|\s+"
    r"user=(?P<username>[a-zA-Z0-9_-]+)\s+\|\s+"
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\|\s+"
    r"status=(?P<status>SUCCESS|FAILED)$"
)


def parse_log_file(file_path):
    parsed_entries = []
    total_lines = 0
    malformed_count = 0

    try:
        with open(file_path, "r", encoding="utf-8") as log_file:
            for line_number, raw_line in enumerate(log_file, start=1):
                line = raw_line.strip()

                if not line:
                    continue

                total_lines += 1
                match = LOG_PATTERN.match(line)

                if match:
                    entry = match.groupdict()

                    # Convert timestamp string into datetime object
                    entry["datetime"] = datetime.strptime(
                        entry["timestamp"], TIME_FORMAT
                    )

                    parsed_entries.append(entry)

                    print(
                        f"[Line {line_number:02d}] Parsed -> "
                        f"Time: {entry['timestamp']} | "
                        f"User: {entry['username']:<10} | "
                        f"IP: {entry['ip']:<15} | "
                        f"Status: {entry['status']}"
                    )
                else:
                    malformed_count += 1
                    print(
                        f"[Line {line_number:02d}] WARNING: "
                        f"Malformed line skipped -> {line}"
                    )

    except FileNotFoundError:
        print(f"Error: File '{file_path}' was not found.")
        sys.exit(1)

    return parsed_entries, total_lines, malformed_count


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
    print(f"  - Successful Logins     : {success_count}")
    print(f"  - Failed Logins        : {failed_count}")
    print(f"Malformed Lines Skipped   : {malformed_count}")
    print("=" * 50)


# ==============================
# Failed Login Counting
# ==============================
def count_failures(parsed_entries):
    failed_entries = [
        entry for entry in parsed_entries
        if entry["status"] == "FAILED"
    ]

    ip_counts = Counter(entry["ip"] for entry in failed_entries)
    user_counts = Counter(entry["username"] for entry in failed_entries)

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
    """
    Detect threshold failures within a sliding time window.

    group_key can be 'ip' or 'username'.
    """
    failures = defaultdict(list)

    for entry in parsed_entries:
        if entry["status"] == "FAILED":
            failures[entry[group_key]].append(entry["datetime"])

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
                    "end": current_time,
                })
                break

    return alerts


def detect_brute_force(parsed_entries, threshold, window_minutes):
    alerts = find_window_alerts(
        parsed_entries,
        "ip",
        threshold,
        window_minutes
    )

    print("\n===== BRUTE-FORCE DETECTION =====")

    if not alerts:
        print("No brute-force patterns detected.")
    else:
        for alert in alerts:
            print(
                f"[ALERT] IP {alert['identifier']} had "
                f"{alert['count']} failed attempts between "
                f"{alert['start']} and {alert['end']}"
            )

    return alerts


def detect_user_failures(parsed_entries, threshold, window_minutes):
    alerts = find_window_alerts(
        parsed_entries,
        "username",
        threshold,
        window_minutes
    )

    print("\n===== USER FAILURE DETECTION =====")

    if not alerts:
        print("No user failure patterns detected.")
    else:
        for alert in alerts:
            print(
                f"[ALERT] Username {alert['identifier']} had "
                f"{alert['count']} failed attempts between "
                f"{alert['start']} and {alert['end']}"
            )

    return alerts


# ==============================
# Password Spraying Detection
# ==============================
def detect_password_spraying(parsed_entries, username_threshold):
    ip_users = defaultdict(set)

    for entry in parsed_entries:
        if entry["status"] == "FAILED":
            ip_users[entry["ip"]].add(entry["username"])

    alerts = []

    print("\n===== PASSWORD SPRAY DETECTION =====")

    for ip, usernames in ip_users.items():
        if len(usernames) >= username_threshold:
            alerts.append({
                "ip": ip,
                "username_count": len(usernames),
                "usernames": sorted(usernames),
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
# Main Program
# ==============================
def main():
    parser = argparse.ArgumentParser(
        description="LogSentry: Authentication Log Analyzer"
    )

    # Supports positional filename OR legacy -f/--file option
    parser.add_argument(
        "logfile",
        nargs="?",
        help="Log file path (optional positional argument)"
    )

    parser.add_argument(
        "-f",
        "--file",
        dest="file_option",
        help="Log file path using -f/--file"
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=FAILURE_THRESHOLD,
        help=f"Failure threshold (default: {FAILURE_THRESHOLD})"
    )

    parser.add_argument(
        "--window",
        type=int,
        default=WINDOW_MINUTES,
        help=f"Window in minutes (default: {WINDOW_MINUTES})"
    )

    parser.add_argument(
        "--spray-threshold",
        type=int,
        default=SPRAY_USERNAME_THRESHOLD,
        help=f"Unique username threshold (default: {SPRAY_USERNAME_THRESHOLD})"
    )

    args = parser.parse_args()

    # File selection precedence: -f first, then positional, then default
    file_path = (
        args.file_option
        or args.logfile
        or "sample_auth.log"
    )

    if args.threshold < 1 or args.window < 1 or args.spray_threshold < 1:
        parser.error("Threshold and window settings must be at least 1.")

    print(f"Reading log file: {file_path}")
    print(f"Detection threshold: {args.threshold}")
    print(f"Detection window: {args.window} minute(s)")
    print(f"Password spray threshold: {args.spray_threshold}")

    parsed_entries, total_lines, malformed_count = parse_log_file(
        file_path
    )

    print_summary(
        parsed_entries,
        total_lines,
        malformed_count
    )

    count_failures(parsed_entries)

    detect_brute_force(
        parsed_entries,
        args.threshold,
        args.window
    )

    detect_user_failures(
        parsed_entries,
        args.threshold,
        args.window
    )

    detect_password_spraying(
        parsed_entries,
        args.spray_threshold
    )


if __name__ == "__main__":
    main()
