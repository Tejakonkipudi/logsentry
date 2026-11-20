#!/usr/bin/env python3
"""LogSentry: parse sample authentication logs and summarize login outcomes."""

import argparse
import re
from pathlib import Path

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[A-Za-z0-9_.-]+) "
    r"ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)


def parse_log_file(path: Path):
    parsed_logs = []
    malformed_count = 0

    with path.open("r", encoding="utf-8") as file:
        for line_number, raw_line in enumerate(file, start=1):
            line = raw_line.strip()
            print(f"Line {line_number}: {line}")
            match = LOG_PATTERN.match(line)
            if not match:
                malformed_count += 1
                print("  [SKIP] Line did not match expected format.")
                continue
            parsed_logs.append(match.groupdict())

    return parsed_logs, malformed_count


def main():
    parser = argparse.ArgumentParser(description="Parse sample authentication logs and summarize outcomes.")
    parser.add_argument(
        "log_file", nargs="?", default="sample_auth.log",
        help="Path to authentication log file (default: sample_auth.log)"
    )
    args = parser.parse_args()
    log_path = Path(args.log_file)


    if not log_path.is_file():
        parser.error(f"Log file not found: {log_path}")

    parsed_logs, malformed_count = parse_log_file(log_path)
    successes = sum(entry["status"] == "SUCCESS" for entry in parsed_logs)
    failures = sum(entry["status"] == "FAILED" for entry in parsed_logs)

    print("\n=== LogSentry Summary ===")
    print(f"Total lines read: {len(parsed_logs) + malformed_count}")
    print(f"Valid entries parsed: {len(parsed_logs)}")
    print(f"Successful logins: {successes}")
    print(f"Failed logins: {failures}")
    print(f"Malformed lines skipped: {malformed_count}")


if __name__ == "__main__":
    main()
