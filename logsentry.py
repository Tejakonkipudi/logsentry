import argparse
import re
import sys

# Regular expression using named capture groups to extract fields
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
                    continue  # Skip empty lines cleanly

                total_lines += 1
                match = LOG_PATTERN.match(line)

                if match:
                    # Extract named groups into a dictionary and append to list
                    entry = match.groupdict()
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
                    print(f"[Line {line_number:02d}] WARNING: Malformed line skipped -> {line}")

    except FileNotFoundError:
        print(f"Error: The file '{file_path}' was not found.")
        sys.exit(1)

    return parsed_entries, total_lines, malformed_count


def print_summary(parsed_entries, total_lines, malformed_count):
    success_count = sum(1 for entry in parsed_entries if entry["status"] == "SUCCESS")
    failed_count = sum(1 for entry in parsed_entries if entry["status"] == "FAILED")

    print("\n" + "=" * 50)
    print("           LOGSENTRY PARSING SUMMARY")
    print("=" * 50)
    print(f"Total Non-Empty Lines Read : {total_lines}")
    print(f"Valid Parsed Lines         : {len(parsed_entries)}")
    print(f"  - Successful Logins      : {success_count}")
    print(f"  - Failed Logins          : {failed_count}")
    print(f"Malformed Lines Skipped    : {malformed_count}")
    print("=" * 50)


def main():
    parser = argparse.ArgumentParser(
        description="LogSentry: Parse authentication log files for security analysis."
    )
    parser.add_argument(
        "-f",
        "--file",
        default="sample_auth.log",
        help="Path to the authentication log file (default: sample_auth.log)",
    )
    args = parser.parse_args()

    print(f"Reading log file: {args.file}\n")
    parsed_entries, total_lines, malformed_count = parse_log_file(args.file)
    print_summary(parsed_entries, total_lines, malformed_count)


if __name__ == "__main__":
    main()