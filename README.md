# LogSentry: Authentication Log Parser

A beginner cybersecurity internship project that reads sample authentication logs, extracts timestamps, usernames, IP addresses, and login outcomes with a regular expression, and summarizes successful and failed logins.

## Ethical and legal note

Scanning or attacking systems you do not own or have written permission to test is illegal. This project uses only generated sample logs and private example IP addresses. Do not use it to access, scan, or attack systems without authorization.

## Files

- `sample_auth.log` — generated sample login log entries, including a few malformed lines for testing.
- `logsentry.py` — parser and summary script.

## Requirements

Python 3.8+; no third-party packages are needed.

## Run

Place yourself in the project directory and run:

```bash
python logsentry.py
```

Or supply a different log file path (optional command-line argument):

```bash
python logsentry.py path/to/another.log
```

## Log format

```text
2026-11-18 08:00:23 username=alex ip=192.168.1.12 status=FAILED
```

## What it does

1. Reads the file line by line.
2. Prints each raw line as it reads it.
3. Uses named regex groups to capture timestamp, username, IP, and status.
4. Stores valid entries as dictionaries in a list.
5. Counts successes, failures, and malformed lines (malformed lines are skipped safely).

## Example summary

The sample file contains 60 valid entries and 3 malformed lines. The script calculates the success/failure totals from the generated file at runtime.

## Learning outcomes

Python file handling, regular expressions, named capture groups, dictionaries, lists, counting, and basic authentication-log analysis.
