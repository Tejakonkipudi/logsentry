# LogSentry – Authentication Log Analyzer & Brute-Force Detector

A Python-based cybersecurity project that analyzes authentication logs, detects repeated failed login attempts, identifies brute-force attacks and password spraying, and generates security alerts.

**Project:** Cybersecurity Virtual Internship – SkillMe  
**Language:** Python  
**Testing:** Pytest  
**Repository:** [GitHub – LogSentry](https://github.com/Tejakonkipudi/logsentry)

## Project Overview

LogSentry is a lightweight defensive security tool designed to analyze authentication logs and identify suspicious login activity.

It parses log entries, extracts usernames and IP addresses, counts successful and failed login attempts, and detects suspicious patterns using configurable thresholds and time windows.

## Features

### Week 1 – Authentication Log Parsing
- Parses authentication logs line by line.
- Extracts timestamps, usernames, IP addresses, and login statuses.
- Uses Python regular expressions.
- Handles malformed log entries without crashing.
- Generates login activity summaries.

### Week 2 – Threat Detection
- Detects repeated failed login attempts by IP address.
- Identifies repeated failed login attempts by username.
- Uses a sliding time window for brute-force detection.
- Detects password spraying across multiple usernames.
- Supports configurable failure thresholds and detection windows.
- Excludes successful logins from failed-login detection.

## Detection Configuration

| Setting | Default |
|---|---:|
| Failed login threshold | 5 |
| Detection time window | 2 minutes |
| Password spraying threshold | 5 unique usernames |

## Technologies Used

- Python
- Regular Expressions (Regex)
- Datetime
- Collections (Counter and defaultdict)
- Pytest
- Git and GitHub

## Project Structure

```text
LogSentry/
│
├── logsentry.py
├── sample_auth.log
├── README.md
├── .gitignore
│
└── tests/
    └── test_logsentry.py
```

## Installation and Usage

Clone the repository:

```bash
git clone https://github.com/Tejakonkipudi/logsentry.git
cd logsentry
```
if it doesn't work then change .enviornment mode to check

Run the analyzer:

```bash
python logsentry.py
```

Run with custom detection settings:

```bash
python logsentry.py --threshold 3 --window 2
```

Customize password spraying detection:

```bash
python logsentry.py --spray-threshold 5
```

## Automated Testing

Run the test suite:

```bash
python -m pytest -v
```

**Current test result: 6 passed**

The tests cover:

1. Brute-force detection.
2. No alert below the failure threshold.
3. Password spraying detection.
4. No password spraying alert below its threshold.
5. No alert when failures are spread over one hour.
6. Successful logins are not counted as failed attempts.

## Sample Security Findings

The sample authentication log includes generated test scenarios for:

- Repeated failed login attempts from a single IP.
- Multiple usernames targeted from one IP.
- Successful login activity.
- Malformed log entries.

## Legal and Ethical Disclaimer

LogSentry is intended for educational and defensive cybersecurity purposes. It uses synthetic sample authentication logs. Only analyze systems and logs that you own or are explicitly authorized to access.

## Project Status

**Week 1:** Authentication log parser completed.  
**Week 2:** Brute-force and password spraying detection completed, with six passing automated tests.

More improvements may be added in future development.
