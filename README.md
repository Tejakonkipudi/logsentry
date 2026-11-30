
# LogSentry – Authentication Log Analyzer & Brute-Force Detector

A Python-based defensive cybersecurity project that analyzes authentication logs, detects brute-force attacks and password spraying, and generates security alerts in terminal, CSV, and JSON formats.

**Project:** Cybersecurity Virtual Internship – SkillMe  
**Language:** Python  
**Testing:** Pytest  
**Repository:** https://github.com/Tejakonkipudi/logsentry

## Project Overview

LogSentry is a lightweight security tool designed to analyze authentication logs and identify suspicious login activity.

It extracts timestamps, usernames, IP addresses, and login statuses. It detects suspicious login patterns using configurable thresholds and time windows.

## Features

### Week 1 – Authentication Log Parsing
- Parses authentication logs line by line.
- Extracts timestamps, usernames, IP addresses, and login statuses.
- Uses Python regular expressions.
- Handles malformed log entries.
- Generates login activity summaries.

### Week 2 – Threat Detection
- Detects repeated failed login attempts by IP address.
- Identifies repeated failed login attempts by username.
- Uses a sliding time window for brute-force detection.
- Detects password spraying across multiple usernames.
- Supports configurable detection thresholds and time windows.
- Excludes successful logins from failed-login detection.

### Week 3 – Real Log Formats and Alert Reports
- Supports standard authentication log format.
- Supports Linux SSH authentication logs (`auth.log`).
- Provides format selection using `--format`.
- Handles missing files and empty log files.
- Skips malformed log entries without crashing.
- Exports security alerts to CSV and JSON.
- Displays a formatted security alert report in the terminal.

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
- CSV and JSON
- Pytest
- Git and GitHub

## Project Structure

```text
LogSentry/
|
|-- logsentry.py
|-- sample_auth.log
|-- sample_linux_auth.log
|-- README.md
|-- .gitignore
|
|-- tests/
|   |-- test_logsentry.py
```

## Installation

Clone the repository:

```bash
git clone https://github.com/Tejakonkipudi/logsentry.git
cd logsentry
```

Create and activate a virtual environment (Windows PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Install pytest:

```powershell
python -m pip install pytest
```

## Usage

### Analyze standard authentication logs

```bash
python logsentry.py sample_auth.log --format standard
```

### Analyze Linux SSH authentication logs

```bash
python logsentry.py sample_linux_auth.log --format linux
```

### Customize detection settings

```bash
python logsentry.py sample_auth.log --format standard --threshold 3 --window 2
```

### Customize password spraying detection

```bash
python logsentry.py sample_auth.log --format standard --spray-threshold 5
```

### Generate CSV and JSON reports

```bash
python logsentry.py sample_auth.log --format standard --csv alerts.csv --json alerts.json
```

The generated reports contain:
- Time
- IP address
- Username
- Alert count
- Detection rule name

## Automated Testing

Run the test suite:

```bash
python -m pytest -v
```

**Current test result: 10 passed**

The tests cover:

1. Brute-force detection.
2. No alert below the failure threshold.
3. Password spraying detection.
4. No password spraying alert below its threshold.
5. No alert when failures are spread over one hour.
6. Successful logins are not counted as failed attempts.
7. Linux authentication log parsing.
8. Missing log file handling.
9. Empty log file handling.
10. CSV and JSON report generation.

## Sample Security Findings

The sample authentication logs contain generated test scenarios for:

- Repeated failed login attempts from a single IP.
- Multiple usernames targeted from one IP.
- Successful login activity.
- Malformed log entries.
- Brute-force and password-spraying alerts.

## Legal and Ethical Disclaimer

LogSentry is intended for educational and defensive cybersecurity purposes. It uses synthetic sample authentication logs. Only analyze systems and logs that you own or are explicitly authorized to access.

## Project Status

- **Week 1:** Authentication log parser completed.
- **Week 2:** Brute-force and password-spraying detection completed.
- **Week 3:** Linux log parsing, error handling, and CSV/JSON alert reporting completed.
- **Testing:** 10 automated tests passing.
## Week 4 – Dashboard and Incident Summary

### Streamlit SOC Dashboard

LogSentry now includes a Streamlit dashboard for interactive authentication log analysis.

**Dashboard features:**
- Upload standard and Linux authentication log files.
- View total logins, failed logins, successful logins and security alerts.
- Visualize failed login activity over time.
- Identify flagged IP addresses and detection rules.
- View detailed security alerts.
- Download alert reports in CSV and JSON formats.
- Configure detection thresholds.

### Installation

Install the required packages:

```bash
python -m pip install streamlit pandas
```

### Run the Dashboard

```bash
streamlit run app.py
```

Open the local URL displayed in your terminal.

### Incident Report

See [INCIDENT.md](INCIDENT.md) for the incident timeline, detection results and security recommendations.

### Ethical Use

LogSentry is an educational security monitoring project. Use only authorized log files and systems. Sample logs contain synthetic data.

