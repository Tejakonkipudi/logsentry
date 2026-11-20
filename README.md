# LogSentry: Authentication Log Parser (Week 1)

A lightweight Python log parser built to extract timestamps, usernames, IP addresses, and login statuses from authentication logs using regular expressions.

## ⚠️ Legal & Ethical Disclaimer
**Scanning, accessing, or attacking systems you do not own or have explicit written permission to test is illegal.** This project is strictly for educational and defensive security purposes and uses **only generated, synthetic sample logs**.

## Features
- Parses authentication logs line-by-line without crashing on malformed entries.
- Extracts `timestamp`, `username`, `ip`, and `status` using Python `re` named capture groups.
- Stores structured entries as dictionaries in a list.
- Outputs a summary of total lines processed, successful logins, failed logins, and skipped malformed lines.
- Supports custom log file paths via command-line arguments (`argparse`).

## Usage
Run with the default `sample_auth.log`:
```bash
python logsentry.py