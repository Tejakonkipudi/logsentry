
import csv
import json
import subprocess
import sys
from pathlib import Path
from datetime import datetime

PROJECT_DIR = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT_DIR / "logsentry.py"


def make_entry(time, username, ip, status="FAILED"):
    return {
        "datetime": datetime.strptime(time, "%Y-%m-%d %H:%M:%S"),
        "username": username,
        "ip": ip,
        "status": status,
    }


def run_logsentry(*args):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, args)],
        cwd=PROJECT_DIR,
        capture_output=True,
        text=True,
    )


# WEEK 2 TESTS

def test_detect_brute_force():
    from logsentry import find_window_alerts

    entries = [
        make_entry(f"2026-11-24 13:00:{second:02d}", "admin", "192.168.1.99")
        for second in [0, 15, 30, 45, 59]
    ]

    alerts = find_window_alerts(entries, "ip", 5, 2)

    assert len(alerts) == 1
    assert alerts[0]["identifier"] == "192.168.1.99"
    assert alerts[0]["count"] == 5


def test_no_alert_below_threshold():
    from logsentry import find_window_alerts

    entries = [
        make_entry(f"2026-11-24 13:00:{second:02d}", "admin", "192.168.1.99")
        for second in [0, 15, 30, 45]
    ]

    alerts = find_window_alerts(entries, "ip", 5, 2)

    assert alerts == []


def test_detect_password_spraying():
    from logsentry import detect_password_spraying

    entries = [
        make_entry("2026-11-24 14:00:00", "admin", "192.168.1.200"),
        make_entry("2026-11-24 14:00:10", "root", "192.168.1.200"),
        make_entry("2026-11-24 14:00:20", "guest", "192.168.1.200"),
        make_entry("2026-11-24 14:00:30", "ubuntu", "192.168.1.200"),
        make_entry("2026-11-24 14:00:40", "test", "192.168.1.200"),
    ]

    alerts = detect_password_spraying(entries, 5)

    assert len(alerts) == 1
    assert alerts[0]["ip"] == "192.168.1.200"
    assert alerts[0]["username_count"] == 5


def test_no_password_spraying_below_threshold():
    from logsentry import detect_password_spraying

    entries = [
        make_entry("2026-11-24 14:00:00", "admin", "192.168.1.200"),
        make_entry("2026-11-24 14:00:10", "root", "192.168.1.200"),
        make_entry("2026-11-24 14:00:20", "guest", "192.168.1.200"),
        make_entry("2026-11-24 14:00:30", "ubuntu", "192.168.1.200"),
    ]

    alerts = detect_password_spraying(entries, 5)

    assert alerts == []


def test_no_alert_failures_spread_over_one_hour():
    from logsentry import find_window_alerts

    entries = [
        make_entry("2026-11-24 10:00:00", "admin", "192.168.1.50"),
        make_entry("2026-11-24 10:15:00", "admin", "192.168.1.50"),
        make_entry("2026-11-24 10:30:00", "admin", "192.168.1.50"),
        make_entry("2026-11-24 10:45:00", "admin", "192.168.1.50"),
        make_entry("2026-11-24 11:00:00", "admin", "192.168.1.50"),
    ]

    alerts = find_window_alerts(entries, "ip", 5, 2)

    assert alerts == []


def test_successful_logins_are_not_counted():
    from logsentry import find_window_alerts

    entries = [
        make_entry("2026-11-24 10:00:00", "admin", "192.168.1.60"),
        make_entry("2026-11-24 10:00:10", "admin", "192.168.1.60"),
        make_entry("2026-11-24 10:00:20", "admin", "192.168.1.60"),
        make_entry("2026-11-24 10:00:30", "admin", "192.168.1.60"),
        make_entry("2026-11-24 10:00:40", "admin", "192.168.1.60", "SUCCESS"),
    ]

    alerts = find_window_alerts(entries, "ip", 5, 2)

    assert alerts == []


# WEEK 3 TESTS

def test_linux_log_parser():
    import tempfile

    with tempfile.TemporaryDirectory() as temp_dir:
        log_file = Path(temp_dir) / "linux_auth.log"
        log_file.write_text(
            "Nov 30 10:15:32 kali sshd[1234]: Failed password for invalid user admin from 192.168.1.50 port 54321 ssh2\n"
            "Nov 30 10:17:10 kali sshd[1240]: Accepted password for user1 from 192.168.1.60 port 54327 ssh2\n"
            "This is a malformed line\n",
            encoding="utf-8",
        )

        result = run_logsentry(
            log_file, "--format", "linux",
            "--csv", Path(temp_dir) / "alerts.csv",
            "--json", Path(temp_dir) / "alerts.json",
        )

        assert result.returncode == 0
        assert "Valid Parsed Lines" in result.stdout
        assert "Failed Logins" in result.stdout
        assert "Malformed Lines Skipped" in result.stdout


def test_missing_log_file():
    result = run_logsentry(
        "week3_missing_file.log",
        "--format", "linux",
    )

    assert result.returncode != 0
    assert "was not found" in result.stdout


def test_empty_log_file():
    import tempfile

    with tempfile.TemporaryDirectory() as temp_dir:
        log_file = Path(temp_dir) / "empty.log"
        log_file.write_text("", encoding="utf-8")

        result = run_logsentry(
            log_file,
            "--format", "linux",
            "--csv", Path(temp_dir) / "alerts.csv",
            "--json", Path(temp_dir) / "alerts.json",
        )

        assert result.returncode == 0
        assert "Valid Parsed Lines         : 0" in result.stdout
        assert "No security alerts detected." in result.stdout


def test_csv_and_json_reports():
    import tempfile

    with tempfile.TemporaryDirectory() as temp_dir:
        log_file = Path(temp_dir) / "report_test.log"
        csv_file = Path(temp_dir) / "report.csv"
        json_file = Path(temp_dir) / "report.json"

        log_file.write_text(
            "2026-11-30 10:15:00 | user=admin | ip=192.168.1.50 | status=FAILED\n"
            "2026-11-30 10:15:10 | user=admin | ip=192.168.1.50 | status=FAILED\n"
            "2026-11-30 10:15:20 | user=admin | ip=192.168.1.50 | status=FAILED\n"
            "2026-11-30 10:15:30 | user=admin | ip=192.168.1.50 | status=FAILED\n"
            "2026-11-30 10:15:40 | user=admin | ip=192.168.1.50 | status=FAILED\n",
            encoding="utf-8",
        )

        result = run_logsentry(
            log_file,
            "--format", "standard",
            "--csv", csv_file,
            "--json", json_file,
        )

        assert result.returncode == 0
        assert csv_file.exists()
        assert json_file.exists()

        with csv_file.open(encoding="utf-8", newline="") as file:
            csv_rows = list(csv.DictReader(file))

        with json_file.open(encoding="utf-8") as file:
            json_rows = json.load(file)

        assert len(csv_rows) > 0
        assert len(json_rows) > 0

        expected_fields = {"time", "ip", "user", "count", "rule_name"}
        assert expected_fields.issubset(csv_rows[0].keys())
        assert expected_fields.issubset(json_rows[0].keys())
