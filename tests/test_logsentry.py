
from datetime import datetime, timedelta

from logsentry import (
    find_window_alerts,
    detect_password_spraying,
)


def make_entry(time, username, ip, status="FAILED"):
    return {
        "datetime": datetime.strptime(time, "%Y-%m-%d %H:%M:%S"),
        "username": username,
        "ip": ip,
        "status": status,
    }


def test_detect_brute_force():
    entries = [
        make_entry(f"2026-11-24 13:00:{second:02d}", "admin", "192.168.1.99")
        for second in [0, 15, 30, 45, 59]
    ]

    alerts = find_window_alerts(entries, "ip", 5, 2)

    assert len(alerts) == 1
    assert alerts[0]["identifier"] == "192.168.1.99"
    assert alerts[0]["count"] == 5


def test_no_alert_below_threshold():
    entries = [
        make_entry(f"2026-11-24 13:00:{second:02d}", "admin", "192.168.1.99")
        for second in [0, 15, 30, 45]
    ]

    alerts = find_window_alerts(entries, "ip", 5, 2)

    assert alerts == []


def test_detect_password_spraying():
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
    entries = [
        make_entry("2026-11-24 14:00:00", "admin", "192.168.1.200"),
        make_entry("2026-11-24 14:00:10", "root", "192.168.1.200"),
        make_entry("2026-11-24 14:00:20", "guest", "192.168.1.200"),
        make_entry("2026-11-24 14:00:30", "ubuntu", "192.168.1.200"),
    ]

    alerts = detect_password_spraying(entries, 5)

    assert alerts == []

def test_no_alert_failures_spread_over_one_hour():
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
    entries = [
        make_entry("2026-11-24 10:00:00", "admin", "192.168.1.60"),
        make_entry("2026-11-24 10:00:10", "admin", "192.168.1.60"),
        make_entry("2026-11-24 10:00:20", "admin", "192.168.1.60"),
        make_entry("2026-11-24 10:00:30", "admin", "192.168.1.60"),
        make_entry("2026-11-24 10:00:40", "admin", "192.168.1.60", "SUCCESS"),
    ]

    alerts = find_window_alerts(entries, "ip", 5, 2)

    assert alerts == []
