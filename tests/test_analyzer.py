
from datetime import datetime, timedelta

from src.analyzer import (
    get_severity,
    find_max_attempts_in_window,
)


def test_severity_low():
    assert get_severity(1) == "LOW"


def test_severity_medium():
    assert get_severity(3) == "MEDIUM"


def test_severity_high():
    assert get_severity(5) == "HIGH"


def test_severity_critical():
    assert get_severity(10) == "CRITICAL"


def test_rapid_login_attempts():
    start = datetime(2026, 12, 14, 10, 0, 0)

    timestamps = [
        start,
        start + timedelta(minutes=1),
        start + timedelta(minutes=2),
    ]

    assert find_max_attempts_in_window(timestamps) == 3


def test_spread_out_login_attempts():
    start = datetime(2026, 12, 14, 10, 0, 0)

    timestamps = [
        start,
        start + timedelta(minutes=10),
        start + timedelta(minutes=20),
    ]

    assert find_max_attempts_in_window(timestamps) == 1


def test_empty_timestamps():
    assert find_max_attempts_in_window([]) == 0


def test_unsorted_timestamps():
    start = datetime(2026, 12, 14, 10, 0, 0)

    timestamps = [
        start + timedelta(minutes=2),
        start,
        start + timedelta(minutes=1),
    ]

    assert find_max_attempts_in_window(timestamps) == 3
