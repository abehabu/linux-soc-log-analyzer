
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

LOG_FILE = Path("sample_logs/auth.log")
REPORT_FILE = Path("reports/security_report.txt")

WINDOW_MINUTES = 5
BURST_THRESHOLD = 3


def get_severity(count):
    if count >= 10:
        return "CRITICAL"
    elif count >= 5:
        return "HIGH"
    elif count >= 3:
        return "MEDIUM"
    else:
        return "LOW"


def find_max_attempts_in_window(timestamps):
    """Find maximum failures within any five-minute window."""

    timestamps = sorted(timestamps)

    left = 0
    max_attempts = 0
    window = timedelta(minutes=WINDOW_MINUTES)

    for right in range(len(timestamps)):
        while timestamps[right] - timestamps[left] > window:
            left += 1

        current_attempts = right - left + 1
        max_attempts = max(max_attempts, current_attempts)

    return max_attempts


def analyze_logs():
    failed_attempts = Counter()
    attempts_by_ip = defaultdict(list)
    successful_logins = 0

    timestamp_pattern = (
        r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    )
    ip_pattern = r"from (\d{1,3}(?:\.\d{1,3}){3})"

    if not LOG_FILE.exists():
        print(f"Error: Log file not found: {LOG_FILE}")
        return

    current_year = datetime.now().year

    with LOG_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            if "Failed password" in line:
                timestamp_match = re.search(timestamp_pattern, line)
                ip_match = re.search(ip_pattern, line)

                if timestamp_match and ip_match:
                    timestamp_text = timestamp_match.group(1)

                    timestamp = datetime.strptime(
                        f"{current_year} {timestamp_text}",
                        "%Y %b %d %H:%M:%S"
                    )

                    ip_address = ip_match.group(1)

                    failed_attempts[ip_address] += 1
                    attempts_by_ip[ip_address].append(timestamp)

            elif "Accepted password" in line:
                successful_logins += 1

    total_failed = sum(failed_attempts.values())

    report = []

    report.append("=" * 45)
    report.append("LINUX SOC SECURITY INVESTIGATION REPORT")
    report.append("=" * 45)
    report.append(
        f"Report generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    )
    report.append(f"Log file analyzed: {LOG_FILE}")
    report.append("")
    report.append("LOGIN SUMMARY")
    report.append("-" * 45)
    report.append(f"Successful logins: {successful_logins}")
    report.append(f"Failed login attempts: {total_failed}")
    report.append("")
    report.append("TIME-BASED SECURITY INVESTIGATION")
    report.append("-" * 45)

    for ip, timestamps in attempts_by_ip.items():
        total = failed_attempts[ip]
        max_in_window = find_max_attempts_in_window(timestamps)
        severity = get_severity(max_in_window)

        report.append("")
        report.append(f"IP Address: {ip}")
        report.append(f"Total failed attempts: {total}")
        report.append(
            f"Maximum attempts within {WINDOW_MINUTES} minutes: "
            f"{max_in_window}"
        )
        report.append(f"Severity: {severity}")

        if max_in_window >= BURST_THRESHOLD:
            report.append(
                "ALERT: Potential brute-force activity detected!"
            )
        else:
            report.append("No brute-force threshold reached.")

    report.append("")
    report.append("=" * 45)
    report.append("END OF REPORT")
    report.append("=" * 45)

    report_text = "\n".join(report)

    print(report_text)

    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
    REPORT_FILE.write_text(report_text + "\n", encoding="utf-8")

    print(f"\nSecurity report saved to: {REPORT_FILE}")


if __name__ == "__main__":
    analyze_logs()
