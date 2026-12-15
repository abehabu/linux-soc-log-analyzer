
# Linux SOC Log Analyzer

A Python-based defensive cybersecurity tool that analyzes Linux SSH authentication logs to identify suspicious login activity and potential brute-force attacks.

## Project Overview

The Linux SOC Log Analyzer automates the investigation of SSH authentication logs.

It identifies successful and failed login attempts, groups failed attempts by source IP address, detects repeated failures within a five-minute time window, validates IP addresses, assigns severity levels, and generates security investigation reports in text and JSON formats.

This project demonstrates practical Python programming, Linux security monitoring, log analysis, command-line tools, and basic Security Operations Center (SOC) investigation techniques.

## Features

- SSH authentication log analysis.
- Successful and failed login counting.
- Failed login attempts grouped by IP address.
- Five-minute time-window brute-force detection.
- IPv4 address validation using Python's `ipaddress` module.
- Security severity classification:
  - LOW
  - MEDIUM
  - HIGH
  - CRITICAL
- Command-line arguments for selecting custom log files.
- Optional JSON security report export.
- Human-readable text report generation.
- Automated tests using pytest.

## Project Structure

```text
linux-soc-log-analyzer/
├── src/
│   ├── __init__.py
│   └── analyzer.py
├── tests/
│   └── test_analyzer.py
├── sample_logs/
│   ├── auth.log
│   └── invalid_ip_test.log
├── reports/
├── requirements.txt
├── .gitignore
└── README.md
```

## Technologies Used

- Python 3
- Linux
- Regular Expressions
- Python ipaddress module
- JSON
- Pytest
- Git and GitHub

## Installation

Clone the repository:

```bash
git clone https://github.com/abehabu/linux-soc-log-analyzer.git
```

Enter the project directory:

```bash
cd linux-soc-log-analyzer
```

Create a virtual environment:

```bash
python3 -m venv venv
```

Activate the virtual environment:

```bash
source venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Usage

### 1. Analyze the default log file

```bash
python src/analyzer.py
```

By default, the analyzer reads:

```text
sample_logs/auth.log
```

It generates a human-readable report at:

```text
reports/security_report.txt
```

### 2. Analyze a custom log file

```bash
python src/analyzer.py --log sample_logs/invalid_ip_test.log
```

### 3. Export a JSON report

```bash
python src/analyzer.py --json
```

This generates:

```text
reports/security_report.json
```

### 4. Analyze a custom log and export JSON

```bash
python src/analyzer.py --log sample_logs/auth.log --json
```

### 5. View the JSON report

```bash
cat reports/security_report.json
```

### 6. View available command-line options

```bash
python src/analyzer.py --help
```

## Detection Logic

The analyzer uses a five-minute sliding time window to identify repeated failed SSH login attempts from individual IP addresses.

Severity thresholds:

| Maximum attempts within five minutes | Severity |
|---|---|
| 1–2 | LOW |
| 3–4 | MEDIUM |
| 5–9 | HIGH |
| 10 or more | CRITICAL |

Three or more failed attempts within the configured window trigger a potential brute-force alert.

Invalid IPv4 addresses are rejected before they are included in the investigation.

## Sample Investigation Findings

The included synthetic authentication logs demonstrate:

- 1 successful login.
- 6 failed login attempts.
- 3 failed attempts from `192.168.1.50` within five minutes.
- 3 failed attempts from `10.0.0.15` within five minutes.
- Two MEDIUM severity alerts.

## Automated Testing

Run the test suite:

```bash
python -m pytest -v
```

The tests cover:

- Severity classification.
- Rapid login attempt detection.
- Login attempts spread across time.
- Empty timestamp handling.
- Unsorted timestamp handling.

**Current test status: 8 tests passing.**

## Limitations

- The current version analyzes SSH authentication log patterns only.
- Sample logs are synthetic and intended for demonstration.
- Detection thresholds identify suspicious patterns but do not prove an attack occurred.
- Syslog timestamps do not include a year, so the analyzer currently uses the system's current year.
- The analyzer does not automatically block suspicious IP addresses.
- The current IP extraction pattern supports IPv4 addresses only.

## Future Improvements

- Support additional Linux authentication log formats.
- Add CSV report export.
- Add suspicious login trend visualizations.
- Integrate additional security detection rules.
- Explore threat intelligence enrichment.

## Disclaimer

This project is intended for educational and defensive cybersecurity purposes.

It analyzes sample authentication logs and does not perform unauthorized access or attack systems.

## Author

**Abednego Gambo Habu**

Cybersecurity | AI Security & Governance | Blockchain Security

- GitHub: https://github.com/abehabu
- LinkedIn: https://www.linkedin.com/in/abednego-habu-7b4955117/
