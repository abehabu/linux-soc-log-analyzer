
# Linux SOC Log Analyzer

A Python-based security investigation tool that analyzes Linux SSH authentication logs to identify suspicious login activity and potential brute-force attacks.

## Project Overview

The Linux SOC Log Analyzer automates the analysis of SSH authentication logs.

It identifies failed and successful login attempts, groups failed attempts by IP address, detects rapid login failures within a configurable time window, assigns severity levels, and generates a security investigation report.

This project demonstrates practical Python programming, Linux security monitoring, log analysis, and basic Security Operations Center (SOC) investigation techniques.

## Features

- SSH authentication log analysis.
- Successful and failed login counting.
- Failed login attempts grouped by IP address.
- Time-window detection for potential brute-force activity.
- Security severity classification:
  - LOW
  - MEDIUM
  - HIGH
  - CRITICAL
- Automatic security investigation report generation.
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
│   └── auth.log
├── reports/
├── requirements.txt
├── .gitignore
└── README.md
```

## Technologies Used

- Python
- Linux
- Regular Expressions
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

Run the analyzer:

```bash
python src/analyzer.py
```

The tool analyzes:

```text
sample_logs/auth.log
```

It displays the investigation results in the terminal and saves a report to:

```text
reports/security_report.txt
```

View the generated report:

```bash
cat reports/security_report.txt
```

## Running Tests

Run the automated test suite:

```bash
python -m pytest -v
```

The tests cover:

- Severity classification.
- Rapid login attempt detection.
- Login attempts spread across time.
- Empty timestamp handling.
- Unsorted timestamp handling.

Current test status: 8 tests passing.

## Detection Logic

The analyzer uses a configurable five-minute time window.

It identifies the maximum number of failed login attempts from an IP address within that window.

Severity thresholds:

| Attempts | Severity |
|---|---|
| 1–2 | LOW |
| 3–4 | MEDIUM |
| 5–9 | HIGH |
| 10 or more | CRITICAL |

Three or more failed attempts within the configured window trigger a potential brute-force alert.

## Sample Investigation Findings

The included synthetic authentication logs demonstrate:

- 1 successful login.
- 6 failed login attempts.
- 3 failed attempts from `192.168.1.50` within five minutes.
- 3 failed attempts from `10.0.0.15` within five minutes.
- Two MEDIUM severity alerts.

## Limitations

- The current version analyzes SSH authentication log patterns only.
- It uses synthetic sample logs for demonstration.
- Detection is based on configurable thresholds and does not confirm that an attack occurred.
- Syslog timestamps do not include a year, so the analyzer currently uses the system's current year.
- It does not automatically block suspicious IP addresses.

## Future Improvements

- Support additional Linux authentication log formats.
- Add command-line arguments for custom log files.
- Export reports in JSON and CSV formats.
- Add suspicious login trend visualizations.
- Integrate additional security detection rules.
- Explore automated threat intelligence enrichment.

## Disclaimer

This project is intended for educational and defensive cybersecurity purposes.

It analyzes sample authentication logs and does not perform unauthorized access or attack systems.

## Author

**Abednego Gambo Habu**

Cybersecurity | AI Security & Governance | Blockchain Security

- GitHub: https://github.com/abehabu
- LinkedIn: https://www.linkedin.com/in/abednego-habu-7b4955117/

