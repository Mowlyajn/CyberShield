# CyberShield – Cybersecurity Mini Project

A local educational Flask application demonstrating safe vulnerability assessment, CVE/CVSS reference data, SIEM-style log aggregation, rule-based threat hunting, simulated SOAR response, audit logging, and PDF reporting.

## Requirements
- Windows 10/11
- Python 3.10 or newer
- VS Code (recommended)

## Run on Windows
Open this folder in VS Code, then in Terminal run:

```powershell
python -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 in your browser and register a user.

The SQLite database is created automatically as `cybershield.db` on the first run. Sample demonstration data is inserted automatically.

## Features
- Registration and login with hashed passwords
- Dashboard statistics and charts
- Safe HTTP header assessment for localhost/private IP targets
- Vulnerability findings with severity and CVSS
- Demonstration CVE database (DEMO-CVE records are not real CVEs)
- CSV/JSON log upload and normalized log storage
- SIEM log search and severity filter
- Rule-based detection of 3+ failed logins
- Threat alert investigation, false-positive marking, and incident creation
- Simulated SOAR actions (no real firewall changes or account disabling)
- PDF security report
- Audit log and simulated blocklist history

## Sample log upload
Use `sample_data/security_logs.csv` in the SIEM page.

Expected CSV columns:
`timestamp,source_ip,username,event_type,description,severity,status,log_source`

JSON upload may be a list of objects or an object with a `logs` list.

## Safety
- Scanner allows localhost and private/loopback IPs only.
- It performs a limited HTTP/HTTPS request and checks response headers.
- It does not exploit vulnerabilities, brute-force credentials, or perform destructive scans.
- SOAR block and lockout actions are simulations only.
- Run only against systems you own or have permission to assess.

## Reset demo database
Stop Flask, delete `cybershield.db`, then run `python app.py` again.

## Project limitation
This is a learning/demo project, not a production SIEM, vulnerability scanner, or incident response platform. Findings and sample CVE entries are educational; do not treat them as verified vulnerability intelligence.
