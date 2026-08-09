# Password Spray Attack Detection — Splunk SIEM Analysis
Simulated a real password spray attack (one weak password tried against
10 usernames, spread across 15 simulated source IPs — real HTTP traffic,
not fake data) and proved that a standard single-IP brute force detection
rule completely misses it. Built the correct campaign-level detection
logic, a working alert, and a Classic Splunk dashboard.

**Full technical report:** [report/report.md](report/report.md)
**Formal incident report:** [report/incident-report.md](report/incident-report.md)

## Quick Summary
- Real attack: 10 usernames sprayed with one shared password across 15 simulated IPs
- Old brute-force rule (`failed_attempts by src_ip > 10`) returned **zero results** — proven blind to this attack shape
- Correct detection uses `dc()` (distinct count) of users and IPs at the campaign level, not per-IP
- 1 successful login recovered — the spray technique worked despite every individual IP looking harmless
- Mapped to MITRE ATT&CK T1110.003 — Password Spraying
- Built a working Splunk alert + Classic dashboard (3 panels)

## Incident Response Summary
Formal incident documentation (severity, timeline, IOCs, root cause, response actions, and recommendations) is in [report/incident-report.md](report/incident-report.md) — written in standard SOC incident report format, separate from the technical analysis in report.md. Key result: the account `mudasir` was compromised via the spray, and the existing single-IP detection rule failed to catch the campaign until a new distinct-count-based rule was built.

## How the Attack Data Was Generated
Two Python scripts in this repo generate the real log data analyzed in this project.

### `vulnerable_spray_target.py`
A real Flask login endpoint with genuine authentication logic. It reads the `X-Forwarded-For` HTTP header to determine the source IP instead of only using the raw socket connection — this is the same mechanism real load balancers and reverse proxies use to report the true client IP, so it lets one machine realistically simulate traffic arriving from many different sources without needing an actual distributed botnet. Every real login attempt (success or failure) is logged to `spray_logs.log`.

### `spray_attacker.py`
Sends 10 real HTTP POST requests — one per username — all using the same weak password (`Summer2026!`), each request spoofing a different source IP via the `X-Forwarded-For` header, with a randomized 2-5 second delay between attempts. This is the classic password spray shape: low attempts per source, many targets, deliberately slow to evade simple thresholds. A final request with the correct password proves the technique succeeds.

## Requirements
```
flask
requests
```
Save as `requirements.txt` and install with:
```bash
pip install -r requirements.txt --break-system-packages
```

## How to Reproduce
1. Open two terminals, both in this repo's folder.
2. **Terminal 1** — start the vulnerable target:
   ```bash
   python3 vulnerable_spray_target.py
   ```
   Leave this running. It listens on `http://127.0.0.1:5002/login`.
3. **Terminal 2** — run the attacker:
   ```bash
   python3 spray_attacker.py
   ```
   This sprays all 10 usernames across simulated IPs, then attempts the correct credential once at the end.
4. Check `spray_logs.log` — it now contains 10 real failed logins across many different `src_ip` values, plus 1 real success.
5. Import `spray_logs.log` into Splunk (Add Data → Upload, sourcetype `spray_detection_analysis`) and follow the SPL queries in [report/report.md](report/report.md) to reproduce the full analysis, alert, and dashboard.

## Note on Splunk Dashboards
This project uses a **Classic Dashboard**, not Dashboard Studio. Splunk has two separate dashboard builders that are not interchangeable mid-workflow — when saving a panel, explicitly select "Classic Dashboards" in the save dialog to match this project's setup.

## Tools
Splunk Enterprise (local), Python 3 (Flask, Requests)

## Skills Demonstrated
SPL querying with distinct-count aggregation (`dc()`), real distributed
attack simulation, campaign-level correlation logic (vs. single-source
detection), alert creation, Classic dashboard building, MITRE ATT&CK
mapping, formal incident report writing

## Repository Structure
```
soc-password-spray-detection-splunk/
├── README.md
├── requirements.txt
├── vulnerable_spray_target.py
├── spray_attacker.py
└── report/
    ├── report.md
    ├── incident-report.md
    └── spl1.png ... spl19.png
```
