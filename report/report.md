# Password Spray Attack Simulation — Distributed Detection Analysis

## Objective
Simulate a real password spray attack — one weak password tried against many usernames, spread across many simulated source IPs — and prove that a single-IP threshold detection rule (like the one built in the brute force project) completely misses this attack. Build the correct detection logic and a full alert + dashboard for it.

## Environment
- SIEM: Splunk Enterprise (local lab)
- Target: Flask login endpoint (`vulnerable_spray_target.py`) — real auth check, accepts `X-Forwarded-For` header to realistically simulate distributed source IPs on one machine
- Attacker: Python script (`spray_attacker.py`) — 10 usernames, one shared weak password, spread across 15 simulated IPs, 2-5 second delay between attempts (slow-and-low)
- Log Source: `spray_logs.log`
- Sourcetype: `spray_detection_analysis`
- Index: `main`

## Queries Used

**Raw event inspection — confirm log fields and real attack traffic:**
```spl
source="spray_logs.log" host="KALI" sourcetype="spray_detection_analysis"
| head 10
```
![Raw event fields](spl1.png)

**Reused brute force detection rule — proving it fails:**
```spl
source="spray_logs.log" host="KALI" sourcetype="spray_detection_analysis" EventCode=4625
| stats count as failed_attempts by src_ip
| where failed_attempts > 10
```
Returned **zero results** — confirms the old single-IP threshold rule is blind to this attack pattern.

**Confirming the spread — why the old rule missed it:**
```spl
source="spray_logs.log" host="KALI" sourcetype="spray_detection_analysis" EventCode=4625
| stats count as failed_attempts by src_ip
```
![Failed attempts spread thin across IPs](spl2.png)

**First correlation attempt — distinct sources per username (didn't fit this attack's shape):**
```spl
source="spray_logs.log" host="KALI" sourcetype="spray_detection_analysis" EventCode=4625
| stats count as failed_attempts, dc(src_ip) as unique_users_targeted, values(user) as usernames_tried by src_ip
| where unique_users_targeted >= 1
```
![Per-IP breakdown with usernames tried](spl3.png)

**Correct campaign-level detection query:**
```spl
source="spray_logs.log" host="KALI" sourcetype="spray_detection_analysis" EventCode=4625
| stats count as total_failed, dc(user) as unique_users, dc(src_ip) as unique_ips, min(_time) as first_seen, max(_time) as last_seen
| eval duration_sec = last_seen - first_seen
| eval first_seen=strftime(first_seen,"%Y-%m-%d %H:%M:%S"), last_seen=strftime(last_seen,"%Y-%m-%d %H:%M:%S")
```
![Campaign summary - one row detection](spl4.png)

**Full event detail — every attempt with source, host, and target user:**
```spl
index=main sourcetype="spray_detection_analysis"
| stats count by src_ip, host, dest_host, user
```
![Full attempt breakdown by src_ip and user](spl12.png)

**All fields together — confirming the complete attack picture:**
```spl
index=main sourcetype="spray_detection_analysis"
| stats count by EventCode, src_ip, dest_host, user, _time, Action, host, index, linecount, FailureReason, sourcetype
```
![Complete field breakdown all 11 events](spl13.png)

**Successful login — the spray eventually working:**
```spl
index=main sourcetype="spray_detection_analysis" EventCode=4624
```
![Successful login after spray - full detail](spl14.png)

**Raw failed events — confirming real FailureReason and LogonType data:**
```spl
index=main sourcetype="spray_detection_analysis" EventCode=4625
```
![Raw failed event detail](spl15.png)

**Verifying Action field distribution — success vs failure ratio:**
```spl
index=main sourcetype="spray_detection_analysis" Action
```
![Action field breakdown](spl18.png)

**Verifying EventCode field distribution — confirms 10 fails, 1 success:**
```spl
index=main sourcetype="spray_detection_analysis" EventCode
```
![EventCode field breakdown](spl19.png)

## Results
| Metric | Value |
|---|---|
| Total failed attempts | 10 |
| Unique usernames targeted | 10 |
| Unique source IPs used | 7-8 (some IPs reused by random selection) |
| Attack duration | ~70 seconds |
| Successful login | 1 (correct password, final attempt) |

Each individual source IP only failed 1-2 times — nowhere close to the `>10` threshold from the brute force project. The attack only becomes visible when analyzed at the campaign level (all usernames, all IPs, together) instead of per-IP.

## Findings
- **The exact detection rule that caught the brute force attack (repo #14) produced zero results here** — this is the core lesson of the project. A rule built for one attack shape is blind to a different shape of the same underlying threat (credential attacks).
- Password spray attackers deliberately keep attempts-per-IP low specifically to stay under IP-based thresholds — this isn't theoretical, the low-and-slow 2-5 second delay in the attacker script exists for exactly this reason.
- Detection had to shift from "who is the attacker" (src_ip) to "what is the pattern" (many distinct usernames failing in a short window, regardless of source) — a fundamentally different analytical angle.
- The successful login at the end (`EventCode=4624`, correct password on the `mudasir` account) proves the spray technique works even when every individual IP looks harmless in isolation.
- `dc()` (distinct count) was the key new SPL function here — turns "how many events" into "how many unique things," which is what campaign-level correlation actually needs.

## Detection Opportunity
```spl
source="spray_logs.log" host="KALI" sourcetype="spray_detection_analysis" EventCode=4625
| stats count as total_failed, dc(user) as unique_users, dc(src_ip) as unique_ips
| where unique_users >= 5 AND unique_ips >= 5
```
Rule logic: **5 or more distinct usernames failing login, from 5 or more distinct source IPs, within the search window** = high-confidence password spray, regardless of how few attempts any single IP made.

**MITRE ATT&CK**: T1110.003 — Password Spraying | Tactic: Credential Access

## Live Detection Alert
Converted the detection query above into a working Splunk alert.

**Alert**: Password Spray Detection - Multi-User Multi-IP
**Trigger condition**: Number of Results > 0
**Alert type**: Scheduled, hourly at 15 minutes past the hour
**Action**: Add to Triggered Alerts, Severity High
![Alert save dialog with query and settings](spl5.png)
![Alert saved and enabled, no fired events yet](spl6.png)

## Dashboard
Built "Password Spray Detection Dashboard" as a **Classic Dashboard** (not Dashboard Studio — noted here since the two builders are easy to confuse and produce very different workflows).

**Panel 1 — Failed attempts by source IP** (bar chart, shows the flat 1-2-per-IP spread that defeats simple thresholds):
```spl
source="spray_logs.log" host="KALI" sourcetype="spray_detection_analysis" EventCode=4625
| stats count by src_ip
```
![Save panel dialog - Classic Dashboards selected](spl8.png)

**Panel 2 — Usernames targeted timeline** (table, shows every distinct user hit):
```spl
source="spray_logs.log" host="KALI" sourcetype="spray_detection_analysis" EventCode=4625
| table _time, src_ip, user
| sort _time
```
![Save panel to existing dashboard dialog](spl10.png)

**Panel 3 — Campaign summary stats** (single-value row with unique_users, unique_ips, duration):
```spl
source="spray_logs.log" host="KALI" sourcetype="spray_detection_analysis" EventCode=4625
| stats count as total_failed, dc(user) as unique_users, dc(src_ip) as unique_ips, min(_time) as first_seen, max(_time) as last_seen
| eval duration_sec = last_seen - first_seen
```

Full dashboard view with all panels:
![Complete dashboard - failed attempts bar and usernames table](spl11.png)
![Dashboard edit mode showing panel configuration](spl9.png)
![Dashboard with all three panels rendered](spl7.png)
![Dashboard studio initial version - later replaced with Classic](spl16.png)
![Dashboard panel drill-down view](spl17.png)

## What I Learned
- **A detection rule is only as good as the attack shape it was designed for** — this is the single most important lesson of this project. Repo #14's rule worked perfectly for its own attack and was completely useless here, not because it was wrong, but because it was answering a different question.
- Splunk has two separate dashboard builders (Classic vs Dashboard Studio) that look completely different and aren't interchangeable mid-workflow — confirmed by hitting this directly, documented so future sessions don't repeat the confusion.
- `dc()` (distinct count) is the core SPL function for any "how many different X" question — count() answers "how many events," dc() answers "how many unique things," and detection logic often needs the second one.
- Simulating distributed source IPs via the `X-Forwarded-For` header on a single machine is a legitimate, real technique — the resulting log data is genuinely realistic, not synthetic, because it reflects exactly how a real reverse-proxy/load-balancer environment reports client IPs.

## Next Steps
- Add a time-window constraint to the detection query (e.g. `bin _time span=5m`) so it only fires for spray activity clustered in a short window, not spread across a full day
- Test a spray attack with a much larger simulated IP pool (50+) to see if `dc(src_ip) >= 5` threshold still holds or needs tuning
- Build a correlation search combining this spray detection with the brute force rule from repo #14, so both attack shapes are covered by one unified credential-attack alert