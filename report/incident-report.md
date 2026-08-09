# Incident Report

**Incident ID**: INC-2026-0809-001
**Date Detected**: August 9, 2026
**Analyst**: Mudasir Zia
**Severity**: High
**Status**: Resolved (Simulated Environment)

---

## Summary
A password spray attack was identified against the FLASK-SPRAY authentication endpoint. A single weak password was systematically tested against 10 distinct user accounts, with requests distributed across multiple source IP addresses to evade standard brute-force detection thresholds. The attack succeeded in compromising one account (`mudasir`) using the correct credential following the spray phase. No individual source IP exceeded the organization's existing failed-login threshold, meaning the attack was not caught by prior detection logic.

---

## Timeline
| Time (UTC+5) | Event |
|---|---|
| 10:29:56 | First failed login attempt observed (`user=admin`, `src_ip=185.220.101.16`) |
| 10:29:56 – 10:31:06 | 10 failed login attempts recorded across 10 distinct usernames and 7-8 distinct source IPs |
| 10:31:10 | Successful login recorded — `user=mudasir`, `src_ip=185.220.101.22`, correct credential |
| 10:31:10 | Attack campaign concluded — total duration approximately 70 seconds |
| Post-incident | Analyst identified detection gap: existing single-IP threshold rule returned zero matches against this activity |

---

## Affected Systems
- **Host**: FLASK-SPRAY (authentication endpoint, `/login`)
- **Accounts targeted**: admin, administrator, root, sa, guest, backup, test, mudasir, svc_account, helpdesk
- **Account compromised**: mudasir (valid credential guessed after spray phase)

---

## Root Cause
The authentication endpoint had no account lockout policy and no rate limiting based on aggregate failed-login activity across accounts. The existing detection rule (`failed_attempts by src_ip > 10`) only evaluated failure volume per individual source IP, which is ineffective against an attacker who deliberately limits attempts-per-IP and distributes traffic across many IPs.

---

## Indicators of Compromise (IOCs)
| Type | Value |
|---|---|
| Source IPs | 185.220.101.10, .13, .16, .17, .21, .22, .23, .24 |
| Targeted usernames | admin, administrator, root, sa, guest, backup, test, mudasir, svc_account, helpdesk |
| Sprayed password | Summer2026! (shared across all failed attempts) |
| Compromised account | mudasir |
| Event codes | 4625 (Failure) x10, 4624 (Success) x1 |
| Log source | spray_logs.log, sourcetype=spray_detection_analysis |

---

## MITRE ATT&CK Mapping
| Tactic | Technique | ID |
|---|---|---|
| Credential Access | Password Spraying | T1110.003 |

---

## Detection Gap Identified
The pre-existing brute-force detection rule (built for a prior single-source credential-stuffing incident) was tested against this attack's data and returned **zero results**, confirming it does not generalize to distributed low-and-slow attacks. This is documented as a control gap, not a tooling failure — the rule performed exactly as designed, it was simply designed for a different attack shape.

---

## Response Actions Taken
1. Queried failed logins grouped by source IP — confirmed no single IP exceeded the existing 10-attempt threshold
2. Re-scoped the query to the campaign level — aggregated distinct usernames and distinct source IPs regardless of individual IP volume
3. Confirmed the successful login event and attributed it to the spray campaign based on shared time window and matching valid credential
4. Built and deployed a new detection rule: 5+ distinct usernames failing login from 5+ distinct source IPs within the search window
5. Created a scheduled Splunk alert on the new rule (hourly, severity High)
6. Built a 3-panel dashboard for ongoing visibility into spray-style activity

---

## Recommendations
1. **Enforce account lockout** after a small number of failed attempts per account, independent of source IP, to directly block spray-style credential guessing
2. **Deploy the new distinct-count detection rule to production** alongside the existing single-IP rule — the two rules cover different attack shapes and neither should be considered a replacement for the other
3. **Reduce alert scheduling interval** from hourly to near real-time; a 70-second attack window is not adequately covered by hourly polling
4. **Enable MFA** on all accounts, particularly the compromised `mudasir` account, so a correctly-guessed password alone is insufficient for full compromise
5. **Review and rotate** the compromised account's credential immediately in any non-simulated environment
6. **Extend detection coverage** to combine this spray rule with the existing brute-force rule into a single unified credential-attack correlation search, closing the gap between the two attack shapes

---

## Lessons Learned
A detection rule tuned for one attack pattern (high volume from a single source) provided a false sense of coverage against a related but structurally different attack (low volume, distributed across many sources). Credential-attack detection requires multiple complementary rules — no single threshold-based query covers every variant of the same underlying threat.
