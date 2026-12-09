# Sample-log triage results

I ran the [Python analyzer](../SentinelSOC/analyzer.py) against the [bundled sample log](../SentinelSOC/logs/sample.log) in a temporary directory. The run used the repository’s detection, parsing and storage modules, with the optional AI summary function replaced by a local stub that returned an empty string. The run covered the analyzer and its output.

| Alert type | Count |
| --- | ---: |
| Failed Login | 15 |
| SQL Injection | 14 |
| Brute Force Attempt | 9 |
| Admin Probe | 1 |
| **Total** | **39** |

## Incident I would triage first

The analyzer returned nine source-IP groups. The highest-scoring group had five failed logins, a SQL injection signature and an admin probe. Those signals contributed 40, 50 and 30 points respectively. The analyzer capped the resulting score at **100 (Critical)**.

I would review the original requests and response codes for that source, then check application and authentication logs for a successful login or evidence that a suspicious request affected the application.

The detector counts rule matches. From the third failed login onward, one log entry can produce both a Failed Login alert and a Brute Force Attempt alert, so the number of alerts can exceed the number of matching requests.
