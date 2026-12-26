# Splunk Security Monitoring & Log Analysis Lab

Hands-on SOC lab by **Lokesh Pondara** — Splunk log analysis implemented on my own Windows system to practice SOC Analyst L1 investigation skills.

## Objective
Analyse security logs to investigate failed logins and suspicious authentication activity using Splunk Search Processing Language (SPL), and build dashboard views for monitoring authentication events.

## Lab Setup
- **Platform:** Windows system with Splunk
- **Data:** Security/authentication logs ingested for search and analysis
- **Focus:** Authentication events, failed logins, suspicious logon patterns

## SPL Searches Practiced
```spl
# Failed login attempts by user and source
index=* sourcetype=WinEventLog:Security EventCode=4625
| stats count by Account_Name, Source_Network_Address
| sort -count

# Successful logons after failures (possible brute-force success)
index=* sourcetype=WinEventLog:Security (EventCode=4624 OR EventCode=4625)
| stats count(eval(EventCode=4625)) AS failures,
        count(eval(EventCode=4624)) AS successes by Account_Name
| where failures > 5 AND successes > 0

# Authentication trend over time
index=* sourcetype=WinEventLog:Security EventCode=4625
| timechart span=1h count by Account_Name

# Extract fields with rex and evaluate risk
index=* "failed login"
| rex field=_raw "user=(?<user>\S+)"
| eval risk=if(count>10,"high","normal")
| stats count by user, risk
```

## What I Practiced
- SPL commands: `stats`, `eval`, `rex`, `timechart`, `sort`, `where`
- Investigating failed-login spikes and brute-force patterns
- Building dashboard views to monitor authentication events
- Correlating events by user, source IP and time window
- Documenting investigation findings for escalation

## Investigation Workflow
1. Start from an alert or anomaly (e.g. failed-login spike)
2. Pivot by user, source address and time range
3. Check for successful logon after failures
4. Assess impact and classify true/false positive
5. Escalate with evidence if compromise is suspected

## Skills Demonstrated
`Splunk` · `SPL` · `SIEM` · `Log Analysis` · `Alert Investigation` · `Dashboards`

## Author
Lokesh Pondara — SOC Analyst L1 (Hyderabad)
Portfolio: https://lokeshpondara.github.io · LinkedIn: https://linkedin.com/in/lokesh-pondara-274914257
