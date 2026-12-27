# Investigation Notes — Splunk Lab

## Scenario: Failed-login spike
1. Alert/anomaly: repeated EventCode 4625 for one account.
2. Pivot by Account_Name, Source_Network_Address, time window.
3. Check EventCode 4624 after failures — success after guessing = escalate.
4. Classify true/false positive, document evidence, escalate to L2 if compromise suspected.

## Windows Event IDs used
- 4624 Successful logon
- 4625 Failed logon
- 4740 Account locked out
- 4688 Process created
