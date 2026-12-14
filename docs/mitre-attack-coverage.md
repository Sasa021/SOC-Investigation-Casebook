# MITRE ATT&CK Coverage

This table lists every technique mapped in the casebook and the evidence that supports it. Techniques are mapped to observed behaviour only. Where a technique is a likely but unconfirmed step, the case says so.

All evidence is simulated lab data.

| Tactic | Technique | ID | Case | Support in the evidence |
|---|---|---|---|---|
| Credential Access | Brute Force: Password Guessing | T1110.001 | 01 | Eight failed sign ins against one account from one address |
| Initial Access, Persistence | Valid Accounts: Cloud Accounts | T1078.004 | 01 | Success after repeated failures. In case 04 it was tested as a hypothesis and rejected |
| Initial Access | Phishing: Spearphishing Link | T1566.002 | 02 | Mail with a link to a credential harvesting page |
| Execution | User Execution: Malicious Link | T1204.001 | 02 | Allowed click by one recipient |
| Defense Evasion | Impersonation | T1656 | 02 | Message poses as the payroll team |
| Resource Development | Acquire Infrastructure: Domains | T1583.001 | 02 | Lookalike sending domain |
| Execution | Command and Scripting Interpreter: PowerShell | T1059.001 | 03 | Hidden, encoded PowerShell started by Word |
| Defense Evasion | Obfuscated Files or Information: Command Obfuscation | T1027.010 | 03 | Base64 encoded command line |
| Command and Control | Ingress Tool Transfer | T1105 | 03 | Connection followed by a second stage script. The transfer itself is inferred |
| Persistence | Scheduled Task/Job: Scheduled Task | T1053.005 | 03 | Task `OfficeUpdateCheck` created and later executed |
| Command and Control | Application Layer Protocol: Web Protocols | T1071.001 | 03 | HTTP and HTTPS connections to one external address |
| Initial Access | Phishing: Spearphishing Attachment | T1566.001 | 03 | Likely entry route, marked unconfirmed because no mail evidence exists |

## Gaps to extend next

* Lateral movement and credential dumping on endpoints.
* Data exfiltration and cloud storage abuse.
* Operational technology and industrial control system monitoring.

Technique names and identifiers follow the public MITRE ATT&CK knowledge base and should be rechecked against the current release when a case is added.
