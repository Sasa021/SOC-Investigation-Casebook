# Case 03: Suspicious PowerShell Started by an Office Document

**Simulated lab data.** This case is a practice scenario. The device, account, file names and addresses are invented and the IP addresses come from documentation ranges. It is not a real incident and not an incident from any employer. The encoded command in the evidence decodes to a harmless marker string and downloads nothing.

## Executive assessment

**Disposition:** True positive  
**Severity:** High  
**Confidence:** High  
**Affected asset:** `WKS-OPS-031`, signed in as `ops.planner`

A macro enabled Word document opened at 09:03 UTC and 35 seconds later launched a hidden PowerShell process with an encoded command. That process made an outbound connection to `198.51.100.50`, ran a script from the user temp folder, created a scheduled task named `OfficeUpdateCheck` that repeats every 30 minutes, and the task ran on schedule at 09:34 UTC and reached the same address again. This is consistent with malicious code execution and persistence from a document lure, and the device needs isolation.

## Alert question

Is the PowerShell activity on `WKS-OPS-031` routine administration, or malicious code execution that needs containment?

## Evidence integrity and scope

* Sources: `evidence.csv` (process events) and `network-events.csv` (network connections), both simulated lab data shaped like Defender for Endpoint tables.
* Scope: one device, one user account and a 31 minute window on 25 August 2026.
* Limitation: no email, file content, memory or registry evidence is included. How the document arrived is not known from this evidence.
* The encoded command is the base64 of the UTF 16 text `Write-Output 'SIMULATED LAB STAGE ONE'`. In a real investigation the decoded text would be the attacker command, and it would be decoded outside the SIEM in a controlled environment.
* Documentation address space `198.51.100.0/24` is deliberately used. It is not a live investigation target.

## Timeline

| Time (UTC) | Event | Analyst interpretation |
|---|---|---|
| 06:00:03 | `powershell.exe` runs an Intune script as SYSTEM | Baseline. Routine device management started by the Intune agent from its normal scripts folder |
| 09:03:12 | `WINWORD.EXE` opens `Q3_Supplier_Schedule.docm` from Downloads | Macro enabled document from an unknown source |
| 09:03:47 | Hidden `powershell.exe` with `-NoP -W Hidden -Enc` started by `WINWORD.EXE` | Word should not normally start PowerShell. Encoding and the hidden window hide intent |
| 09:03:51 | PowerShell connects to `198.51.100.50` on port 80 | Outbound contact with an external address four seconds after launch |
| 09:04:10 | PowerShell runs `upd.ps1` from the temp folder with an execution policy bypass | A second stage script, started by the first PowerShell process |
| 09:04:21 | HTTPS connection to `198.51.100.50/beacon` | Possible command and control check in |
| 09:04:32 | `schtasks.exe` creates `OfficeUpdateCheck`, every 30 minutes | Persistence that survives a restart, named to look like an Office task |
| 09:34:35 | Task runs `upd.ps1` through the Task Scheduler service | Persistence confirmed working, 30 minutes after creation |
| 09:34:38 | HTTPS connection to `198.51.100.50/beacon` again | Repeating contact at the schedule interval |

## Analysis

### Indicators supporting malicious activity

* An Office application started PowerShell. This is rare in normal work and common in macro based attacks.
* The command used an encoded payload and a hidden window.
* The process chain has three stages inside 90 seconds: Word, PowerShell, then a script in the temp folder.
* A scheduled task named like an Office update was created by PowerShell, not by an installer or administrator tool.
* The device contacted the same external address three times, with the last contact at the exact schedule interval.

### Alternative explanations considered

**Routine IT automation.** Fully legitimate PowerShell exists on this device. The 06:00 Intune run shows what it looks like: SYSTEM account, started by the Intune agent, script in the management extension folder. The 09:03 activity differs on every one of those points.

**A business macro that calls PowerShell.** Some finance and operations workbooks do. This one hides the window, encodes the command, reaches an external address and then creates persistence, which a business macro has no reason to do. The document owner can still be asked to confirm.

**A security tool test.** A red team or penetration test is a possible source. There is no approved test on record in this scenario, and a test should have been known to the SOC before the alert.

### Determination

Each step makes a benign explanation less likely, and the scheduled task that runs later is decisive. The activity is treated as malicious code execution with persistence until the device has been examined.

## MITRE ATT&CK mapping

| Technique | ID | Evidence based use |
|---|---|---|
| Command and Scripting Interpreter: PowerShell | T1059.001 | Hidden, encoded PowerShell run from Word |
| Obfuscated Files or Information: Command Obfuscation | T1027.010 | Base64 encoded command line |
| Ingress Tool Transfer | T1105 | Outbound connection followed by a second stage script. The transfer itself is inferred and needs file evidence |
| Scheduled Task/Job: Scheduled Task | T1053.005 | `OfficeUpdateCheck` created with `schtasks.exe` |
| Application Layer Protocol: Web Protocols | T1071.001 | HTTP and HTTPS connections to one external address |
| Phishing: Spearphishing Attachment | T1566.001 | Likely initial access route. Not evidenced here and requires mail logs to confirm |

Techniques are mapped to observed behaviour. The initial access entry is marked as unconfirmed on purpose.

## Response recommendations

### Immediate containment

1. Isolate `WKS-OPS-031` with the endpoint security tool.
2. Disable the `OfficeUpdateCheck` scheduled task after capturing its definition as evidence.
3. Block `198.51.100.50` at the firewall and proxy, accepting that this alone is not containment.
4. Reset the password for `ops.planner`, revoke sessions and review recent sign ins for that account.

### Investigation expansion

1. Collect `Q3_Supplier_Schedule.docm` and `upd.ps1` and analyse them in a sandbox. Do not open them on a production device.
2. Find how the document arrived by searching mail and download logs for the file name and hash.
3. Hunt every device and user for the same parent and child process pattern, the task name and the remote address.
4. Review what the user account could access from that device since 09:03 UTC.
5. Check whether macros from the internet are allowed by policy on this device.

### Recovery and improvement

* Reimage the device rather than cleaning it, then restore access after verification.
* Block macros in files from the internet through Office policy.
* Enable attack surface reduction rules for Office child processes and for obfuscated scripts.
* Turn on PowerShell script block logging so decoded commands are visible in telemetry.
* Add the queries in this case to the detection library and tune them with the Intune baseline.

## Risk rationale

Confidentiality and integrity are at risk because the attacker has code execution under a user account and a repeating channel to an external host. The device sits in an operations function with access to supplier schedules. Likelihood of continued access is high because persistence is confirmed. Availability impact is low for now, and isolation will interrupt the user briefly. High severity is appropriate.

## Analyst conclusion

Escalate and contain as a High severity true positive. The device runs attacker controlled code with persistence. Isolate it, remove the task, block the address, reset the account, and use the file and mail evidence to find the source and any other affected devices.
