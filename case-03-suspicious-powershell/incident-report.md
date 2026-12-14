# Incident Report IR-2026-003

**Simulated lab data.** This report documents a practice scenario with an invented device, account and address. It is not a real incident.

## Summary

On 25 August 2026, synthetic endpoint telemetry recorded a macro enabled Word document starting a hidden, encoded PowerShell process on `WKS-OPS-031`. The process contacted an external address, ran a second stage script, and created a scheduled task that ran again 30 minutes later. The event is classified as a high severity true positive involving code execution and persistence.

## Classification

| Field | Value |
|---|---|
| Category | Malicious code execution / persistence |
| Severity | High |
| Status | Escalated for containment |
| Confidence | High |
| Data affected | Unknown |
| Business impact | Attacker controlled code on a user workstation with access to operations data |

## Detection and analysis

Two detections apply. The first finds PowerShell started by an Office application with an encoded command or hidden window. The second finds scheduled tasks created by PowerShell. Together they show the entry step and the persistence step. A routine Intune script on the same device was used as a baseline and does not match either detection.

## Actions required

| Priority | Owner | Action | Completion evidence |
|---|---|---|---|
| P1 | SOC | Isolate the device | Isolation record |
| P1 | SOC | Capture and disable the scheduled task | Task definition saved as evidence |
| P1 | Network security | Block the external address | Firewall change record |
| P1 | Identity team | Reset password and revoke sessions for the user | Entra action record |
| P2 | SOC | Analyse the document and script in a sandbox | Analysis notes |
| P2 | SOC | Hunt for the same pattern across the estate | Saved hunting results |
| P2 | Endpoint team | Reimage the device after evidence is collected | Build record |

## Communication

Notify the incident lead, the endpoint team, the identity team and the manager of the affected user. Escalate to privacy, legal or management if evidence shows access to regulated data or other devices.

## Closure criteria

* The device is isolated, rebuilt and verified.
* The scheduled task and any copies of the script are removed from every affected device.
* The external address is blocked and hunting finds no further hits.
* The source of the document is identified and blocked.
* The user account is reset and reviewed.
* Preventive controls and detection tuning are documented as lessons learned.
