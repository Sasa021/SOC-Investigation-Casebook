# Incident Report IR-2026-002

**Simulated lab data.** This report documents a practice scenario with invented people, domains and addresses. It is not a real incident.

## Summary

On 11 August 2026, synthetic mail telemetry recorded a payroll themed message from the lookalike domain `contoso-payroll.example` delivered to four staff members. The message failed SPF and DMARC. One recipient clicked the embedded link and a second recipient reported the message to the helpdesk. The event is classified as a medium severity phishing incident with a confirmed click and unconfirmed credential exposure.

## Classification

| Field | Value |
|---|---|
| Category | Phishing / credential harvesting attempt |
| Severity | Medium |
| Status | Contained pending account review |
| Confidence | High (message), Low (credential exposure) |
| Data affected | Unknown |
| Business impact | Potential exposure of a finance mailbox and payroll related information |

## Detection and analysis

The detection correlates inbound mail from lookalike domains that fail authentication with the links in that mail and with user clicks. Header evidence shows an SPF failure, no DKIM signature, a DMARC failure, a mismatched `Return-Path` and a `Reply-To` on the lookalike domain. Urgent, generic wording supports the verdict.

## Actions required

| Priority | Owner | Action | Completion evidence |
|---|---|---|---|
| P1 | Messaging team | Purge the message from all mailboxes | Purge report |
| P1 | Network security | Block the domain, sender and URL | Filter change record |
| P1 | Identity team | Reset password and revoke sessions for the clicking user | Entra action record |
| P2 | SOC | Review sign in, proxy and mailbox rule activity after 07:58 UTC | Saved hunting results |
| P2 | Security awareness | Notify finance and HR with a short warning | Sent notice |

## Communication

Notify the incident lead, the messaging team and the manager of the affected user. Inform the finance and HR teams that a payroll themed lure is circulating. Escalate to management and the data owner if sign in review shows account use from an unknown source.

## Closure criteria

* The message is removed from every mailbox.
* The domain, sender and URL are blocked.
* The clicking user is verified and their credentials are reset.
* Sign in, proxy and mailbox rule reviews are complete with no unexplained activity, or any activity is contained.
* Detection tuning and awareness actions are recorded as lessons learned.
