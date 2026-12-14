# Case 02: Phishing Email With a Credential Harvesting Link

**Simulated lab data.** This case is a practice scenario. The organisation, people, mail domains and addresses are invented, the domains use the reserved `.example` top level and the IP addresses come from documentation ranges. It is not a real incident and not an incident from any employer.

## Executive assessment

**Disposition:** True positive  
**Severity:** Medium  
**Confidence:** High that the message is malicious, Low that credentials were entered  
**Affected identity:** `finance.clerk@contoso.example`

A lookalike payroll domain sent the same message to four staff members. The message failed SPF and DMARC and carried no DKIM signature. Three copies reached an inbox and one was filtered to the junk folder. One recipient clicked the link 15 minutes 45 seconds after delivery and another recipient reported the message to the helpdesk. Severity is Medium because a click on a credential harvesting page was allowed, but there is no evidence yet that credentials were submitted or used. It rises to High if the sign in review finds use of the account from an unexpected source.

## Alert question

Is the reported payroll message a legitimate business email, or a phishing attempt, and has any user been exposed to it?

## Evidence integrity and scope

* Sources: `evidence.csv` (mail delivery records), `url-clicks.csv` (link click records) and `email-headers.txt` (message headers), all simulated lab data.
* Scope: one message sent to four recipients on 11 August 2026 between 07:42 and 07:43 UTC.
* Limitation: no web proxy, endpoint or sign in logs are included, so credential entry cannot be confirmed or ruled out from this evidence alone.
* The message body is summarised in the headers file rather than reproduced as raw HTML.
* Documentation addresses `203.0.113.0/24` and `198.51.100.0/24` are deliberately used. They are not live investigation targets.

## Timeline

| Time (UTC) | Event | Analyst interpretation |
|---|---|---|
| 07:41:55 | Message created, according to the Date header | Sent from bulk mailing software, as shown by the `X-Mailer` header |
| 07:42:20 to 07:42:41 | Four copies delivered, three to the inbox and one to junk | The mail filter did not block the message even though SPF and DMARC failed |
| 07:58:12 | `finance.clerk@contoso.example` clicks the link, action allowed | Possible exposure to a credential harvesting page |
| 08:10:37 | `it.helpdesk@contoso.example` reports the message | Good user behaviour that started the investigation. The report time is taken from the ticket, not from the CSV files |

## Analysis

### Indicators supporting malicious activity

* The sending domain `contoso-payroll.example` imitates the organisation name but is not the organisation domain `contoso.example`.
* SPF failed, DKIM was absent and DMARC failed.
* The `Return-Path` domain `mailer-x7.example` does not match the From domain, and the `Reply-To` address uses the lookalike domain.
* The greeting is generic ("Dear employee") and the message creates urgency with a Friday deadline and a threatened payment delay.
* The link points to the lookalike domain, not to a known internal payroll system.
* In this scenario the lookalike domain was registered two days before the message. That detail is part of the simulated data, and in a real case it would come from a registration lookup.

### Alternative explanations considered

**A genuine message from an outsourced payroll provider.** Possible in principle, but weakened because the domain has no relationship to the organisation, the sending host fails SPF, and a provider relationship would be known to the finance team. This would need to be confirmed with the payroll owner.

**A marketing or notification mail that was misconfigured.** Misconfigured senders usually fail authentication, but they do not normally create a login link that asks for payroll details under a deadline.

**A message from an internal phishing simulation.** Should always be checked first. The simulation owner has no record of a campaign on this date in the scenario, so this is ruled out.

### Determination

The authentication failures, the lookalike domain and the urgency language together show a deliberate impersonation of payroll. The message is a phishing attempt. One user clicked the link, so that user is treated as exposed until sign in and proxy evidence says otherwise.

## MITRE ATT&CK mapping

| Technique | ID | Evidence based use |
|---|---|---|
| Phishing: Spearphishing Link | T1566.002 | Email with a link to a credential harvesting page |
| User Execution: Malicious Link | T1204.001 | Allowed click by `finance.clerk@contoso.example` |
| Impersonation | T1656 | Message poses as the payroll team |
| Acquire Infrastructure: Domains | T1583.001 | Lookalike domain created for the campaign |

The mapping describes observed behaviour. It does not claim attribution, and it does not claim credential theft, which is not evidenced.

## Response recommendations

### Immediate containment

1. Purge or soft delete the message from the three mailboxes that received it in the inbox, and confirm the junk folder copy is also removed.
2. Block the sender domain `contoso-payroll.example`, the sending address and the URL in the mail filter and in the web proxy or DNS filter.
3. Reset the password for `finance.clerk@contoso.example` through a verified process and revoke active sessions and refresh tokens as a precaution.
4. Ask the other three recipients not to interact with the message and confirm none of them clicked it.

### Investigation expansion

1. Review sign in logs for `finance.clerk@contoso.example` from 07:58 UTC onward for new locations, new devices or failed MFA prompts.
2. Check proxy or DNS logs for any other device that contacted `contoso-payroll.example`.
3. Check the mailbox for new inbox rules, forwarding settings and sent mail after the click.
4. Search the tenant for other messages from the same sending address, sending host or domain over the last 30 days.
5. Submit the domain and URL to a reputation service and to the registrar abuse contact.

### Recovery and improvement

* Restore normal access once the user is verified and the account review is clean.
* Enforce MFA and Conditional Access so a stolen password alone is not enough.
* Add a mail flow rule that quarantines inbound mail that fails DMARC from domains containing the organisation brand name.
* Run short awareness sessions for finance and HR on payroll themed lures, and recognise the helpdesk report as the behaviour wanted.
* Measure time from delivery to first report (about 28 minutes in this case) and time to purge.

## Risk rationale

Confidentiality risk is the main concern because a credential harvesting page can expose a finance mailbox, payroll data and further internal phishing. Integrity risk rises if the account is used to change payment details. Availability impact is low. Likelihood of harm is moderate because the click was allowed and the page content is not verified. Business impact is potentially significant for a finance role, which justifies precautionary containment even before credential entry is confirmed.

## Analyst conclusion

Classify as a Medium severity true positive phishing incident with a confirmed click and unconfirmed credential exposure. Purge, block, and reset the exposed account now, then complete the sign in review to confirm or lower the severity.
